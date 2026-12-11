# Server Drivers, Multi-Shard Scaling & `UpgradedIo`

`HttpServer` drives HTTP/1.1, HTTP/2 (`h2` ALPN and `h2c` prior knowledge), and raw `Upgrade` / `CONNECT` connections over `perno_tls.MaybeTlsStream[TcpStream]`.

> **Related Guides:** [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security-and-smuggling.md) · [Client](client.md)

---

## 1. Multi-Shard Shared-Nothing Architecture (`serve_all_shards`)

`HttpServer.serve_all_shards` delegates listener management and cross-shard distribution to `Runtime.serve_service_all_shards` (`perno.spi.ShardedTcpListener`) and re-exports canonical `perno.service.{MakeService, SharedMakeService, LayeredMakeService}`:

1. Invokes `MakeService.make_service(shard_idx)` **on the shard's own OS thread** — `MakeService.Svc` may be `!Send` (e.g., shard-local non-atomic refcounts, per-core caches, or shard-local `HttpClient` pools). `LayeredMakeService` (`make^.with_layer(layer^)`) propagates `shard_idx` through `Layer.layer_for_shard` and composes with `layer_a | layer_b` (`StackLayer`).
2. Stores one `@align(128)` per-shard `_ShardHttpSlot` (`DateCache` + `UpgradeHandler`) on each shard, eliminating false sharing across cores.
3. On Linux, `ShardedTcpListener` binds per-shard listeners via `SO_REUSEPORT` (with port-0 coordination). On macOS (`num_p > 1`), Shard 0 accepts connections and distributes file descriptors across shards via lock-free SPSC handoff rings.
4. On `StopToken`, stops accepting, drains active connections (`Connection: close` for H1.1; two-phase `GOAWAY` for H2), calls `IoGroup.wait_all(io)`, invokes **`on_shard_shutdown[I: Io]`** (both in multi-shard `serve_all_shards` and single-shard `serve_listener`/`serve_tls_listener`), and **only then** destroys `svc` and `date_cache` on that same shard thread.
5. Negotiates TLS ALPN via zero-alloc `stream.selected_alpn()` (calling `connection_info()` at most once per connection) and handles transient accept errors cleanly in `serve_tls_listener`.

```mojo
from perno import StopToken
from perno.service import Service
from perno.spi import Io
from perno_http import (
    HttpError,
    HttpServer,
    LayeredMakeService,
    LimitsConfig,
    MakeService,
    Request,
    Response,
    ServerConfig,
    SharedMakeService,
    http_service_fn,
)


def _ping(var req: Request) -> Response:
    _ = req^
    return Response.text("pong")


def main():
    var limits = LimitsConfig()
    limits.max_pipelined_requests = 16
    limits.max_unread_body_drain_bytes = 65536
    var cfg = ServerConfig(limits=limits)
    var server = HttpServer(cfg^)
    var make = SharedMakeService(http_service_fn(_ping))
    _ = server
    _ = make
```

---

## 2. HTTP/1.1 Server Driver Highlights

- **Batched-refcount head parse & buffered `Body.full` fast-path:** Strict-CRLF heads parse via `BytesMut.split_to_batch` (1 atomic RMW/request), and fixed-length bodies already buffered in `ConnReadSlab` bypass `BodyStream` via zero-copy `Body.full(...)`.
- **Pipelined batch-flush & 64 KiB streaming coalescing:** Parses complete pipelined requests buffered in `ConnReadSlab` (up to `max_pipelined_requests` and `max_outbound_batch_bytes`), coalesces responses into `ConnWriteBuf`, and flushes once via `write_chain_with`. Streaming responses coalesce chunks up to `64 KiB` before flushing. Stops pipelining immediately on `Connection: close`, HTTP/1.0 without `keep-alive`, `Upgrade`/`CONNECT`, `Body.Stream`, or parse errors.
- **`HEAD`, HTTP/1.0 & deferred `Expect: 100-continue`:** `HEAD` runs the handler normally and omits wire body bytes while preserving `Content-Length`. HTTP/1.0 `Transfer-Encoding: chunked` requests are rejected and chunked responses are suppressed on HTTP/1.0. `Expect: 100-continue` is **deferred** until the handler first reads `req.body` (avoiding premature `100 Continue` before auth/routing rejections), while unknown expectations return `417 Expectation Failed`.
- **Bounded unread-body auto-drain & clean close:** If a handler returns without consuming `req.body`, the driver drains up to `max_unread_body_drain_bytes` (default `64 KiB`) within `body_drain_timeout` to preserve keep-alive; otherwise it sends `Connection: close` and coordinates `shutdown_write` + TLS `close_notify` with a bounded close timeout. `H1ServerBodyLease` guarantees streaming request bodies cannot dangle if dropped late.

---

## 3. HTTP/2 Server Driver Highlights

- **Duplex split (`into_split(io)`):** Splits `MaybeTlsStream[TcpStream]` into `(MaybeTlsReadHalf, MaybeTlsWriteHalf)` using slab-backed `SplittableStream` (`alloc_spy == 0`).
- **Dual-ring control-priority writer & `HEADERS`+`DATA` coalescing:** A dedicated writer fiber drains a control ring (`SETTINGS` ACK, `PING` ACK, `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`) strictly ahead of the bounded `HEADERS`/`DATA` ring, coalescing `HEADERS` + `DATA` frames and threading `StopToken`/timeout into `_send_h2_response`.
- **O(1) stream dispatch & RFC 9113 correctness:** Uses `H2StreamIndexMap` for O(1) active stream lookups, tracks `_was_recently_reset`, refunds `conn_recv_window` on unconsumed frames, enforces the `0x7FFF_FFFF` stream-ID cap, and validates `:path` and `:authority == host`.
- **Two-phase `GOAWAY` drain & RFC 9113 §6.8 half-close linger:** On `StopToken`, emits `GOAWAY(last_stream_id=0x7FFFFFFF, NO_ERROR)` + `PING(shutdown)`, waits for `PING` ACK or `goaway_grace_ns`, sends `GOAWAY(last_stream_id=max_accepted)`, drains in-flight streams, performs `shutdown_write` + `close_notify`, and executes a bounded half-close linger (`50 ms` / `16 KiB`) on `r_half` so in-flight client `WINDOW_UPDATE`s do not trigger TCP `RST`.

---

## 4. Raw `Upgrade` & `CONNECT` (`UpgradedIo`)

When an HTTP/1.1 handler returns `101 Switching Protocols` or `2xx` to `CONNECT`, `HttpServer` flushes the response headers, stops pipelining, and invokes `UpgradeHandler.on_upgrade` with **`req.headers` and `req.extensions` preserved** from the handshake request (`NoopUpgradeHandler` is in `perno_http.spi`):

- `UpgradedIo` conforms to `SplittableStream`, `AsyncClose`, `AsyncRead`, `AsyncWrite`, and `AsyncWriteVectored`.
- `UpgradedIo.read(io, buf)` and `UpgradedIo.read_with(io, buf, timeout, stop_token)` drain any parser-buffered trailing bytes (`prebuf`) first before reading from `MaybeTlsStream[TcpStream]`.
- `upgraded^.into_split(io) -> (UpgradedReadHalf, UpgradedWriteHalf)` (`alloc_spy == 0`) splits into independent halves supporting `read_with`, `write_with`, `write_chain_with`, `write_vectored`, `reunite()`, and linear `ClosingUpgradedIo` / `ClosingUpgradedReadHalf` / `ClosingUpgradedWriteHalf` guards.
- See [`examples/upgrade_tunnel.mojo`](../examples/upgrade_tunnel.mojo).

---

## 5. RFC 8441 HTTP/2 Extended CONNECT (`H2ExtendedConnectProtocol` & `H2StreamIo`)

Enable `H2SettingsConfig.enable_connect_protocol = True` on `ServerConfig.h2` to advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (monotonic `0 -> 1`). Incoming Extended CONNECT requests arrive in `Service.call` with:
- `req.method == Method.CONNECT`, `:path` routed to `req.uri`, and `:authority` mirrored to `Host`.
- `H2ExtendedConnectProtocol(Bytes)` (`perno_http.spi`) attached in `req.extensions`.

Return `200 OK` carrying a `BodyChannel` response body and wrap `(req.take_body().take_stream().unsafe_take(), tx^)` into `H2StreamIo.from_server_parts(...)` (`into_split`, `read_with`, `write_with`, `close_with`, `abort`) for full-duplex tunnel I/O:

```mojo
from perno import StopToken
from perno.service import Service
from perno.spi import Io
from perno_http import (
    BodyChannel,
    H2SettingsConfig,
    HttpError,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
)
from perno_http.spi import H2ExtendedConnectProtocol, H2StreamIo


@fieldwise_init
struct ExtendedConnectSvc(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        if req.method == Method.CONNECT:
            if case .some(proto) = req.extensions.get[
                H2ExtendedConnectProtocol
            ]():
                if proto[].as_span() == "websocket".as_bytes():
                    var tx, body = BodyChannel.open(
                        io, capacity=8, stop_token=tok
                    )
                    var req_body = req.take_body()
                    var in_opt = req_body.take_stream()
                    var in_stream = in_opt.unsafe_take()
                    var stream_io = H2StreamIo.from_server_parts(
                        in_stream^, tx^
                    )
                    # Hand `stream_io` to a spawned fiber (e.g. `perno_ws.WebSocket.from_h2_stream`).
                    stream_io^.abort(io)
                    _ = req^
                    return Response(status=StatusCode.OK, body=body^)
        _ = req^
        return Response.with_status(StatusCode.NOT_FOUND)


def main():
    var h2 = H2SettingsConfig()
    h2.enable_connect_protocol = True
    var srv = HttpServer(ServerConfig(h2=h2))
    _ = srv
    _ = ExtendedConnectSvc()
```

See [`examples/v02_cookies_multipart_h2_connect.mojo`](../examples/v02_cookies_multipart_h2_connect.mojo) for a complete runnable Extended CONNECT client/server round-trip, and [`perno_ws/README.md`](../perno_ws/README.md) for RFC 8441 WebSocket handshakes (`validate_h2_ws_connect`, `WebSocket.from_h2_stream`).
