# Server Drivers, Multi-Shard Scaling & `UpgradedIo`

`HttpServer` drives HTTP/1.1, HTTP/2 (`h2` ALPN and `h2c` prior knowledge), and raw `Upgrade` / `CONNECT` connections over `perno_tls.MaybeTlsStream[TcpStream]`.

> **Related Guides:** [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security-and-smuggling.md) · [Client](client.md)

---

## 1. Multi-Shard Shared-Nothing Architecture (`serve_all_shards`)

`HttpServer.serve_all_shards` uses `Runtime.run_on_all_shards` so every P-core shard runs independently:

1. Invokes `MakeService.make_service(shard_idx)` **on the shard's own OS thread** — `MakeService.Svc` may be `!Send` (e.g., shard-local non-atomic refcounts, per-core caches, or shard-local `HttpClient` pools).
2. Allocates one shard-local `DateCache` on the shard fiber stack.
3. On Linux, binds per-shard listeners via `SO_REUSEPORT`. On macOS (`num_p > 1`), Shard 0 accepts connections and distributes file descriptors across shards via lock-free `RigtorpSpsc` handoff rings.
4. On `StopToken`, stops accepting, drains active connections (`Connection: close` for H1.1; two-phase `GOAWAY` for H2), calls `IoGroup.wait_all(io)`, and **only then** destroys `svc` and `date_cache` on that same shard thread.

```mojo
from perno import StopToken
from perno.io.traits import Io
from perno.service import Service
from perno_http import (
    HttpError,
    HttpServer,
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

- **Pipelined batch-flush:** Parses all complete pipelined requests buffered in `ConnReadSlab` (up to `max_pipelined_requests` and `max_outbound_batch_bytes`), coalesces responses into `ConnWriteBuf`, and flushes once via `write_chain`. Stops pipelining immediately on `Connection: close`, HTTP/1.0 without `keep-alive`, `Upgrade`/`CONNECT`, `Body.Stream`, or parse errors.
- **`HEAD` & `Expect: 100-continue`:** `HEAD` runs the handler normally and omits wire body bytes while preserving `Content-Length`. `Expect: 100-continue` writes `100 Continue` when valid (and within `max_body_bytes`) or rejects unknown expectations with `417 Expectation Failed`.
- **Bounded unread-body auto-drain:** If a handler returns without consuming `req.body`, the driver drains up to `max_unread_body_drain_bytes` (default `64 KiB`) within `body_drain_timeout` to preserve keep-alive; otherwise it sets `Connection: close` and closes cleanly.

---

## 3. HTTP/2 Server Driver Highlights

- **Duplex split (`into_split(io)`):** Splits `MaybeTlsStream[TcpStream]` into `(MaybeTlsReadHalf, MaybeTlsWriteHalf)`.
- **Dual-ring control-priority writer:** A dedicated writer fiber drains a control ring (`SETTINGS` ACK, `PING` ACK, `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`) strictly ahead of the bounded `HEADERS`/`DATA` ring, preventing flow-control or reader/writer deadlocks.
- **Two-phase `GOAWAY` drain:** On `StopToken`, emits `GOAWAY(last_stream_id=0x7FFFFFFF, NO_ERROR)` + `PING(shutdown)`, waits for `PING` ACK or `goaway_grace_ns`, then sends `GOAWAY(last_stream_id=max_accepted)` and drains in-flight streams.

---

## 4. Raw `Upgrade` & `CONNECT` (`UpgradedIo`)

When an HTTP/1.1 handler returns `101 Switching Protocols` or `2xx` to `CONNECT`, `HttpServer` flushes the response headers, stops pipelining, and passes `UpgradedIo` to `UpgradeHandler.on_upgrade`:

- `UpgradedIo.read(io, buf)` drains any parser-buffered trailing bytes (`prebuf`) first before reading from `MaybeTlsStream[TcpStream]`.
- Supports `into_split(io) -> (UpgradedReadHalf, UpgradedWriteHalf)`, `read_with`/`write_with`, `reunite()`, and linear `ClosingUpgradedIo` / `ClosingUpgradedReadHalf` / `ClosingUpgradedWriteHalf` guards.
- See [`examples/upgrade_tunnel.mojo`](../examples/upgrade_tunnel.mojo).
