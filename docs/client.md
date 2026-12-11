# Pooled `HttpClient`, Single-Flight Coalescing & `ClientConnection`

`perno-http` provides both a shard-local, lock-free pooled client (`HttpClient`) and a direct single-connection driver (`ClientConnection`). Both implement `perno.service.Service` and enforce linear teardown (`ClosingClient` / `ClosingClientConnection`).

> **Related Guides:** [Getting Started](getting-started.md) · [Server](server.md) · [Security](security-and-smuggling.md) · [Testing & DST](testing-dst-and-sanitizers.md)

---

## 1. `ClientConfig` & `ClientBuilder`

`ClientConfig` is `Send + Copyable`: build it once at startup, copy it to every P-core shard, and call `cfg.build_local(io)` per shard:

- **Shared `TlsConnector` (or `.no_tls()`):** By default, `ClientBuilder().build()` materializes **one** shared `TlsConnector`, and `cfg.build_local(io)` clones it via `.with_shard_local_cache()` so every shard has lock-free TLS session ticket resumption (`SessionCacheMode.SHARD_LOCAL`). For plaintext-only workloads, call `.no_tls()` to skip `TlsConnector` construction completely (and cleanly reject `https://` URLs).
- **Tier-1 Protocol Configs:** Configure HTTP/1.1 parser limits and HTTP/2 flow-control settings directly via `.h1_limits(LimitsConfig(...))` and `.h2_settings(H2SettingsConfig(...))`.

```mojo
from perno import Duration, FiberIo, run
from perno.spi import DefaultProactor
from perno_http import (
    ClientBuilder,
    H2SettingsConfig,
    LimitsConfig,
    RedirectPolicy,
)


def main() raises:
    var cfg = (
        ClientBuilder()
        .no_tls()
        .h1_limits(LimitsConfig())
        .h2_settings(H2SettingsConfig())
        .connect_timeout(Duration.secs(5))
        .request_timeout(Optional(Duration.secs(15)))
        .pool_idle_timeout(Duration.secs(60))
        .max_idle_per_host(32)
        .max_total_conns(256)
        .redirect_policy(RedirectPolicy.follow(max_redirects=5))
        .build()
    )

    def _entry(mut io: FiberIo[DefaultProactor]) raises {imm cfg} -> Bool:
        var client = cfg.build_local(io)
        with client^.closing(io) as cli:
            _ = cli.total_conns()
        return True

    _ = run(_entry)
```

---

## 2. Pooling Architecture (`PoolKey`, H1.1 LIFO & H2 Single-Flight)

- **Strict `PoolKey`:** Connections are keyed by `(is_https, normalized_host, port)` (ASCII-lowercased host, RFC 5952 canonical IPv6 via `SockAddr.is_ipv6_literal`, default ports `80` / `443`).
- **DNS & Single-Deadline Dialing:** Uses `AsyncDnsResolver.resolve_with` (when `dns_nameserver` is configured) or `resolve_host_with(io, host, port, timeout, stop_token)` (zero-syscall IP literals, `SimProactor` virtual DNS in DST, off-reactor POSIX `getaddrinfo`), then dials via `TcpStream.connect_with` and `TlsConnector.connect_addr` under a single shared connect deadline, inspecting ALPN via zero-alloc `stream.selected_alpn()`.
- **HTTP/1.1 LIFO idle pool:**
  - Checks `pool_idle_timeout` and `max_conn_lifetime` against `io.io_now_ns()` (with explicit `reap_expired(io)` support).
  - Evicts cross-host LRU idle sockets when `max_total_conns` is reached before raising `HttpErrorCode.POOL_EXHAUSTED`.
  - Probes idle sockets via **`MaybeTlsStream.probe_idle_healthy(io)`** (`io.io_try_recv` — zero allocations, identical across live OS proactors and `SimProactor` DST; detects peer EOF cleanly and absorbs TLS 1.3 post-handshake `NewSessionTicket` records non-destructively without false evictions).
  - Never auto-retries non-idempotent requests or any request after bytes are written to the wire (`wrote_to_wire == True`).
- **HTTP/2 multiplexed pool:**
  - **Single-flight connect coalescing:** Concurrent fibers requesting the same `PoolKey` wait on one leader handshake; resilient to leader `StopToken` / `connect_timeout` cancellation, and automatically falls back to H1.1 if ALPN negotiates `"http/1.1"` or `None`.
  - **Zero-copy `DATA` & clean `GOAWAY` lifecycle:** Sends H2 request bodies without extra payload copies; evicts a connection immediately upon receiving `GOAWAY` while letting in-flight streams finish; `H2ClientConn.close(io)` flushes queued `GOAWAY(NO_ERROR)` and `shutdown_write` cleanly before tearing down the split reader/writer fibers.

---

## 3. Redirects (`RedirectPolicy`)

Redirects are **disabled by default** (`RedirectPolicy.NONE`). When enabled:
- Drains redirect response bodies boundedly (`max_unread_body_drain_bytes`) before following `Location` so keep-alive connections are recycled safely instead of leaked or left out of sync.
- Resolves relative `Location` headers via `Uri.resolve(...)` and enforces `max_redirects` (`TOO_MANY_REDIRECTS`).
- Rejects `https -> http` scheme downgrades unless `allow_https_downgrade=True`.
- Refuses redirecting non-replayable `Body.Stream` (`NON_REPLAYABLE_REDIRECT_BODY`).
- Rewrites `POST` (on `301`/`302`) and non-`GET`/`HEAD` (on `303`) to `GET` with `Body.Empty`, and preserves method + replayable body on `307`/`308`.
- Strips `Authorization`, `Proxy-Authorization`, `Cookie`, and stale `Host` headers on cross-origin redirects.

---

## 4. RFC 6265 `CookieJar` & Multipart Uploads (`perno_http.spi`)

Enable an automatic per-shard RFC 6265 cookie jar via `ClientBuilder().cookie_store(True)` or `.cookie_jar(CookieJarConfig(...))` (enforcing `max_total_cookies = 4096`, `max_cookies_per_domain = 50`, `max_cookie_bytes = 4096`, `io.io_wall_now_ns()` expiration, `Secure`, `__Host-`, `__Secure-`, IP-literal/bare-TLD rejection, and cross-origin redirect cookie isolation).

Build RFC 7578 `multipart/form-data` uploads (in-memory via `encode_bytes()` or streaming over `BodyChannel` via `into_body(io)` / `into_request(io, uri)`) using `MultipartForm` / `MultipartPart`, and parse incoming multipart bodies incrementally with `MultipartParser`:

```mojo
from std.testing import assert_equal, assert_true

from perno.bytes import Bytes
from perno_http import ClientBuilder, RedirectPolicy
from perno_http.spi import (
    CookieJarConfig,
    MultipartEvent,
    MultipartForm,
    MultipartParser,
)


def main() raises:
    var jar_cfg = CookieJarConfig()
    jar_cfg.max_total_cookies = 1024
    var client_cfg = (
        ClientBuilder()
        .no_tls()
        .cookie_jar(jar_cfg)
        .redirect_policy(RedirectPolicy.follow(max_redirects=5))
        .build()
    )
    _ = client_cfg

    var form = (
        MultipartForm.with_boundary("perno-doc-boundary")
        .text("field", "hello")
        .file_bytes(
            "upload",
            "note.txt",
            Bytes.copy_from("v0.2 body".as_bytes()),
            Optional(String("text/plain")),
        )
    )
    var ct = form.content_type_header()
    assert_true(
        String(from_utf8_lossy=ct.as_span()).startswith(
            "multipart/form-data; boundary="
        )
    )
    var wire = form^.encode_bytes()

    var parser = MultipartParser("perno-doc-boundary")
    parser.feed(wire.as_span())
    parser.finish_eof()
    var part_count = 0
    while True:
        var ev = parser.next_event()
        if ev.kind == MultipartEvent.KIND_PART_HEADERS:
            part_count += 1
        elif ev.kind == MultipartEvent.KIND_FINISHED:
            break
    assert_equal(part_count, 2)
```

---

## 5. Direct Single-Connection Handle (`ClientConnection`), Upgrades & RFC 8441 Extended CONNECT

Use `ClientConnection.handshake(io, stream^)` (`ClosingClientConnection`) when you already hold a `MaybeTlsStream[TcpStream]` and want zero DNS/pool overhead (see [`examples/h1_server.mojo`](../examples/h1_server.mojo), [`examples/h2_tls_server.mojo`](../examples/h2_tls_server.mojo), and [`examples/v02_cookies_multipart_h2_connect.mojo`](../examples/v02_cookies_multipart_h2_connect.mojo)):

- **HTTP/1.1 `101 Switching Protocols`:** Call `conn^.send_upgrade(io, req^, ...)` to receive `(Response, Optional[UpgradedIo])` with parser-buffered trailing bytes preserved in `UpgradedIo.prebuf`.
- **RFC 8441 HTTP/2 Extended CONNECT (`:protocol`):** Check `conn.wait_peer_settings(io)` / `conn.peer_enable_connect_protocol()` and call `conn.open_extended_connect(io, req^, protocol, ...)` (or `conn^.into_extended_connect(io, req^, protocol, ...)` to transfer H2 connection ownership into the returned `H2StreamIo`) to obtain `(Response, Optional[H2StreamIo])`.
- **Optional Client Layers & WebSocket Client:** For transparent response decompression (`zstd`/`br`/`gzip`/`deflate`), wrap your client `Service` with `DecompressionClientLayer` from [`perno_compress`](../perno_compress/README.md). For H1/H2 WebSocket connections with RFC 7692 `permessage-deflate` and `WsHeartbeat`, use `WsClient` from [`perno_ws`](../perno_ws/README.md).
