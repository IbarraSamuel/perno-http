# Pooled `HttpClient`, Single-Flight Coalescing & `ClientConnection`

`perno-http` provides both a shard-local, lock-free pooled client (`HttpClient`) and a direct single-connection driver (`ClientConnection`). Both implement `perno.service.Service` and enforce linear teardown (`ClosingClient` / `ClosingClientConnection`).

> **Related Guides:** [Getting Started](getting-started.md) · [Server](server.md) · [Security](security-and-smuggling.md) · [Testing & DST](testing-dst-and-sanitizers.md)

---

## 1. `ClientConfig` & `ClientBuilder`

`ClientConfig` is `Send + Copyable`: build it once at startup, copy it to every P-core shard, and call `cfg.build_local(io)` per shard so `TlsConnector` clones with `SessionCacheMode.SHARD_LOCAL`:

```mojo
from perno import Duration, FiberIo, run
from perno.proactor import DefaultProactor
from perno_http import ClientBuilder, RedirectPolicy


def main() raises:
    var cfg = (
        ClientBuilder()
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

- **Strict `PoolKey`:** Connections are keyed by `(is_https, normalized_host, port)` (ASCII lowercased host, RFC 5952 canonical IPv6, default ports `80` / `443`).
- **DNS resolution:** Uses `perno.io.dns.AsyncDnsResolver` (when `dns_nameserver` is configured) or `resolve_host(io, host, port)` (zero-syscall IP literals, `SimProactor` virtual DNS in DST, off-reactor POSIX `getaddrinfo`).
- **HTTP/1.1 LIFO idle pool:**
  - Checks `pool_idle_timeout` and `max_conn_lifetime` against `io.io_now_ns()`.
  - Evicts cross-host LRU idle sockets when `max_total_conns` is reached before raising `HttpErrorCode.POOL_EXHAUSTED`.
  - Runs transport-safe staleness probing before reuse (`MSG_DONTWAIT` on plain `TcpStream`, non-blocking `poll` + `1 ms` `read_with` on `MaybeTlsStream` so TLS 1.3 `NewSessionTicket` records are processed without false positives).
  - Never auto-retries non-idempotent requests or any request after bytes are written to the wire (`wrote_to_wire == True`).
- **HTTP/2 multiplexed pool:**
  - **Single-flight connect coalescing:** Concurrent fibers requesting the same `PoolKey` wait on one leader handshake; resilient to leader `StopToken` / `connect_timeout` cancellation, and automatically falls back to H1.1 if ALPN negotiates `"http/1.1"` or `None`.
  - **`GOAWAY` immediate eviction:** Removes the connection from checkout immediately while letting in-flight streams complete cleanly.

---

## 3. Redirects (`RedirectPolicy`)

Redirects are **disabled by default** (`RedirectPolicy.NONE`). When enabled:
- Resolves relative `Location` headers via `Uri.resolve(...)` and enforces `max_redirects` (`TOO_MANY_REDIRECTS`).
- Rejects `https -> http` scheme downgrades unless `allow_https_downgrade=True`.
- Refuses redirecting non-replayable `Body.Stream` (`NON_REPLAYABLE_REDIRECT_BODY`).
- Rewrites `POST` (on `301`/`302`) and non-`GET`/`HEAD` (on `303`) to `GET` with `Body.Empty`, and preserves method + replayable body on `307`/`308`.
- Strips `Authorization`, `Proxy-Authorization`, `Cookie`, and stale `Host` headers on cross-origin redirects.

---

## 4. Direct Single-Connection Handle (`ClientConnection`)

Use `ClientConnection.handshake(io, stream^)` (`ClosingClientConnection`) when you already hold a `MaybeTlsStream[TcpStream]` and want zero DNS/pool overhead (see [`examples/h1_server.mojo`](../examples/h1_server.mojo) and [`examples/h2_tls_server.mojo`](../examples/h2_tls_server.mojo)).
