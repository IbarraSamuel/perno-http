# Perno-HTTP

**Perno-HTTP** (`perno_http`) is a production-ready, high-performance **HTTP/1.1 and HTTP/2 protocol engine** for Mojo built on [**Perno**](https://github.com/IbarraSamuel/perno) (`29bcc7cbb6429df5a88731b82ffdefc156686547`) and [**Perno-TLS**](https://github.com/IbarraSamuel/perno-tls) (`5deeb5867bd5d6e9327953bafa0087db831b99c2`), targeting exact Mojo nightly **`==1.3.0.dev2026120718`**.

- **Zero steady-state heap allocations (`alloc_spy == 0`):** Recycles per-connection `ConnReadSlab` (`BytesMut` when refcount returns to `1`), `ConnWriteBuf` (`BufChain.clear()`), `HeaderMap` (`16` inline slots before heap spill), `Extensions` (`8` bytes when empty), and HPACK decode scratch buffers.
- **SIMD Sans-I/O Codecs (`perno_http.spi`):** Vectorized `find_crlf`, `find_crlf_crlf`, `scan_header_name_end`, `validate_header_value_simd`, and ASCII case-folding with explicit handling for arbitrary chunk splits and `1..SIMD_WIDTH` unaligned tails, plus full RFC 7541 HPACK (static + dynamic table + Huffman) and RFC 9113 HTTP/2 state machines.
- **Hardened HTTP/1.1 & HTTP/2 Servers:** Unified `MaybeTlsStream[TcpStream]` driver supporting ALPN (`h2` / `http/1.1`), `h2c` prior knowledge, pipelined batch-flush, raw `101 Upgrade` / `CONNECT` via linear `UpgradedIo`, dual-ring control-priority H2 writer (`into_split()`), two-phase `GOAWAY`, `DateCache` (Howard Hinnant pure-integer IMF-fixdate, zero `libc`/TLS), and RFC 9112/9113 smuggling + CVE-2023-44487 + CVE-2024-27316 defenses.
- **Shard-Local Pooled `HttpClient` & `ClientConnection`:** Lock-free per-shard H1.1 LIFO idle pool (with transport-safe stale probing) and H2 multiplexed pool (with single-flight connect coalescing, leader cancellation resilience, ALPN `http/1.1` fallback, and immediate `GOAWAY` eviction), plus opt-in RFC-compliant redirects.
- **Zero Ambient TLS (`LD-5`) & Deterministic Simulation (`SimProactor`):** Every async API threads `io: I` and `StopToken` explicitly and reads clocks from `io.io_now_ns()` / `SimProactor.wall_now_ns()`.

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols | Scope |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_http` | `HttpServer`, `ClosingHttpConnection`, `ServerConfig`, `MakeService`, `SharedMakeService`, `HttpClient`, `ClosingClient`, `ClientConfig`, `ClientBuilder`, `ClientConnection`, `Request`, `Response`, `Body`, `BodyStream`, `LinearBody`, `HeaderMap`, `HeaderId`, `Uri`, `Method`, `StatusCode`, `Version`, `Extensions`, `ArcConnectionInfo`, `DateCache`, `UpgradedIo`, `ClosingUpgradedIo`, `HttpError` (`54` symbols, `<= 55` gated) | Zero vtables, linear `Closing*` guards, `alloc_spy == 0` steady-state |
| **Tier 2** *(Systems Interface)* | `perno_http.spi` | `H1Parser`, `H1Encoder`, `H1Head`, `H1Limits`, `H2Codec`, `H2Config`, `H2FrameHeader`, `HpackDecoder`, `HpackEncoder`, `HpackDynamicTable`, `find_crlf`, `find_crlf_crlf`, `scan_header_name_end`, `validate_header_value_simd` | Sans-I/O SIMD codecs & RFC 9113 frame/HPACK engines |
| **Tier 3** *(Experimental)* | `perno_http.experimental` | `HttpRuntimeStats` | Opt-in shard-local diagnostic counters |
| **Internal** | `perno_http._compat` | `PERNO_HTTP_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT` | Isolated Mojo nightly compiler shims |

---

## Installation (`pixi-build-mojo`)

Add `perno-http` to your `pixi.toml` directly from GitHub (`mojo ==1.3.0.dev2026120718` exact pin):

```toml
[workspace]
name = "my-http-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120718"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>" }
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-http-app
```

---

## Quickstart

```mojo
from perno import StopToken
from perno.io.traits import Io
from perno.service import Service
from perno_http import Body, HttpError, Request, Response, StatusCode


struct HelloService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def __init__(out self):
        pass

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        if req.uri.path().as_span() == "/health".as_bytes():
            _ = req^
            return Response.text("ok")
        _ = req^
        return Response.with_status(
            StatusCode.NOT_FOUND, Body.from_static("not found")
        )


def main():
    _ = HelloService()
```

---

## Documentation

| Guide | Contents |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Installation (`pixi-build-mojo`), three-tier APIs, `Request`/`Response`/`HeaderMap`/`Body`/`Extensions`, and first server & client. |
| **[Architecture & Zero-Alloc Memory](docs/architecture.md)** | `ConnReadSlab`, `ConnWriteBuf`, SIMD scanners (`perno_http.spi`), `H1Parser`, HPACK, `H2Codec`, `DateCache`, and `Extensions`. |
| **[Server, Sharding & Upgrades](docs/server.md)** | `HttpServer`, `MakeService`, `serve_all_shards`, pipelining batch-flush, H2 split writer priority queue, `GOAWAY`, and `UpgradedIo`. |
| **[Pooled Client & Redirects](docs/client.md)** | `ClientBuilder`, `HttpClient`, `ClientConnection`, H1.1 LIFO stale detection, H2 single-flight coalescing, and `RedirectPolicy`. |
| **[Security & Smuggling Defenses](docs/security-and-smuggling.md)** | RFC 9112 smuggling rules, CVE-2023-44487 & CVE-2024-27316 guards, and compile-time linear/Tier-1 safety recipes. |
| **[Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md)** | `SimProactor` DST, `alloc_spy == 0`, ASan/LSan, TSan, live `curl` & `h2spec` interop, `LD-3` seccomp `epoll`, and `.mojoc` gates. |
| **[Benchmarks](docs/benchmarks.md)** | Comparative methodology & reproduction commands (`bench/BENCHMARK_REPORT.md`). |
| **[Compatibility & Packaging](docs/compatibility.md)** | Platform matrix, exact `==1.3.0.dev2026120718` pin policy, stability contract, and 3-step `rattler-build`. |

---

## Runnable Examples

- [`examples/h1_server.mojo`](examples/h1_server.mojo) — HTTP/1.1 keep-alive server + `ClientConnection` roundtrip.
- [`examples/h2_tls_server.mojo`](examples/h2_tls_server.mojo) — HTTP/2 + TLS 1.3 ALPN (`h2`) server & client with `ArcConnectionInfo`.
- [`examples/pooled_client.mojo`](examples/pooled_client.mojo) — Shard-local pooled `HttpClient` (`ClientBuilder`, TLS ALPN, redirects).
- [`examples/upgrade_tunnel.mojo`](examples/upgrade_tunnel.mojo) — `101 Switching Protocols` & `UpgradedIo` split-duplex tunnel.
- [`examples/streaming.mojo`](examples/streaming.mojo) — Chunked `Body.stream` with trailers and `LinearBody` guard.

---

## Build & Verification Commands

```bash
pixi run test-all          # Full unit, DST, interop, compile-fail, cross-compile, docs, prelude & .mojoc suites
pixi run test              # Core HTTP, DST, alloc_spy, sanitizer-lifecycle & curl/h2spec interop tests
pixi run test-alloc-spy    # Strict alloc_spy == 0 steady-state H1.1 & H2 gate
pixi run test-dst          # SimProactor DST (strict_fds=True)
pixi run test-prelude      # Tier-1 <= 55 symbols & zero SPI leak check
pixi run test-compile-fail # Linear Closing* / LinearBody / Tier-1 compile-fail guards
pixi run test-docs         # Compile README.md, docs/*.md fenced snippets & examples/*.mojo
pixi run test-asan         # ASan + UBSan (+ LSan on Linux)
pixi run test-tsan         # TSan multi-shard & H2 split concurrency
pixi run test-mojoc        # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build   # Fresh temp pixi-build-mojo consumer workspace
pixi run format            # Format perno_http, tests, examples & bench
```
