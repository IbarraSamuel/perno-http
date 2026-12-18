# Perno-HTTP

**Perno-HTTP** (`perno_http`) is a production-ready, high-performance **HTTP/1.1 and HTTP/2 protocol engine** for Mojo built on [**Perno**](https://github.com/IbarraSamuel/perno) (`d839428eb5e2684244b9b1ed4fa287af25576ca0`) and [**Perno-TLS**](https://github.com/IbarraSamuel/perno-tls) (`cac2fa978261487ae4610eb13d381228838d7d36`), targeting exact Mojo **`==1.3.0`**.

- **Zero steady-state heap allocations (`alloc_spy == 0`):** Compact message types (`Request <= 1152 B`, `Response <= 1024 B`, `Body <= 256 B`, `HeaderMap <= 800 B` with `12` `MaybeUninit` inline slots and `75` interned `HeaderId` tags, `Extensions == 8 B` empty), `ConnReadSlab` (`BytesMut.writable_spare_span`/`commit_written`/`reclaim_if_unique`), batched-refcount H1 head parsing (`BytesMut.split_to_batch` — 1 atomic RMW/request), `ConnWriteBuf`, O(1) `H2StreamIndexMap`, and recycled HPACK scratch buffers.
- **SIMD Sans-I/O Codecs, Multipart & RFC Wire Helpers (`perno_http.spi`):** Delegates core scans to `perno.bytes` SIMD (`memchr`, `find_crlf`, `find_crlf_crlf`, `find_subslice`, `ascii_to_lower`) plus `pack_bits`/`ctz` `find_cr_or_lf` and `scan_header_name_end`, full RFC 7541 HPACK + RFC 9113 HTTP/2 + RFC 8441 Extended CONNECT codecs, Sans-I/O `MultipartParser` + streaming `MultipartForm` upload encoder, RFC 6265 `CookieJar`, and shared RFC 9110/6265 wire helpers (`parse_http_date`, `format_imf_fixdate`, `Range`, `ETag`, `Accept-Encoding`/`MediaType`, `Cookie`/`SameSite`, `percent_decode_span`, `QueryPairIter`, `validate_header_value`).
- **Hardened HTTP/1.1 & HTTP/2 Servers:** Unified `MaybeTlsStream[TcpStream]` driver with ALPN (`h2` / `http/1.1`) via zero-alloc `selected_alpn()`, `h2c` prior knowledge, `ShardedTcpListener` multi-shard serving (`Runtime.serve_service_all_shards`) with canonical `perno.service.{MakeService, SharedMakeService, LayeredMakeService}` (`shard_idx` + `on_shard_shutdown`), buffered H1 `Body.full` fast-path, pipelined batch-flush, 64 KiB streaming coalescing, deferred `100-continue`, UAF-safe `H1ServerBodyLease`, `BodyChannel`, raw `101 Upgrade` / `CONNECT` via `UpgradedIo` (`SplittableStream` `into_split(io)` + `read_with` + preserved `req.headers`/`req.extensions`), **RFC 8441 HTTP/2 Extended CONNECT** (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, `:protocol`, `H2ExtendedConnectProtocol`, `H2StreamIo`), dual-ring control-priority H2 writer with `HEADERS`+`DATA` coalescing, two-phase `GOAWAY` + RFC 9113 §6.8 half-close linger, `DateCache` (`io.io_wall_now_ns()`), and RFC 9112/9113 smuggling + CVE-2023-44487 + CVE-2024-27316 defenses.
- **Shard-Local Pooled `HttpClient` & `ClientConnection`:** Lock-free per-shard H1.1 LIFO idle pool with `probe_idle_healthy(io)` (live OS + DST + non-destructive TLS 1.3 `NewSessionTicket` absorption), H2 multiplexed pool (single-flight coalescing, leader cancellation resilience, ALPN fallback, immediate `GOAWAY` eviction, clean `close()` `GOAWAY` + `shutdown_write`), `ClientConnection.send_upgrade(...)` & `H2ClientConn.open_extended_connect(...)`, `ClientBuilder.no_tls()`, opt-in RFC 6265 `.cookie_store(True)` / `.cookie_jar(...)`, shared `TlsConnector` (`.with_shard_local_cache()`), Tier-1 `LimitsConfig`/`H2SettingsConfig` on `ClientConfig`, single-deadline `TlsConnector.connect_addr`, and opt-in RFC-compliant redirects.
- **Optional Zero-Leakage Sibling Packages (Same Monorepo, Opt-In):**
  - **[`perno_compress/`](perno_compress/README.md)** (`perno-compress 0.2.0`): Pure-Mojo pooled DEFLATE/Gzip/Zlib + lazy `OwnedDLHandle` Zstd (`libzstd.1`, default level 3, `windowLogMax=23`) & Brotli (`libbrotlicommon.1` + `libbrotlienc.1` + `libbrotlidec.1`, default quality 4, shard-local arena `alloc_spy == 0` with large-window fallback) + `DecompressionLimits` + `DecompressionClientLayer`. Core `perno-http` remains 100% free of `zstd` and `libbrotli*`.
  - **[`perno_ws/`](perno_ws/README.md)** (`perno-ws 0.2.0`): RFC 6455 WebSocket engine (`WsFrameCodec`, `WebSocket`, `WsReadHalf`/`WsWriteHalf` over both H1 `UpgradedIo` and RFC 8441 H2 `H2StreamIo`), RFC 7692 `permessage-deflate` over pure-Mojo DEFLATE, DST-deterministic `WsHeartbeat`, and `WsClient` (H1.1 `101` + H2 Extended CONNECT).
- **Zero Ambient TLS (`LD-5`), Clean Facades & Deterministic Simulation (`SimProactor`):** Zero internal `perno.*`/`perno_tls.*` imports anywhere in `perno_http/`; every async API threads `io: I` and `StopToken` explicitly and reads clocks from `io.io_now_ns()` / `io.io_wall_now_ns()`.

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols | Scope |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_http` | `HttpServer`, `ClosingHttpConnection`, `ServerConfig`, `H2SettingsConfig`, `LimitsConfig`, `MakeService`, `SharedMakeService`, `LayeredMakeService`, `http_service_fn`, `HttpClient`, `ClosingClient`, `ClientConfig`, `ClientBuilder`, `ClientConnection`, `Request`, `Response`, `Body`, `BodyChannel`, `BodyStream`, `BodyEvent`, `LinearBody`, `HeaderMap`, `HeaderId`, `Uri`, `Method`, `StatusCode`, `Version`, `Extensions`, `ArcConnectionInfo`, `DateCache`, `UpgradedIo`, `ClosingUpgradedIo`, `HttpError` (`55` symbols, `<= 55` gated) | Zero vtables, linear `Closing*` guards, `alloc_spy == 0` steady-state |
| **Tier 2** *(Systems Interface)* | `perno_http.spi` | `H1Parser`, `H1Encoder`, `H1Head`, `H1Limits`, `H2Codec`, `H2Config`, `H2FrameHeader`, `H2ExtendedConnectProtocol`, `H2StreamIo`, `H2ClientConn`, `H1ClientConn`, `HpackDecoder`, `HpackEncoder`, `HpackDynamicTable`, `BodySender`, `NoopUpgradeHandler`, `CookieJar`, `CookieJarConfig`, `MultipartParser`, `MultipartLimits`, `MultipartForm`, `MultipartPart`, `HTTP_DEFAULT_FIBER_STACK_BYTES`, SIMD scanners, and RFC 9110/6265 wire helpers (`parse_http_date`, `format_imf_fixdate`, `parse_byte_range`, `etag_*`, `parse_accept_encoding`, `parse_media_type`, `Cookie`, `percent_decode_span`, `QueryPairIter`, `validate_header_value`) | Sans-I/O SIMD codecs, RFC 8441 H2 Extended CONNECT, RFC 6265 `CookieJar`, Sans-I/O Multipart & RFC wire helpers |
| **Tier 3** *(Experimental)* | `perno_http.experimental` | `HttpRuntimeStats` | Opt-in shard-local diagnostic counters |
| **Internal** | `perno_http._compat` | `PERNO_HTTP_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT` | Isolated Mojo compiler/stdlib shims |

---

## Installation (`pixi-build-mojo`)

Add `perno-http` to your `pixi.toml` directly from GitHub (`mojo ==1.3.0` exact pin):

```toml
[workspace]
name = "my-http-app"
version = "0.2.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>" }
# Optional sibling packages (opt-in — core perno-http never pulls zstd/libbrotli*):
# perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_compress" }
# perno-ws = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_ws" }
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
from perno.service import Service
from perno.spi import Io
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
        if req.uri.path_span() == "/health".as_bytes():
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

## Benchmarks (`Mojo 1.3.0 (421b1046)`)

Measured on Apple M1 (`macOS 27.2.1`, `2026-12-18`, `-O3 --Werror` / `--release`, `OpenSSL 3.6.5`, `rustc 1.100.1`, `go 1.27.5`, `clang 21.0.0`, `0` errors across all workloads; full methodology and tables in [docs/benchmarks.md](docs/benchmarks.md) and [`bench/BENCHMARK_REPORT.md`](bench/BENCHMARK_REPORT.md)):

| Workload | `perno-http` (`-O3`) | Rust (`hyper` / `actix`) | Go (`fasthttp` / `net/http`) | C (`nghttp2` / `picohttpparser`) |
| :--- | :---: | :---: | :---: | :---: |
| **H1.1 Plaintext (1-Core P=1)** | **`268,599 RPS`** | `222,701` / `200,350` | `217,098` / `118,067` | — |
| **H1.1 Plaintext (4-Core P=16)** | **`2,290,357 RPS`** | `637,870` / `2,113,560` | `1,783,967` / `274,531` | — |
| **H1.1 TLS 1.3 (4-Core, `TLS_AES_128_GCM_SHA256`)** | `177,144 RPS` | `164,394` / `180,214` | `174,900` / `145,239` | — |
| **H2 Multiplexed (TLS 1.3 ALPN `h2`, 4-Core)** | **`727,920 RPS`** | `457,782` (`hyper`) | `139,173` (`net/http`) | `286,122` (`nghttp2`) |
| **H2 Multiplexed (`h2c` Prior Knowledge, 4-Core)** | **`757,116 RPS`** | `532,299` (`hyper`) | `147,625` (`net/http`) | `304,850` (`nghttp2`) |
| **Streaming 64 KiB (4 × 16 KiB Chunked, 4-Core)** | `71,215 req/s` | `69,917` (`hyper`) | `84,911` / `42,268` | — |
| **Pooled Client H1.1 Plain (`16` conns)** | `175,844 RPS` | `134,819` (`hyper`) | `187,417` / `86,827` | — |
| **Pooled Client H2 TLS 1.3 (`16` conns)** | **`246,749 RPS`** (`106.5 µs` p99) | `165,635` (`173.9 µs` p99) | `120,054` (`433.8 µs` p99) | — |
| **SIMD Scanner (`find_crlf_crlf`) / `H1Parser`** | **`24.99 GB/s`** / `0.789 GB/s` | `3.39 GB/s` (`httparse`, span-only) | — | `2.75 GB/s` (`pico`, ptr-only) |

---

## Documentation

| Guide | Contents |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Installation (`pixi-build-mojo`), three-tier APIs, `Request`/`Response`/`HeaderMap`/`Body`/`Extensions`, `Uri` spans, and first server & client. |
| **[Architecture & Zero-Alloc Memory](docs/architecture.md)** | Compact struct sizes, `ConnReadSlab` + `BytesBatch`, `ConnWriteBuf`, `HeaderMap` (`12` inline / `75` tags), `BodyChannel`, `H1ServerBodyLease`, SIMD & RFC wire helpers (`perno_http.spi`), `CookieJar`, `MultipartParser`/`MultipartForm`, HPACK, `H2Codec` (`H2StreamIndexMap`, RFC 8441), `DateCache`, and zero-leakage sibling boundary. |
| **[Server, Sharding & Upgrades](docs/server.md)** | `HttpServer`, `ShardedTcpListener` (`serve_all_shards`), canonical `MakeService`/`LayeredMakeService` + `on_shard_shutdown`, H1 buffered/pipelined/deferred-100-continue, H2 split writer & `GOAWAY` linger, `UpgradedIo` (`into_split(io)` + `read_with`), and RFC 8441 Extended CONNECT (`H2StreamIo`). |
| **[Pooled Client, Cookies & Multipart](docs/client.md)** | `ClientBuilder` (`no_tls()`, Tier-1 limits/H2 settings, `.cookie_store()`/`.cookie_jar()`), `HttpClient`, `ClientConnection` (`send_upgrade`, RFC 8441 `open_extended_connect`), `probe_idle_healthy(io)`, H2 single-flight coalescing, `MultipartForm`, and `RedirectPolicy`. |
| **[Perno-Compress Sibling Guide](perno_compress/README.md)** | Pure-Mojo DEFLATE/Gzip/Zlib + RFC 7692 sync-flush, lazy versioned `libzstd` (level 3) & `libbrotli` (quality 4 + slab arena `alloc_spy == 0`), `DecompressionLimits`, and `DecompressionClientLayer`. |
| **[Perno-WS Sibling Guide](perno_ws/README.md)** | RFC 6455 `WebSocket` over H1 `UpgradedIo` + H2 `H2StreamIo`, RFC 7692 `permessage-deflate`, virtual-clock `WsHeartbeat`, and `WsClient` (H1 `101` + RFC 8441 H2 Extended CONNECT). |
| **[Security & Smuggling Defenses](docs/security-and-smuggling.md)** | RFC 9110/9112/9113 smuggling & URI/Host/HPACK rules, CVE-2023-44487 & CVE-2024-27316 guards, `H1ServerBodyLease` UAF safety, and compile-time linear/Tier-1 safety recipes. |
| **[Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md)** | `SimProactor` DST, `alloc_spy == 0`, ASan/LSan, TSan, live `curl` & `h2spec` interop, `LD-3` seccomp `epoll`, and `.mojoc` gates. |
| **[Benchmarks](docs/benchmarks.md)** | Comparative methodology & reproduction commands (`bench/BENCHMARK_REPORT.md`). |
| **[Compatibility & Packaging](docs/compatibility.md)** | Platform matrix, exact `==1.3.0` pin policy, stability contract, and 3-step `rattler-build`. |

---

## Runnable Examples

- [`examples/h1_server.mojo`](examples/h1_server.mojo) — HTTP/1.1 keep-alive server with shard-aware `MakeService`/`on_shard_shutdown`, `Uri.path_span()`, `parse_http_date`, and `ClientConnection`.
- [`examples/h2_tls_server.mojo`](examples/h2_tls_server.mojo) — HTTP/2 + TLS 1.3 ALPN (`h2`) server & client with `ArcConnectionInfo` and web security `HeaderId` tags.
- [`examples/pooled_client.mojo`](examples/pooled_client.mojo) — Shard-local pooled `HttpClient` (`ClientBuilder`, TLS ALPN, redirects, plus plaintext `no_tls()`).
- [`examples/upgrade_tunnel.mojo`](examples/upgrade_tunnel.mojo) — `101 Switching Protocols` preserving `req.headers`/`req.extensions` + `UpgradedIo` `into_split(io)` & `read_with`/`write_with`.
- [`examples/streaming.mojo`](examples/streaming.mojo) — Live `BodyChannel.open(io)` streaming with `BodySender` trailers/`peer_stop_token()` and `LinearBody` guard.
- [`examples/v02_cookies_multipart_h2_connect.mojo`](examples/v02_cookies_multipart_h2_connect.mojo) — v0.2.0 core showcase under `SimProactor`: RFC 6265 `CookieJar` across redirects, streaming `MultipartForm` upload + Sans-I/O `MultipartParser`, and RFC 8441 HTTP/2 Extended CONNECT (`H2ExtendedConnectProtocol` + `H2StreamIo`).

---

## Build & Verification Commands

```bash
pixi run test-all          # Full unit, DST, interop, compile-fail, cross-compile, docs, prelude & .mojoc suites
pixi run test              # Core HTTP, DST, alloc_spy, sanitizer-lifecycle & curl/h2spec interop tests
pixi run test-alloc-spy    # Strict alloc_spy == 0 steady-state H1.1, H2, UpgradedIo split & batched H1 parse gate
pixi run test-dst          # SimProactor DST (strict_fds=True)
pixi run test-prelude      # Tier-1 <= 55 symbols & zero SPI leak check
pixi run test-zero-leakage # Verify core perno-http has zero zstd/libbrotli/sibling leakage
pixi run test-compile-fail # Linear Closing* / LinearBody / BodySender / Tier-1 compile-fail guards
pixi run test-docs         # Compile README.md, docs/*.md fenced snippets & examples/*.mojo
pixi run test-asan         # ASan + UBSan (+ LSan on Linux)
pixi run test-tsan         # TSan multi-shard & H2 split concurrency
pixi run test-mojoc        # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build   # Fresh temp pixi-build-mojo consumer workspace
pixi run -e compress test-compress # Optional perno_compress sibling suite (incl. alloc_spy == 0 & CLI interop)
pixi run -e ws test-ws             # Optional perno_ws sibling suite (RFC 6455/7692/8441 + WsHeartbeat DST)
pixi run format            # Format perno_http, perno_compress, perno_ws, tests, examples & bench
```
