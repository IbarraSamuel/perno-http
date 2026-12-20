# Perno-HTTP

[![CI](https://github.com/IbarraSamuel/perno-http/actions/workflows/ci.yml/badge.svg)](https://github.com/IbarraSamuel/perno-http/actions/workflows/ci.yml)
[![Mojo 1.3.0](https://img.shields.io/badge/Mojo-1.3.0-orange)](https://www.modular.com/mojo)
[![Version](https://img.shields.io/badge/Version-0.2.0-informational)](CHANGELOG.md)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20arm64%20%7C%20Linux%20x86__64%20%7C%20Linux%20arm64-lightgrey)](docs/compatibility.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Zero-allocation HTTP/1.1 & HTTP/2 multi-shard server, pooled client, and Sans-I/O SIMD protocol engine for Mojo.**

Perno-HTTP gives Mojo services and frameworks a fast, memory-safe HTTP/1.1 and HTTP/2 stack built on [**Perno**](https://github.com/IbarraSamuel/perno) and [**Perno-TLS**](https://github.com/IbarraSamuel/perno-tls) — scaling shared-nothing across CPU cores with RFC 9112/9113 smuggling and DoS hardening, deterministic simulation testing (`SimProactor`), and opt-in compression and WebSocket sibling packages.

> **Building a web API with routing, typed extractors, and middleware?** Start with [**Perno-Web**](https://github.com/IbarraSamuel/perno-web) (built directly on `perno-http`).

## Features

- **Zero steady-state heap allocations:** Recycled connection slabs, inline header storage, and batched refcounts achieve `alloc_spy == 0` across HTTP/1.1 and HTTP/2 hot paths.
- **Multi-shard HTTP/1.1 & HTTP/2 server:** Unified TLS 1.3 ALPN (`h2` / `http/1.1`) and `h2c` prior knowledge, pipelined batch-flush, streaming `BodyChannel`, raw `101 Upgrade` / `CONNECT`, and RFC 8441 HTTP/2 Extended CONNECT.
- **Shard-local pooled HTTP client:** Lock-free HTTP/1.1 LIFO pooling, HTTP/2 single-flight multiplexing, TLS 1.3 session resumption, opt-in RFC 6265 `CookieJar`, streaming `MultipartForm`, and RFC-compliant redirects.
- **SIMD Sans-I/O codecs & wire helpers (`perno_http.spi`):** Portable SIMD scanners, incremental HTTP/1.1, HPACK, HTTP/2, and Multipart codecs plus RFC 9110/6265 date, range, ETag, cookie, and query helpers.
- **Hardened & deterministic by design:** RFC 9112/9113 smuggling and CVE-2023-44487 / CVE-2024-27316 flood defenses, compile-time linear connection guards (`Closing*`), and full `SimProactor` DST support.
- **Zero-leakage modular siblings:** Core `perno-http` never pulls `zstd` or `libbrotli*`; opt into [`perno-compress`](perno_compress/README.md) or [`perno-ws`](perno_ws/README.md) only when needed.

## Installation

Add `perno-http` to your `pixi.toml` (requires exact `mojo ==1.3.0` for `.mojoc` IR compatibility; supported on macOS ARM64, Linux `x86_64`, and Linux ARM64):

```toml
[workspace]
name = "my-http-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.0" }
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-http-app
```

OpenSSL 3.x and CA certificates resolve automatically via Pixi. See [docs/compatibility.md](docs/compatibility.md) for platform details, exact upstream pins, and local `rattler-build` packaging.

### Optional Sibling Packages

Core `perno-http` stays free of native compression and WebSocket dependencies. Opt in from the same repository with `subdirectory`:

| Package | Subdirectory | Provides | Guide |
| :--- | :--- | :--- | :--- |
| **`perno-compress`** | `perno_compress` | Pure-Mojo DEFLATE/Gzip/Zlib + lazy `libzstd`/`libbrotli` + `DecompressionClientLayer` | [perno_compress/README.md](perno_compress/README.md) |
| **`perno-ws`** | `perno_ws` | RFC 6455 WebSockets over H1 & RFC 8441 H2, RFC 7692 `permessage-deflate`, `WsHeartbeat`, `WsClient` | [perno_ws/README.md](perno_ws/README.md) |

## Quickstart

### Multi-Shard HTTP Server

Serves HTTP/1.1 and `h2c` across all CPU shards with graceful `SIGINT`/`SIGTERM` shutdown:

```mojo
from perno import Runtime, RuntimeConfig, SockAddr
from perno_http import (
    Body,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    http_service_fn,
)


def handle(var req: Request) -> Response:
    if req.uri.path_span() == "/health".as_bytes():
        _ = req^
        return Response.text("ok")
    _ = req^
    return Response.with_status(
        StatusCode.NOT_FOUND, Body.from_static("not found")
    )


def main() raises:
    with Runtime[](RuntimeConfig(enable_signal_handler=True)) as rt:
        var srv = HttpServer(ServerConfig())
        srv.serve_all_shards(
            rt[], SockAddr.loopback(8080), http_service_fn(handle)
        )
```

### Pooled HTTPS / HTTP/2 Client

Negotiates TLS 1.3 + ALPN (`h2` / `http/1.1`) automatically with linear connection-pool teardown:

```mojo
from perno import FiberIo, run
from perno_http import ClientBuilder


def main() raises:
    def _fetch(mut io: FiberIo[]) raises -> Bool:
        var client = (
            ClientBuilder()
            .follow_redirects(max_redirects=5)
            .build_local(io)
        )
        with client^.closing(io) as cli:
            var resp = cli.get(io, String("https://example.com/"))
            var body = resp.take_body().collect(io)
            print(resp.status, len(body))
        return True

    _ = run(_fetch)
```

## Performance Highlights

Measured on Apple M1 (4 P-cores, Mojo `1.3.0` `-O3`, OpenSSL 3.x, `0` errors across all workloads; full 9-workload tables, streaming/TLS trade-offs, and reproduction commands in [docs/benchmarks.md](docs/benchmarks.md) and [bench/BENCHMARK_REPORT.md](bench/BENCHMARK_REPORT.md)):

| Workload | `perno-http` (`-O3`) | Rust (`hyper` / `actix`) | Go (`fasthttp` / `net/http`) | C (`nghttp2`) |
| :--- | :---: | :---: | :---: | :---: |
| **H1.1 Plaintext (1-Core P=1)** | **`268,599 RPS`** | `222,701` / `200,350` | `217,098` / `118,067` | — |
| **H1.1 Plaintext (4-Core P=16)** | **`2,290,357 RPS`** | `637,870` / `2,113,560` | `1,783,967` / `274,531` | — |
| **H2 Multiplexed (TLS 1.3 ALPN `h2`, 4-Core)** | **`727,920 RPS`** | `457,782` (`hyper`) | `139,173` (`net/http`) | `286,122` |
| **H2 Multiplexed (`h2c` Prior Knowledge, 4-Core)** | **`757,116 RPS`** | `532,299` (`hyper`) | `147,625` (`net/http`) | `304,850` |
| **Pooled Client H2 TLS 1.3 (`16` conns)** | **`246,749 RPS`** (`106.5 µs` p99) | `165,635` (`173.9 µs` p99) | `120,054` (`433.8 µs` p99) | — |

## Perno Ecosystem

```mermaid
flowchart BT
    perno["perno (Async I/O, Fibers, DST, Compute)"]
    tls["perno-tls (OpenSSL 3.x TLS 1.2/1.3)"]
    http["perno-http (HTTP/1.1 & HTTP/2 Engine)"]
    web["perno-web (Web Framework)"]

    perno --> tls
    perno --> http
    tls --> http
    http --> web
    tls --> web
    perno --> web

    compute["perno-compute (opt-in)"] -.-> perno
    compress["perno-compress (opt-in)"] -.-> http
    ws["perno-ws (opt-in)"] -.-> http
    mojn["perno-web-mojn (opt-in)"] -.-> web
```

| Package | Layer | Use When You Need | Optional Siblings |
| :--- | :--- | :--- | :--- |
| [**`perno`**](https://github.com/IbarraSamuel/perno) | Async Runtime | Thread-per-core `io_uring`/`kqueue`/`epoll`, stackful fibers, DST (`SimProactor`), sync primitives | [`perno-compute`](https://github.com/IbarraSamuel/perno/tree/main/perno_compute), [`perno-gpu`](https://github.com/IbarraSamuel/perno/tree/main/perno_gpu) |
| [**`perno-tls`**](https://github.com/IbarraSamuel/perno-tls) | Transport Security | Zero-alloc OpenSSL 3.x TLS 1.2/1.3, mTLS, ALPN, SNI hot reload, `MaybeTlsStream` | — |
| [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) *(this repo)* | Protocol Engine | Raw HTTP/1.1 & HTTP/2 multi-shard server, pooled client, Sans-I/O SIMD codecs | [`perno-compress`](perno_compress/README.md), [`perno-ws`](perno_ws/README.md) |
| [**`perno-web`**](https://github.com/IbarraSamuel/perno-web) | Web Framework | Radix routing, typed extractors, middleware, JSON, WS/SSE, OpenAPI 3.1, auth, metrics | [`perno-web-mojn`](https://github.com/IbarraSamuel/perno-web/tree/main/perno_web_mojn) |

## API Stability

- **Tier 1 (`perno_http`):** Curated application prelude (`55` symbols, CI-gated `<= 55`) — `HttpServer`, `HttpClient`, `ClientBuilder`, `Request`/`Response`/`Body`/`HeaderMap`, `UpgradedIo`, and linear `Closing*` guards.
- **Tier 2 (`perno_http.spi`):** Sans-I/O SIMD codecs (`H1Parser`, `H2Codec`, HPACK, Multipart), RFC 8441 Extended CONNECT (`H2StreamIo`), RFC 6265 `CookieJar`, and RFC 9110/6265 wire helpers.
- **Tier 3 (`perno_http.experimental`):** Opt-in shard-local runtime diagnostics (`HttpRuntimeStats`).

See [docs/compatibility.md](docs/compatibility.md) for the complete symbol inventory and stability contract.

## Documentation & Examples

| Guide | Topic |
| :--- | :--- |
| [Getting Started](docs/getting-started.md) | Installation, core primitives, `Uri` spans, and first server & client |
| [Server, Sharding & Upgrades](docs/server.md) | Multi-shard `serve_all_shards`, H1/H2 drivers, `UpgradedIo`, RFC 8441 Extended CONNECT |
| [Pooled Client, Cookies & Multipart](docs/client.md) | `ClientBuilder`, H1/H2 pooling, redirects, `CookieJar`, and `MultipartForm` |
| [Architecture & Zero-Alloc Memory](docs/architecture.md) | Slab recycling, inline `HeaderMap`, `BodyChannel`, SIMD codecs, and sibling boundary |
| [Security & Smuggling Defenses](docs/security-and-smuggling.md) | RFC 9112/9113 hardening, CVE-2023-44487 / CVE-2024-27316, and linear safety guards |
| [Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md) | `SimProactor` DST, `alloc_spy == 0`, ASan/TSan, `curl`/`h2spec`, and Docker seccomp |
| [Benchmarks](docs/benchmarks.md) | Methodology, reproduction commands, and [full report](bench/BENCHMARK_REPORT.md) |
| [Compatibility & Packaging](docs/compatibility.md) | Platform matrix, exact `==1.3.0` pin policy, full API surface, and `rattler-build` |
| [Changelog](CHANGELOG.md) & [Contributing](CONTRIBUTING.md) | Release history and contributor verification matrix |

Every example is standalone and copy-pasteable into any Pixi project (or run directly from a repo checkout via `pixi run mojo run --Werror -I . examples/h1_server.mojo`):

| Example | Demonstrates |
| :--- | :--- |
| [`examples/h1_server.mojo`](examples/h1_server.mojo) | HTTP/1.1 keep-alive server, shard-aware `MakeService`, `on_shard_shutdown`, and `ClientConnection` |
| [`examples/h2_tls_server.mojo`](examples/h2_tls_server.mojo) | HTTP/2 + TLS 1.3 ALPN (`h2`) server & client with `ArcConnectionInfo` |
| [`examples/pooled_client.mojo`](examples/pooled_client.mojo) | Pooled `HttpClient` over TLS ALPN and plaintext `no_tls()` with redirects |
| [`examples/upgrade_tunnel.mojo`](examples/upgrade_tunnel.mojo) | HTTP/1.1 `101 Switching Protocols` preserving `req.extensions` and split `UpgradedIo` |
| [`examples/streaming.mojo`](examples/streaming.mojo) | Streaming `BodyChannel` with trailers, `peer_stop_token()`, and `LinearBody` |
| [`examples/v02_cookies_multipart_h2_connect.mojo`](examples/v02_cookies_multipart_h2_connect.mojo) | `SimProactor` showcase: `CookieJar`, streaming `MultipartForm`, and RFC 8441 Extended CONNECT |

## Development

```bash
pixi install --frozen
pixi run --frozen test-all
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full test, sanitizer, `alloc_spy`, sibling, and formatting command matrix.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). To report security issues, see [SECURITY.md](SECURITY.md).
