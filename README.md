# Perno-HTTP

[![CI](https://github.com/IbarraSamuel/perno-http/actions/workflows/ci.yml/badge.svg)](https://github.com/IbarraSamuel/perno-http/actions/workflows/ci.yml)
[![Mojo 1.3.0](https://img.shields.io/badge/Mojo-1.3.0-orange)](https://www.modular.com/mojo)
[![Version](https://img.shields.io/badge/Version-1.3.3-informational)](CHANGELOG.md)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20arm64%20%7C%20Linux%20x86__64%20%7C%20Linux%20arm64-lightgrey)](docs/compatibility.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**A fast HTTP/1.1 & HTTP/2 server, pooled client, and protocol engine for Mojo.**

Perno-HTTP gives you a memory-safe, low-latency HTTP stack built on [Perno](https://github.com/IbarraSamuel/perno) and [Perno-TLS](https://github.com/IbarraSamuel/perno-tls). It scales cleanly across CPU cores with built-in protection against request smuggling and flood attacks. If you are building a web API with routing, typed extractors, and middleware, start with [Perno-Web](https://github.com/IbarraSamuel/perno-web) instead.

## Why Perno-HTTP

- **Built for speed:** Reuses connection buffers and inline headers to avoid heap allocations on busy HTTP/1.1 and HTTP/2 paths.
- **Full-featured server:** Serves HTTP/1.1 and HTTP/2 (over TLS ALPN or cleartext `h2c`) across all CPU cores, with streaming bodies, `Upgrade` / `CONNECT` tunnels, and HTTP/2 Extended CONNECT.
- **Smart pooled client:** Reuses HTTP/1.1 connections and multiplexes HTTP/2 requests automatically, with TLS session resumption, redirects, cookies, and streaming multipart uploads.
- **Hardened by default:** Guards against common HTTP/1.1 smuggling and HTTP/2 DoS attacks, prevents leaked connections at compile time, and supports deterministic simulation testing.
- **Pay only for what you use:** Core `perno-http` has no compression or WebSocket native libraries — add them as optional packages whenever you need them.

## Installation

Add `perno-http` to your `pixi.toml` from [Mojo Forge](https://prefix.dev/mojo-forge):

```toml
[workspace]
name = "my-http-app"
version = "0.1.0"
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-http = ">=1.3.3,<1.4"
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-http-app
```

OpenSSL 3.x and CA certificates resolve automatically on macOS Apple Silicon and Linux (`x86_64` and `arm64`). Because precompiled Mojo archives require an exact compiler match, keep `mojo = "==1.3.0"` — see [Compatibility & Packaging](docs/compatibility.md) for details.

### Optional Add-Ons

| Package | What It Adds | Guide |
| :--- | :--- | :--- |
| **`perno-compress`** | Gzip, Deflate, Zlib, Zstd, and Brotli compression plus automatic client decompression | [perno_compress/README.md](perno_compress/README.md) |
| **`perno-ws`** | WebSocket server & client support over HTTP/1.1 and HTTP/2 with compression and heartbeats | [perno_ws/README.md](perno_ws/README.md) |

## Quickstart

### Multi-Shard HTTP Server

Start an HTTP/1.1 and `h2c` server across all CPU cores with graceful shutdown on `SIGINT`/`SIGTERM`:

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

Fetch a URL with automatic TLS 1.3 + HTTP/2 negotiation, redirects, and safe connection-pool cleanup:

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

## Performance at a Glance

Measured on Apple Silicon M1 (4 P-cores, Mojo `1.3.0`, `-O3`, zero errors):

- **HTTP/1.1 plaintext (4 cores, pipelined):** `2.29M RPS` (vs. `2.11M` Actix, `1.78M` fasthttp, `638k` Hyper).
- **HTTP/2 over TLS 1.3 (4 cores):** `728k RPS` (vs. `458k` Hyper, `286k` nghttp2, `139k` Go `net/http`).
- **Pooled client over HTTP/2 TLS 1.3:** `247k RPS` with `106.5 µs` p99 (vs. `166k` Rust, `120k` Go).

See [Benchmarks](docs/benchmarks.md) and the [full benchmark report](bench/BENCHMARK_REPORT.md) for all 9 workloads, methodology, and reproduction commands.

## The Perno Ecosystem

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

| Package | Role | Best For |
| :--- | :--- | :--- |
| [**`perno`**](https://github.com/IbarraSamuel/perno) | Async runtime | Custom network servers, RPC engines, deterministic testing, and parallel compute |
| [**`perno-tls`**](https://github.com/IbarraSamuel/perno-tls) | Transport security | Adding TLS 1.2/1.3, mTLS, ALPN, and hot certificate reloads to TCP streams |
| [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) *(this repo)* | Protocol engine | High-speed HTTP/1.1 and HTTP/2 servers, pooled clients, and raw protocol codecs |
| [**`perno-web`**](https://github.com/IbarraSamuel/perno-web) | Web framework | REST APIs, routing, typed extractors, middleware, WebSockets, SSE, and auth |

## Documentation & Resources

Perno-HTTP keeps its everyday server and client API in `perno_http`, low-level protocol parsers and wire helpers in `perno_http.spi`, and runtime diagnostics in `perno_http.experimental`. See [Compatibility & Packaging](docs/compatibility.md) for the full stability contract.

- **Guides**
  - [Getting Started](docs/getting-started.md) — Core request/response types, URI handling, and your first server and client.
  - [Examples](examples/README.md) — 6 runnable examples covering HTTP/1.1, HTTP/2 TLS, pooled clients, upgrades, streaming, cookies, and multipart.
- **Deep Dives**
  - [Server, Sharding & Upgrades](docs/server.md) — Multi-shard serving, HTTP/1.1 and HTTP/2 drivers, raw upgrades, and Extended CONNECT.
  - [Pooled Client, Cookies & Multipart](docs/client.md) — Connection pooling, redirects, cookies, and streaming uploads.
  - [Architecture & Memory](docs/architecture.md) — Buffer recycling, inline headers, streaming bodies, and protocol parsers.
  - [Security & Smuggling Defenses](docs/security-and-smuggling.md) — Request-smuggling hardening, HTTP/2 flood limits, and compile-time safety guards.
  - [Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md) — Deterministic simulation, allocation checks, sanitizers, and interop tests.
  - [Benchmarks](docs/benchmarks.md) — Methodology, reproduction commands, and [full report](bench/BENCHMARK_REPORT.md).
  - [Compatibility & Packaging](docs/compatibility.md) — Supported platforms, version pinning, full API list, and Conda packaging.
- **Optional Add-On Packages**
  - [`perno-compress`](perno_compress/README.md) — HTTP and WebSocket compression (`zstd`, `brotli`, `gzip`, `deflate`, `zlib`).
  - [`perno-ws`](perno_ws/README.md) — WebSockets over HTTP/1.1 and HTTP/2 with compression and heartbeats.
- **For AI Coding Agents & Contributors**
  - [`AGENTS.md`](AGENTS.md) — Concise guide for AI coding agents consuming or contributing to `perno-http` (also referenced by [`CLAUDE.md`](CLAUDE.md)).
  - [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md)

## Development

```bash
pixi install --frozen
pixi run --frozen test-all
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full test, sanitizer, sibling-package, and formatting workflow.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). To report security issues, see [SECURITY.md](SECURITY.md).
