# AGENTS.md — Perno-HTTP (`perno_http`)

Guide for AI coding agents **consuming** `perno-http` in Mojo applications and **contributing** to this repository.

## 1. Package Overview & Ecosystem Selection

`perno-http` is a zero-allocation, multi-shard HTTP/1.1 & HTTP/2 server, pooled client, and Sans-I/O SIMD protocol engine built on `perno` and `perno-tls`.

| Package | Repo | Use When You Need |
| :--- | :--- | :--- |
| **`perno`** | `IbarraSamuel/perno` | Custom TCP/UDP/Unix/file/subprocess async I/O, DST, or parallel compute |
| **`perno-tls`** | `IbarraSamuel/perno-tls` | TLS 1.2/1.3, mTLS, ALPN, SNI hot reload, `MaybeTlsStream` |
| **`perno-http`** *(this repo)* | `IbarraSamuel/perno-http` | Raw HTTP/1.1 & HTTP/2 server, pooled client, Sans-I/O SIMD codecs |
| **`perno-web`** | `IbarraSamuel/perno-web` | Web framework: routing, typed extractors, middleware, JSON, WS/SSE, OpenAPI 3.1, auth |

Optional siblings inside this repo (NEVER leak into core `perno-http`):
- [`perno_compress/AGENTS.md`](perno_compress/AGENTS.md) — DEFLATE/Gzip/Zlib + lazy `libzstd`/`libbrotli` + `DecompressionClientLayer`.
- [`perno_ws/AGENTS.md`](perno_ws/AGENTS.md) — RFC 6455 / RFC 7692 / RFC 8441 WebSocket engine & client.

## 2. Installation & Environment Constraints

```toml
[workspace]
name = "my-http-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3" }
```

- **Exact compiler pin:** `.mojoc` archives require `mojo ==1.3.0`. Never replace `==1.3.0` with ranges.
- **Supported platforms:** `osx-arm64`, `linux-64`, `linux-aarch64`. OpenSSL 3.x and CA certificates resolve automatically via Pixi.
- **Linux containers / seccomp:** Set `PERNO_ALLOW_EPOLL_FALLBACK=1` if `io_uring_setup` is blocked.

## 3. Consumer Guide — Public API & Imports

- **Tier 1 (`from perno_http import ...`)** — curated prelude (`55/55` cap):
  - Server & services: `HttpServer`, `ClosingHttpConnection`, `ServerConfig`, `H2SettingsConfig`, `LimitsConfig`, `UpgradeHandler`, `MakeService`, `SharedMakeService`, `LayeredMakeService`, `FnService`, `TryFnService`, `http_service_fn`, `try_http_service_fn`.
  - Client & pool: `HttpClient`, `ClosingClient`, `ClientHandle`, `ClientConfig`, `ClientBuilder`, `ClientConnection`, `ClosingClientConnection`, `ClientConnectionHandle`, `PoolConfig`, `PoolKey`, `RedirectPolicy`, `TimeoutConfig`.
  - HTTP messages & bodies: `Request`, `RequestBuilder`, `Response`, `ResponseBuilder`, `Body`, `BodyChannel`, `BodyEvent`, `BodyStream`, `LinearBody`, `HeaderId`, `HeaderEntry`, `HeaderMap`, `Uri`, `Method`, `StatusCode`, `Version`, `Extensions`, `ConnectionInfo`, `ArcConnectionInfo`, `DateCache`.
  - Upgrades & errors: `UpgradedIo`, `ClosingUpgradedIo`, `UpgradedReadHalf`, `UpgradedWriteHalf`, `ClosingUpgradedReadHalf`, `ClosingUpgradedWriteHalf`, `HttpError`, `HttpErrorCode`, `H2ErrorCode`, `PERNO_HTTP_VERSION`.
- **Tier 2 (`from perno_http.spi import ...`)** — Sans-I/O SIMD codecs (`H1Parser`, `H1Encoder`, `HpackDecoder`, `HpackEncoder`, `H2Codec`, `H2FrameHeader`, `MultipartForm`), RFC 8441 Extended CONNECT (`H2StreamIo`, `H2ExtendedConnectProtocol`), RFC 6265 `CookieJar`, and RFC 9110/6265 wire helpers.
- **Tier 3 (`from perno_http.experimental import ...`)** — `HttpRuntimeStats`.
- **DO NOT IMPORT** private `perno_http._compat`, `perno_http._*`, or internal upstream modules (`perno.core.*`, etc.). Import strictly from public facades (`perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls`).

## 4. Consumer Guide — Essential Patterns

- **Multi-shard server:** Use `with Runtime[](RuntimeConfig(enable_signal_handler=True)) as rt:` and `srv.serve_all_shards(rt[], addr, http_service_fn(handle))`.
- **Pooled client:** Build with `ClientBuilder()...build_local(io)` and wrap in `with client^.closing(io) as cli:`. Call `resp.take_body().collect(io)` to read the body.
- **Move-only requests:** Always consume `var req: Request` (e.g., `_ = req^`) on every branch before returning a `Response`.
- **Streaming bodies:** Use `BodyChannel` with `peer_stop_token()` for backpressured streaming and trailers; consume `LinearBody` explicitly.
- **Upgrades / Extended CONNECT:** Use `UpgradeHandler` + `UpgradedIo` for HTTP/1.1 `101`, and `ServerConfig.h2.enable_connect_protocol = True` + `H2StreamIo` for RFC 8441 HTTP/2 Extended CONNECT.
- **DST:** Drive HTTP servers/clients over `SimProactor` with `strict_fds=True`.

## 5. Common Compiler Errors & Traps

| Error / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `abandoned without being explicitly destroyed` on `ClosingHttpConnection`, `ClosingClient`, `ClosingClientConnection`, `ClosingUpgradedIo`, `LinearBody`, `HttpClient`, or `ClientConnection` | Linear handle or guard dropped without consumption | Consume with `with ...closing(io) as h:` or explicit `.close()` / `.abort()` |
| `value was not consumed when an error is thrown` | Raising call executed while a `Closing*` guard is unconsumed | Keep raising work inside the `with` block |
| Handle escape error on `ClientHandle` | Returned or stored handle past its `with` scope | Use `cli` strictly inside `with client^.closing(io) as cli:` |
| `does not conform to trait 'Send'` for `CookieJar` / `Extensions` | Tried sending `!Send` per-shard type across shards | Keep `CookieJar` and `Extensions` shard-local |
| Cannot copy `BodySender` | Streaming body sender is move-only | Move with `^` |
| Import error for `H1Parser`, `H2Codec`, `CookieJar`, `H2StreamIo` | Imported Tier-2 SPI symbol from `perno_http` | Import from `perno_http.spi` |
| Core leakage failure in CI | Imported or depended on `perno_compress`, `perno_ws`, `zstd`, or `libbrotli*` inside `perno_http/` or root `pixi.toml` | Keep optional packages strictly in `perno_compress/` and `perno_ws/` |

## 6. Task-to-File Lookup Map

| If you need to... | Read | Runnable Example |
| :--- | :--- | :--- |
| Get started with `Request`/`Response`/`Uri` and first server/client | `docs/getting-started.md` | `examples/h1_server.mojo` |
| Configure multi-shard H1/H2 server, `UpgradedIo`, or RFC 8441 | `docs/server.md` | `examples/h2_tls_server.mojo`, `examples/upgrade_tunnel.mojo` |
| Configure pooled `HttpClient`, redirects, cookies, or multipart | `docs/client.md` | `examples/pooled_client.mojo`, `examples/v02_cookies_multipart_h2_connect.mojo` |
| Stream bodies/trailers with `BodyChannel` / `LinearBody` | `docs/architecture.md` | `examples/streaming.mojo` |
| Check RFC 9112/9113 smuggling and CVE flood defenses | `docs/security-and-smuggling.md` | `tests/compile_fail/` |
| Run `SimProactor` DST, `alloc_spy`, ASan/TSan, or `h2spec` | `docs/testing-dst-and-sanitizers.md` | — |
| Check benchmarks, compatibility, or multi-package `rattler-build` | `docs/benchmarks.md`, `docs/compatibility.md` | `examples/README.md` |

## 7. Contributor Guide — Repo Layout, Invariants & Verification

- **Layout:** `perno_http/` (core), `perno_compress/` & `perno_ws/` (optional siblings), `tests/` (`tests/compile_fail/`, `tests/test_docs.mojo`), `examples/`, `bench/`, `docs/`, `conda.recipe/`.
- **Hard CI invariants (see `CONTRIBUTING.md`):**
  1. **Exact Mojo pin (`==1.3.0`)** everywhere (`pixi.toml`, `conda.recipe/recipe.yaml`, CI).
  2. **Zero core leakage:** Core `perno_http/` and root `pixi.toml` `[package]`/`[dependencies]` must NEVER reference `zstd`, `libbrotli*`, `perno-compress`/`perno_compress`, or `perno-ws`/`perno_ws` (`pixi run --frozen test-zero-leakage`).
  3. **Clean upstream facades:** Import only public `perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls` facades.
  4. **Tier-1 prelude budget:** `perno_http/__init__.mojo` `<= 55` symbols (siblings `<= 35`), zero SPI leaks.
  5. **Zero-allocation hot paths:** `pixi run --frozen test-alloc-spy` must pass (`alloc_spy == 0`).
  6. **Doc tests (`tests/test_docs.mojo`):** Uses `PERNO_HTTP_DOCS_TARGET` (`core`, `compress`, `ws`). Core scans `README.md`, `docs/*.md`, `examples/*.mojo` **without** `-I perno_compress` or `-I perno_ws` — do NOT put sibling ` ```mojo ` blocks in `docs/*.md`. Thresholds: core `compiled >= 7`, `compile_fail >= 6`, `examples >= 5`; `compress >= 1`; `ws >= 1`.
  7. **Commit convention:** Prefix commit titles with `[perno-http]`, `[perno-compress]`, or `[perno-ws]`. Always use `--frozen` with Pixi.
- **Key verification commands:**
  - `pixi run --frozen test-all` — core full suite (unit, compile-fail, cross, docs, prelude, zero-leakage, `.mojoc`).
  - `pixi run --frozen test-zero-leakage` / `test-prelude` / `test-alloc-spy` / `test-docs` / `test-compile-fail`.
  - `pixi run --frozen test-asan` / `test-tsan`.
  - `pixi run --frozen -e compress test-compress` / `test-compress-docs` / `test-compress-mojoc`.
  - `pixi run --frozen -e ws test-ws` / `test-ws-docs` / `test-ws-mojoc`.
  - `pixi run --frozen format` — format core, siblings, tests, examples, and bench.
