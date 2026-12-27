# Compatibility, Stability Tiers & Packaging Policy

`perno-http` `0.2.0` targets Unix platforms natively on exact Mojo **`==1.3.0`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`tag = "v1.3.0"`, `14a2689`), and pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`tag = "v1.3.0"`, `43c1cff`). All modules inside `perno_http/`, `perno_compress/`, and `perno_ws/` import strictly from public upstream facades (`perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_compress.spi`) with zero internal submodule dependencies.

> **Related Guides:** [Getting Started](getting-started.md) · [Testing & DST](testing-dst-and-sanitizers.md) · [Benchmarks](benchmarks.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (`libssl.3.dylib`) | `macos-15` native + Sanitizers + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`) | `ubuntu-24.04-arm` native + Package + Consumer |

### Exact Mojo Pin Policy (`==1.3.0`)

- Precompiled `.mojoc` archives preserve non-elaborated IR and require an **exact `mojo-compiler` version match** between build and consumption.
- All manifests (`pixi.toml`, `conda.recipe/recipe.yaml`, CI consumer workflows) pin **`==1.3.0`** with zero version ranges (`pin_compatible('mojo-compiler', exact=true)` in `conda.recipe/recipe.yaml` `requirements.run`).

---

## 2. Three-Tier Stability Contract & API Surface

| Tier | Import Path | Primary Symbols | Stability Commitment |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_http` | `PERNO_HTTP_VERSION`, `HttpServer`, `ClosingHttpConnection`, `ServerConfig`, `H2SettingsConfig`, `LimitsConfig`, `UpgradeHandler`, `MakeService`, `SharedMakeService`, `LayeredMakeService`, `FnService`, `TryFnService`, `http_service_fn`, `try_http_service_fn`, `HttpClient`, `ClosingClient`, `ClientHandle`, `ClientConfig`, `ClientBuilder`, `ClientConnection`, `ClosingClientConnection`, `ClientConnectionHandle`, `PoolConfig`, `PoolKey`, `RedirectPolicy`, `TimeoutConfig`, `Request`, `RequestBuilder`, `Response`, `ResponseBuilder`, `Body`, `BodyChannel`, `BodyStream`, `BodyEvent`, `LinearBody`, `HeaderMap`, `HeaderEntry`, `HeaderId`, `Uri`, `Method`, `StatusCode`, `Version`, `Extensions`, `ConnectionInfo`, `ArcConnectionInfo`, `DateCache`, `UpgradedIo`, `ClosingUpgradedIo`, `UpgradedReadHalf`, `UpgradedWriteHalf`, `ClosingUpgradedReadHalf`, `ClosingUpgradedWriteHalf`, `HttpError`, `HttpErrorCode`, `H2ErrorCode` | Curated application prelude (`55` symbols, `<= 55` gated by `pixi run test-prelude`; zero `perno_http.spi` leaks; 100% free of `zstd`, `libbrotli*`, `perno_compress`, and `perno_ws`). Zero vtables, linear `Closing*` guards, `alloc_spy == 0` steady-state. Re-exports canonical `perno.service.{MakeService, SharedMakeService, LayeredMakeService}`. |
| **Tier 2** *(Systems Interface)* | `perno_http.spi` | `H1Parser`, `H1Encoder`, `H1Head`, `H1Limits`, `H2Codec`, `H2Config`, `H2FrameHeader`, `H2ExtendedConnectProtocol`, `H2StreamIo`, `H2ClientConn`, `H1ClientConn`, `HpackDecoder`, `HpackEncoder`, `HpackDynamicTable`, `BodySender`, `NoopUpgradeHandler`, `CookieJar`, `CookieJarConfig`, `MultipartParser`, `MultipartLimits`, `MultipartForm`, `MultipartPart`, `HTTP_DEFAULT_FIBER_STACK_BYTES`, SIMD scanners, and RFC 9110/6265 wire helpers (`parse_http_date`, `format_imf_fixdate`, `parse_byte_range`, `etag_*`, `parse_accept_encoding`, `parse_media_type`, `Cookie`, `percent_decode_span`, `QueryPairIter`, `validate_header_value`) | Sans-I/O SIMD codecs, RFC 8441 Extended CONNECT, RFC 6265 `CookieJar`, Sans-I/O Multipart, and RFC wire helpers. ABI-locked within minor `0.x` releases. |
| **Optional Sibling** | `perno_compress` / `perno_compress.spi` | `StreamEncoder`, `StreamDecoder`, `Deflate*`/`Gzip*`/`Zlib*`/`Zstd*`/`Brotli*`, `DecompressionLimits`, `DecompressionClientLayer`, `RawDeflateStream*`, `ZstdLib`, `BrotliLib` | Opt-in compression (`26 <= 35` Tier-1 symbols): pure-Mojo pooled DEFLATE/Gzip/Zlib + lazy `OwnedDLHandle` Zstd (`libzstd.1`) & Brotli (`libbrotlicommon.1`/`libbrotlienc.1`/`libbrotlidec.1`). Depends on `perno-http ==0.2.0`, `zstd >=1.5,<2`, `libbrotlidec >=1.0,<2`, `libbrotlienc >=1.0,<2`. |
| **Optional Sibling** | `perno_ws` / `perno_ws.spi` | `WebSocket`, `WsReadHalf`, `WsWriteHalf`, `WsClient`, `ws_connect`, `WsConfig`, `PerMessageDeflateConfig`, `WsHeartbeat`, `WsFrameCodec`, `validate_h1_ws_upgrade`, `validate_h2_ws_connect` | Opt-in RFC 6455 + RFC 7692 + RFC 8441 WebSocket engine (`17 <= 35` Tier-1 symbols) over H1 `UpgradedIo` & H2 `H2StreamIo`. Depends on `perno-http ==0.2.0`, `perno-compress ==0.2.0`. |
| **Tier 3** *(Experimental)* | `perno_http.experimental` | `HttpRuntimeStats` | Evolving opt-in shard-local diagnostic counters (zero global state). |
| **Internal** | `perno_http._compat` | `PERNO_HTTP_VERSION` (`"0.2.0"`), `TESTED_MOJO_MIN_VERSION` (`"1.3.0"`), `TESTED_MOJO_SNAPSHOT` (`"1.3.0"`) | Private compiler/stdlib shims — not part of the public compatibility contract. |

---

## 3. v0.2 Scope vs. Deferred Items

- **Included in v0.2 (`0.2.0`):** Everything in v0.1 (`100%` source-additive; Tier-1 `55/55`), plus **RFC 8441 HTTP/2 Extended CONNECT** (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, `:protocol`, `H2ExtendedConnectProtocol`, `H2StreamIo`, `H2ClientConn.open_extended_connect`), **`ClientConnection.send_upgrade`**, **RFC 6265 `CookieJar`** (`Cookie.expires`, `ClientBuilder.{cookie_store, cookie_jar}`, redirect integration), **shared Sans-I/O `MultipartParser` & streaming `MultipartForm`**, and two opt-in zero-leakage sibling packages (**`perno-compress 0.2.0`** and **`perno-ws 0.2.0`**).
- **Zero-Leakage Guarantee (Core `perno-http`):** Core `perno-http` conda/pixi metadata (`conda.recipe/recipe.yaml`, `pixi.toml`, `pixi.lock`, built `.conda` `info/index.json`) never declares `zstd`, `libbrotli*`, `perno-compress`, or `perno-ws`, and core consumer environments never install `libbrotli*`, `perno_compress.mojoc`, or `perno_ws.mojoc`.
- **TSan Note:** `tests/test_sanitizers_lifecycle.mojo` exercises single-shard TLS 1.3 H2 with `enable_tickets=True` under TSan and runs multi-shard TLS 1.3 H2 with `enable_tickets=True` under normal and ASan/LSan runs (`enable_tickets=False` under `-D PERNO_SANITIZE_THREAD=1` for multi-shard `TlsAcceptor` ticket-callback isolation).
- **Deferred (v0.3+ / `perno-web`):** Routing/extractors/middleware/sessions/CSRF/OpenAPI (`perno-web`), HTTP/1.1 `Upgrade: h2c` (deprecated in RFC 9113), deprecated HTTP/2 Server Push (`SETTINGS_ENABLE_PUSH=0`), TLS 1.3 0-RTT early data, and HTTP/3 (QUIC).

---

## 4. Downstream Installation (Mojo Forge)

Install prebuilt `.conda` packages for `perno-http` (and optional `perno-compress` / `perno-ws`) from [Mojo Forge](https://prefix.dev/mojo-forge):

```toml
[workspace]
name = "my-http-service"
version = "0.1.0"
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-http = ">=1.3.3,<1.4"
# Optional siblings:
# perno-compress = ">=1.3.3,<1.4"
# perno-ws = ">=1.3.3,<1.4"
```

---

## 5. Multi-Package Local Conda Build (`rattler-build`)

Build `perno-http` and its optional siblings against prebuilt `perno` and `perno-tls` from `https://prefix.dev/mojo-forge`:

```bash
pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c https://prefix.dev/mojo-forge -c https://prefix.dev/max -c https://prefix.dev/conda-forge --output-dir dist-conda

# Optional siblings:
pixi exec rattler-build build --recipe perno_compress/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://prefix.dev/mojo-forge -c https://prefix.dev/max -c https://prefix.dev/conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe perno_ws/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://prefix.dev/mojo-forge -c https://prefix.dev/max -c https://prefix.dev/conda-forge --output-dir dist-conda
```
