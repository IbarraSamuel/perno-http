# Compatibility, Stability Tiers & Packaging Policy

`perno-http` `0.2.0` targets Unix platforms natively on exact Mojo nightly **`==1.3.0.dev2026120805`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`), and pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`f2f3fe24c94242913fb7079f05be439078c155a5`). All modules inside `perno_http/`, `perno_compress/`, and `perno_ws/` import strictly from public upstream facades (`perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_compress.spi`) with zero internal submodule dependencies.

> **Related Guides:** [Getting Started](getting-started.md) · [Testing & DST](testing-dst-and-sanitizers.md) · [Benchmarks](benchmarks.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (`libssl.3.dylib`) | `macos-15` native + Sanitizers + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`) | `ubuntu-24.04-arm` native + Package + Consumer |

### Exact Mojo Pin Policy (`==1.3.0.dev2026120805`)

- Precompiled `.mojoc` archives preserve non-elaborated IR and require an **exact `mojo-compiler` version match** between build and consumption.
- All manifests (`pixi.toml`, `conda.recipe/recipe.yaml`, CI consumer workflows) pin **`==1.3.0.dev2026120805`** with zero version ranges (`pin_compatible('mojo-compiler', exact=true)` in `conda.recipe/recipe.yaml` `requirements.run`).

---

## 2. Three-Tier Stability Contract

| Tier | Import Path | Stability Commitment |
| :---: | :--- | :--- |
| **Tier 1** | `perno_http` | Curated application prelude (`55` symbols, `<= 55` gated by `pixi run test-prelude`; zero `perno_http.spi` leaks; 100% free of `zstd`, `libbrotli*`, `perno_compress`, and `perno_ws`). Re-exports canonical `perno.service.{MakeService, SharedMakeService, LayeredMakeService}` and Tier-1 `BodyChannel`. |
| **Tier 2** | `perno_http.spi` | Sans-I/O SIMD codecs (`H1Parser`, `H1Encoder`, `HpackDecoder`, `HpackEncoder`, `H2Codec`), RFC 8441 Extended CONNECT (`H2ExtendedConnectProtocol`, `H2StreamIo`, `H2ClientConn`), `H1ClientConn`, RFC 6265 `CookieJar`/`CookieJarConfig`, Sans-I/O `MultipartParser`/`MultipartForm`, `BodySender`, `NoopUpgradeHandler`, `HTTP_DEFAULT_FIBER_STACK_BYTES`, and shared RFC 9110/6265 wire helpers (`parse_http_date`, `format_imf_fixdate`, `Range`, `ETag`, `Accept-Encoding`/`MediaType`, `Cookie`/`SameSite`, `percent_decode_span`, `QueryPairIter`, `validate_header_value`). ABI-locked within minor `0.x` releases. |
| **Optional Sibling** | `perno_compress` / `perno_compress.spi` | Opt-in compression (`<= 35` Tier-1 symbols): pure-Mojo pooled DEFLATE/Gzip/Zlib + lazy `OwnedDLHandle` Zstd (`libzstd.1`) & Brotli (`libbrotlicommon.1`/`libbrotlienc.1`/`libbrotlidec.1`) + `DecompressionLimits` + `DecompressionClientLayer`. Depends on `perno-http ==0.2.0`, `zstd >=1.5,<2`, `libbrotlidec >=1.0,<2`, `libbrotlienc >=1.0,<2`. |
| **Optional Sibling** | `perno_ws` / `perno_ws.spi` | Opt-in RFC 6455 + RFC 7692 + RFC 8441 WebSocket engine (`<= 35` Tier-1 symbols): `WebSocket`, `WsReadHalf`/`WsWriteHalf` over H1 `UpgradedIo` & H2 `H2StreamIo`, `permessage-deflate` over pure-Mojo DEFLATE, DST `WsHeartbeat`, and `WsClient`. Depends on `perno-http ==0.2.0`, `perno-compress ==0.2.0`. |
| **Tier 3** | `perno_http.experimental` | Evolving shard-local diagnostics (`HttpRuntimeStats`). |
| **Internal** | `perno_http._compat` | Private compiler/stdlib shims (`PERNO_HTTP_VERSION = "0.2.0"`, `TESTED_MOJO_MIN_VERSION = "1.3.0.dev2026120805"`). |

---

## 3. v0.2 Scope vs. Deferred Items

- **Included in v0.2 (`0.2.0`):** Everything in v0.1 (`100%` source-additive; Tier-1 `55/55`), plus **RFC 8441 HTTP/2 Extended CONNECT** (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, `:protocol`, `H2ExtendedConnectProtocol`, `H2StreamIo`, `H2ClientConn.open_extended_connect`), **`ClientConnection.send_upgrade`**, **RFC 6265 `CookieJar`** (`Cookie.expires`, `ClientBuilder.{cookie_store, cookie_jar}`, redirect integration), **shared Sans-I/O `MultipartParser` & streaming `MultipartForm`**, and two opt-in zero-leakage sibling packages (**`perno-compress 0.2.0`** and **`perno-ws 0.2.0`**).
- **Zero-Leakage Guarantee (Core `perno-http`):** Core `perno-http` conda/pixi metadata (`conda.recipe/recipe.yaml`, `pixi.toml`, `pixi.lock`, built `.conda` `info/index.json`) never declares `zstd`, `libbrotli*`, `perno-compress`, or `perno-ws`, and core consumer environments never install `libbrotli*`, `perno_compress.mojoc`, or `perno_ws.mojoc`.
- **TSan Note:** `tests/test_sanitizers_lifecycle.mojo` exercises single-shard TLS 1.3 H2 with `enable_tickets=True` under TSan and runs multi-shard TLS 1.3 H2 with `enable_tickets=True` under normal and ASan/LSan runs (`enable_tickets=False` under `-D PERNO_SANITIZE_THREAD=1` for multi-shard `TlsAcceptor` ticket-callback isolation).
- **Deferred (v0.3+ / `perno-web`):** Routing/extractors/middleware/sessions/CSRF/OpenAPI (`perno-web`), HTTP/1.1 `Upgrade: h2c` (deprecated in RFC 9113), deprecated HTTP/2 Server Push (`SETTINGS_ENABLE_PUSH=0`), TLS 1.3 0-RTT early data, and HTTP/3 (QUIC).

---

## 4. Multi-Package Local Conda Build (`rattler-build`)

```bash
git clone https://github.com/IbarraSamuel/perno.git /tmp/_perno
git -C /tmp/_perno checkout f5f8a81c06da0c534202d2e49bf2502c3ac63f48
pixi exec rattler-build build --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-tls.git /tmp/_perno_tls
git -C /tmp/_perno_tls checkout f2f3fe24c94242913fb7079f05be439078c155a5
pixi exec rattler-build build --recipe /tmp/_perno_tls/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

# Optional siblings:
pixi exec rattler-build build --recipe perno_compress/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe perno_ws/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda
```
