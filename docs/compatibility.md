# Compatibility, Stability Tiers & Packaging Policy

`perno-http` targets Unix platforms natively on exact Mojo nightly **`==1.3.0.dev2026120805`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`6a7602876f91839944de0cf213e66b7d03b66d2f`), and pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`120513f343a4ad521a07f4e10907510b23179f83`). All modules inside `perno_http/` import strictly from public upstream facades (`perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls`) with zero internal submodule dependencies.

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
| **Tier 1** | `perno_http` | Curated application prelude (`55` symbols, `<= 55` gated by `pixi run test-prelude`; zero `perno_http.spi` leaks). Re-exports canonical `perno.service.{MakeService, SharedMakeService, LayeredMakeService}` and Tier-1 `BodyChannel`. |
| **Tier 2** | `perno_http.spi` | Sans-I/O SIMD codecs (`H1Parser`, `H1Encoder`, `HpackDecoder`, `HpackEncoder`, `H2Codec`), `BodySender`, `NoopUpgradeHandler`, `HTTP_DEFAULT_FIBER_STACK_BYTES`, and shared RFC 9110/6265 wire helpers (`parse_http_date`, `format_imf_fixdate`, `Range`, `ETag`, `Accept-Encoding`/`MediaType`, `Cookie`/`SameSite`, `percent_decode_span`, `QueryPairIter`, `validate_header_value`). ABI-locked within minor `0.x` releases. |
| **Tier 3** | `perno_http.experimental` | Evolving shard-local diagnostics (`HttpRuntimeStats`). |
| **Internal** | `perno_http._compat` | Private compiler/stdlib shims (`TESTED_MOJO_MIN_VERSION = "1.3.0.dev2026120805"`). |

---

## 3. v0.1 Scope vs. Deferred Items

- **Included in v0.1:** Full HTTP/1.1 & HTTP/2 Server & Client, ALPN `h2`/`http/1.1` via zero-alloc `selected_alpn()`, `h2c` prior knowledge, `ShardedTcpListener` multi-shard serving (`serve_all_shards`) with `shard_idx` + `on_shard_shutdown`, `101 Upgrade` / `CONNECT` (`UpgradedIo` `SplittableStream` + `read_with` + H2 `CONNECT`), `BodyChannel` + `Body.Stream` + trailers, batched-refcount `H1Parser` & buffered `Body.full` fast-path, pipelining batch-flush, deferred `100-continue`, bounded unread-body drain, two-phase `GOAWAY` + RFC 9113 §6.8 linger, `DateCache`, `Extensions`, `ArcConnectionInfo`, `HttpClient` (`no_tls()`, `probe_idle_healthy`, LIFO/single-flight pooling, redirects), RFC 9110/6265 wire helpers (`perno_http.spi`), RFC 9112/9113 security defenses, and `SimProactor` DST.
- **TSan Note:** `tests/test_sanitizers_lifecycle.mojo` exercises single-shard TLS 1.3 H2 with `enable_tickets=True` under TSan and runs multi-shard TLS 1.3 H2 with `enable_tickets=True` under normal and ASan/LSan runs (`enable_tickets=False` under `-D PERNO_SANITIZE_THREAD=1` for multi-shard `TlsAcceptor` ticket-callback isolation).
- **Deferred (v0.2+ / `perno-web`):** Routing/middleware/compression/sessions/multipart (`perno-web`), HTTP/1.1 `Upgrade: h2c` (deprecated in RFC 9113), deprecated HTTP/2 Server Push (`SETTINGS_ENABLE_PUSH=0`), TLS 1.3 0-RTT early data, and HTTP/3 (QUIC).

---

## 4. Three-Step Local Conda Build (`rattler-build`)

```bash
git clone https://github.com/IbarraSamuel/perno.git /tmp/_perno
git -C /tmp/_perno checkout 6a7602876f91839944de0cf213e66b7d03b66d2f
pixi exec rattler-build build --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-tls.git /tmp/_perno_tls
git -C /tmp/_perno_tls checkout 120513f343a4ad521a07f4e10907510b23179f83
pixi exec rattler-build build --recipe /tmp/_perno_tls/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda
```
