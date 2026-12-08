# Compatibility, Stability Tiers & Packaging Policy

`perno-http` targets Unix platforms natively on exact Mojo nightly **`==1.3.0.dev2026120718`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`29bcc7cbb6429df5a88731b82ffdefc156686547`), and pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`5deeb5867bd5d6e9327953bafa0087db831b99c2`).

> **Related Guides:** [Getting Started](getting-started.md) · [Testing & DST](testing-dst-and-sanitizers.md) · [Benchmarks](benchmarks.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (`libssl.3.dylib`) | `macos-15` native + Sanitizers + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`) | `ubuntu-24.04-arm` native + Package + Consumer |

### Exact Mojo Pin Policy (`==1.3.0.dev2026120718`)

- Precompiled `.mojoc` archives preserve non-elaborated IR and require an **exact `mojo-compiler` version match** between build and consumption.
- All manifests (`pixi.toml`, `conda.recipe/recipe.yaml`, CI consumer workflows) pin **`==1.3.0.dev2026120718`** with zero version ranges (`pin_compatible('mojo-compiler', exact=true)` in `conda.recipe/recipe.yaml` `requirements.run`).

---

## 2. Three-Tier Stability Contract

| Tier | Import Path | Stability Commitment |
| :---: | :--- | :--- |
| **Tier 1** | `perno_http` | Curated application prelude (`54` symbols, `<= 55` gated by `pixi run test-prelude`; zero `perno_http.spi` leaks). |
| **Tier 2** | `perno_http.spi` | Sans-I/O SIMD codecs (`H1Parser`, `H1Encoder`, `HpackDecoder`, `HpackEncoder`, `H2Codec`, SIMD scanners). ABI-locked within minor `0.x` releases. |
| **Tier 3** | `perno_http.experimental` | Evolving shard-local diagnostics (`HttpRuntimeStats`). |
| **Internal** | `perno_http._compat` | Private compiler/stdlib shims (`TESTED_MOJO_MIN_VERSION = "1.3.0.dev2026120718"`). |

---

## 3. v0.1 Scope vs. Deferred Items

- **Included in v0.1:** Full HTTP/1.1 & HTTP/2 Server & Client, ALPN `h2`/`http/1.1`, `h2c` prior knowledge, `101 Upgrade` / `CONNECT` (`UpgradedIo` + H2 `CONNECT`), `Body.Stream` + trailers, pipelining batch-flush, bounded unread-body drain, two-phase `GOAWAY`, `DateCache`, `Extensions`, `ArcConnectionInfo`, `HttpClient` LIFO/single-flight pooling + redirects, RFC 9112/9113 security defenses, `SimProactor` DST.
- **Known Upstream Dependency Note (`perno-tls` `5deeb586`):** Pinned `perno-tls` (`5deeb5867bd5d6e9327953bafa0087db831b99c2`) exhibits an upstream ThreadSanitizer (TSan) data race in `perno_tls::context::_ticket_key_evp_cb` when `enable_tickets=True` across multi-shard `TlsAcceptor` threads. Accordingly, `tests/test_sanitizers_lifecycle.mojo` exercises `enable_tickets=False` under `-D PERNO_SANITIZE_THREAD=1` while testing `enable_tickets=True` in normal and ASan/LSan runs.
- **Deferred (v0.2+ / `perno-web`):** Routing/middleware/compression/cookies/multipart (`perno-web`), HTTP/1.1 `Upgrade: h2c` (deprecated in RFC 9113), deprecated HTTP/2 Server Push (`SETTINGS_ENABLE_PUSH=0`), TLS 1.3 0-RTT early data, and HTTP/3 (QUIC).

---

## 4. Three-Step Local Conda Build (`rattler-build`)

```bash
git clone https://github.com/IbarraSamuel/perno.git /tmp/_perno
git -C /tmp/_perno checkout 29bcc7cbb6429df5a88731b82ffdefc156686547
pixi exec rattler-build build --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-tls.git /tmp/_perno_tls
git -C /tmp/_perno_tls checkout 5deeb5867bd5d6e9327953bafa0087db831b99c2
pixi exec rattler-build build --recipe /tmp/_perno_tls/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda
```
