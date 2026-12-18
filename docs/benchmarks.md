# Benchmarks & Methodology

`perno-http` ships an isolated `pixi` `bench` environment (`[feature.bench]` in `pixi.toml`, strictly excluded from default runtime dependencies and `conda.recipe/recipe.yaml`) comparing `perno-http` against Rust (`hyper` 1.x, `actix-web`, `httparse`), Go (`fasthttp`, `net/http`), and C (`picohttpparser`, `nghttp2`).

> **Related Guides:** [Architecture](architecture.md) · [Server](server.md) · [Client](client.md) · [Full Report](../bench/BENCHMARK_REPORT.md)

---

## 1. Apples-to-Apples Rules

1. **Full release optimization:** `mojo build -O3`, `cargo build --release`, `go build`, `clang -O3`.
2. **Identical worker/core counts:** 1-core and multi-core P-core runs with load generators (`oha`, `h2load`, `wrk`, or open-loop Mojo `HdrLatencyHistogram` client) pinned separately.
3. **Identical wire headers & TLS settings:** Both `Date` and `Content-Length` headers emitted; TLS 1.3 `TLS_AES_128_GCM_SHA256` with identical ECDSA P-256 certificate chain.
4. **Honest semantics accounting:** All results—including any workload where `perno-http` trails a baseline (e.g. `fasthttp` H1.1-only zero-allocation buffer-reuse semantics vs. RFC-compliant immutable owned responses)—are reported transparently in [`bench/BENCHMARK_REPORT.md`](../bench/BENCHMARK_REPORT.md).

---

## 2. Reproduction Commands

```bash
# Install isolated benchmark environment (Mojo ==1.3.0)
pixi install --frozen -e bench

# 1. SIMD HTTP/1.1 parser microbenchmark (GB/s vs httparse & picohttpparser)
pixi run -e bench bench-parsers

# 2. Server benchmarks (H1.1 P=1/P=16 1-core & multi-core, TLS 1.3, H2 ALPN/h2c, streaming)
pixi run -e bench bench-servers

# 3. Pooled client benchmarks (HttpClient vs hyper/reqwest, net/http, fasthttp)
pixi run -e bench bench-clients

# 4. Run complete suite and regenerate bench/BENCHMARK_REPORT.md
pixi run -e bench bench-all
```

---

## 3. Comparative Highlights (Apple M1, macOS, 2026-12-18, `-O3` / `--release`)

Measured on `Mojo 1.3.0 (421b1046)`, `rustc 1.100.1`, `go 1.27.5`, `clang 21.0.0`, and `OpenSSL 3.6.5` with `0` errors across all workloads (full tables and exact commands in [`bench/BENCHMARK_REPORT.md`](../bench/BENCHMARK_REPORT.md)):

| Workload | `perno-http` (`-O3`) | Rust (`hyper` / `actix`) | Go (`fasthttp` / `net/http`) | C (`nghttp2` / `picohttpparser`) |
| :--- | :---: | :---: | :---: | :---: |
| **H1.1 Plaintext (1-Core P=1)** | **`268,599 RPS`** | `222,701` / `200,350` | `217,098` / `118,067` | — |
| **H1.1 Plaintext (4-Core P=16)** | **`2,290,357 RPS`** | `637,870` / `2,113,560` | `1,783,967` / `274,531` | — |
| **H1.1 TLS 1.3 (1-Core / 4-Core, `TLS_AES_128_GCM_SHA256`)** | `143,068` / `177,144 RPS` | `128,546` / `164,394` (`hyper`) · `150,536` / `180,214` (`actix`) | `190,176` / `174,900` (`fasthttp`) · `101,482` / `145,239` (`net/http`) | — |
| **H2 Multiplexed (TLS 1.3 ALPN `h2`, 4-Core)** | **`727,920 RPS`** | `457,782` (`hyper`) | `139,173` (`net/http`) | `286,122` (`nghttp2`) |
| **H2 Multiplexed (`h2c` Prior Knowledge, 4-Core)** | **`757,116 RPS`** | `532,299` (`hyper`) | `147,625` (`net/http`) | `304,850` (`nghttp2`) |
| **Streaming 64 KiB (4 × 16 KiB Chunked, 4-Core)** | `71,215 req/s` | `69,917` (`hyper`) | `84,911` / `42,268` | — |
| **Pooled Client H1.1 Plain (`16` conns)** | `175,844 RPS` | `134,819` (`hyper`) | `187,417` / `86,827` | — |
| **Pooled Client H2 TLS 1.3 (`p99` / `p99.9`)** | **`106.5 / 180.2 µs`** (**`246.7K RPS`**) | `173.9 / 218.3 µs` (`165.6K`) | `433.8 / 519.9 µs` (`120.1K`) | — |
| **SIMD Scanner (`find_crlf_crlf`) / `H1Parser`** | **`24.99 GB/s`** / `0.789 GB/s` | `3.39 GB/s` (`httparse`, span-only) | — | `2.75 GB/s` (`pico`, ptr-only) |

> **Active Hot-Path Optimizations:** Compact message layouts (`Request <= 1152 B`, `Response <= 1024 B`, `HeaderMap` with `12` `MaybeUninit` inline slots), `H1Parser._parse_head_into_self` sret elimination on Mojo `1.3.0`, `BytesMut.split_to_batch` single-RMW H1 head parsing, buffered H1 `Body.full` fast-path, `64 KiB` streaming coalescing, single-pass `H1Encoder`, `perno.bytes` portable SIMD delegation, `pack_bits`+`ctz` scanners, `Method._match_standard_tag`, single-pass origin `Uri.parse`, H2 `HEADERS`+`DATA` coalescing, O(1) `H2StreamIndexMap`, dynamic `Date` HPACK caching, zero-alloc `selected_alpn()`, and true plaintext `writev` via pinned `perno-tls` (`cac2fa9`).
