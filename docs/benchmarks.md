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
# Install isolated benchmark environment (Mojo ==1.3.0.dev2026120805)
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

## 3. Baseline Highlights (Apple M1, macOS, `-O3` / `--release`)

Baseline reference snapshot measured on `Mojo 1.3.0.dev2026120718`, `rustc 1.100.1`, `go 1.27.4`, `clang 21.0.0`, and `OpenSSL 3.6.5` (full tables and exact commands in [`bench/BENCHMARK_REPORT.md`](../bench/BENCHMARK_REPORT.md); run `pixi run -e bench bench-all` on current `Mojo 1.3.0.dev2026120805` to measure post-optimization gains):

| Workload | `perno-http` (`-O3`) | Rust (`hyper` / `actix`) | Go (`fasthttp` / `net/http`) | C (`nghttp2` / `picohttpparser`) |
| :--- | :---: | :---: | :---: | :---: |
| **H1.1 Plaintext (1-Core P=1)** | `196,046 RPS` | `226,574` / `220,542` | `230,202` / `121,937` | — |
| **H1.1 TLS 1.3 (1-Core, `TLS_AES_128_GCM_SHA256`)** | `170,139 RPS` | `193,984` / `191,984` | `201,906` / `106,388` | — |
| **H2 Multiplexed (TLS 1.3 ALPN `h2`, 4-Core)** | **`333,624 RPS`** | `472,237` (`hyper`) | `146,596` (`net/http`) | `289,830` (`nghttp2`) |
| **Pooled Client H1.1 Plain (`16` conns)** | **`149,077 RPS`** | `132,291` (`hyper`) | `162,831` / `91,263` | — |
| **Pooled Client H2 TLS 1.3 (`p99` / `p99.9`)** | **`163.8 / 172.0 µs`** (`123.9K RPS`) | `181.8 / 213.8 µs` (`147.5K`) | `376.9 / 451.5 µs` (`123.2K`) | — |
| **SIMD Scanner (`find_crlf_crlf`) / `H1Parser`** | **`20.44 GB/s`** / `0.68 GB/s` | `3.48 GB/s` (`httparse`, span-only) | — | `2.79 GB/s` (`pico`, ptr-only) |

> **Hot-Path Optimizations Landed Since Baseline:** Compact message layouts (`Request <= 1152 B`, `Response <= 1024 B`, `HeaderMap` with `12` `MaybeUninit` inline slots), `BytesMut.split_to_batch` single-RMW H1 head parsing, buffered H1 `Body.full` fast-path, `64 KiB` streaming coalescing, single-pass `H1Encoder`, `perno.bytes` portable SIMD delegation, `pack_bits`+`ctz` scanners, `Method._match_standard_tag`, single-pass origin `Uri.parse`, H2 `HEADERS`+`DATA` coalescing, O(1) `H2StreamIndexMap`, dynamic `Date` HPACK caching, zero-alloc `selected_alpn()`, and true plaintext `writev` via `perno-tls@120513f`.
