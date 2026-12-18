# Perno-HTTP Comparative Benchmark Report

## 1. Environment & Methodology

- **Date:** 2026-12-18
- **Hardware:** Apple M1 (`4` P-cores, multi-core bench `4` workers)
- **OS / Kernel:** macOS 27.2.1 (27.2.0)
- **Mojo:** `Mojo 1.3.0 (421b1046)` (`-O3 --Werror`)
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo build --release`)
- **Go:** `go version go1.27.5 darwin/arm64` (`go build`)
- **C:** `Apple clang version 21.0.0 (clang-2100.5.3.3)` (`clang -O3`)
- **OpenSSL:** `OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)`
- **Load Generators:** `wrk 4.2.0 [kqueue] Copyright (C) 2012 Will Glozer`, `oha 1.17.0`, `h2load nghttp2/1.71.0`, plus open-loop Mojo `HdrLatencyHistogram`
- **Parity Controls:** Identical `Date` + `Content-Length` headers (`Hello, World!`, 13 B), identical TLS 1.3 cipher (`TLS_AES_128_GCM_SHA256`) and ECDSA P-256 certificate chain, warmup before measured windows, `0` errors across all workloads.

### Reproduction Commands
```bash
pixi install --frozen -e bench
pixi run -e bench bench-parsers
pixi run -e bench bench-servers
pixi run -e bench bench-clients
pixi run -e bench bench-all
```

## 2. SIMD HTTP/1.1 Parser Microbenchmark (`GB/s` & `M req/s`)

| Benchmark | Bytes | ns/req | M req/s | Throughput (GB/s) | Semantic Scope |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `perno_h1_short_get` | 113 | 318.34 | 3.141 | **0.355** | Full parse + RFC 9110 `Uri` + `HeaderMap` + `Bytes` slices |
| `perno_h1_full_10hdr_get` | 547 | 693.19 | 1.443 | **0.789** | Full parse + RFC 9110 `Uri` + `HeaderMap` + `Bytes` slices |
| `perno_h1_pipelined_16x` | 1808 | 4107.66 | 0.243 | **0.440** | Full parse + RFC 9110 `Uri` + `HeaderMap` + `Bytes` slices |
| `perno_simd_find_crlf_crlf` | 547 | 21.89 | 45.687 | **24.991** | SIMD CRLF scan |
| `httparse_short_get` | 113 | 77.15 | 12.962 | **1.465** | Pointer/span parse only |
| `httparse_full_10hdr_get` | 547 | 161.41 | 6.195 | **3.389** | Pointer/span parse only |
| `httparse_pipelined_16x` | 1808 | 1133.16 | 0.883 | **1.596** | Pointer/span parse only |
| `picohttpparser_short_get` | 113 | 61.96 | 16.140 | **1.824** | Pointer/span parse only |
| `picohttpparser_full_10hdr_get` | 547 | 198.56 | 5.036 | **2.755** | Pointer/span parse only |
| `picohttpparser_pipelined_16x` | 1808 | 833.13 | 1.200 | **2.170** | Pointer/span parse only |

## 3. HTTP/1.1 Plaintext Saturation (`wrk` P=1 & P=16) & Open-Loop `HdrLatencyHistogram`

| Framework | 1-Core P=1 RPS | 1-Core P=16 RPS | 4-Core P=1 RPS | 4-Core P=16 RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `perno` | 268,599 | 1,518,829 | 206,314 | 2,290,357 | 221.2 / 376.8 / 426.0 |
| `hyper` | 222,701 | 334,164 | 205,122 | 637,870 | 229.4 / 393.2 / 442.4 |
| `actix` | 200,350 | 1,035,394 | 212,314 | 2,113,560 | 229.4 / 409.6 / 589.8 |
| `fasthttp` | 217,098 | 1,545,999 | 165,939 | 1,783,967 | 237.6 / 409.6 / 589.8 |
| `nethttp` | 118,067 | 159,174 | 158,034 | 274,531 | 262.1 / 1114.1 / 4063.2 |

## 4. HTTP/1.1 TLS 1.3 (`TLS_AES_128_GCM_SHA256`, ECDSA P-256) via `h2load --h1`

| Framework | 1-Core RPS (p50 / p99) | 4-Core RPS (p50 / p99) |
| :--- | :---: | :---: |
| `perno` | 143,068 (194us / 613us) | 177,144 (165us / 415us) |
| `hyper` | 128,546 (199us / 793us) | 164,394 (179us / 466us) |
| `actix` | 150,536 (179us / 640us) | 180,214 (172us / 394us) |
| `fasthttp` | 190,176 (161us / 426us) | 174,900 (170us / 434us) |
| `nethttp` | 101,482 (308us / 738us) | 145,239 (181us / 680us) |

## 5. HTTP/2 Multiplexed (`h2` TLS 1.3 ALPN & `h2c` Prior Knowledge) via `h2load`

| Framework | H2 TLS 1.3 RPS | Open-Loop H2 TLS p50 / p99 / p99.9 (µs) | `h2c` Prior-Knowledge RPS |
| :--- | :---: | :---: | :---: |
| `perno` | 727,920 | 237.6 / 393.2 / 426.0 | 757,116 |
| `hyper` | 457,782 | 237.6 / 393.2 / 442.4 | 532,299 |
| `nethttp` | 139,173 | 254.0 / 409.6 / 507.9 | 147,625 |
| `nghttp2` | 286,122 | 245.8 / 393.2 / 426.0 | 304,850 |

## 6. Streaming 64 KiB (4 × 16 KiB Chunked) via `oha`

| Framework | Throughput (req/s) | p50 / p99 (ms) |
| :--- | :---: | :---: |
| `perno` | 71,215 | 0.21 / 0.46 |
| `hyper` | 69,917 | 0.22 / 0.47 |
| `fasthttp` | 84,911 | 0.17 / 0.50 |
| `nethttp` | 42,268 | 0.31 / 1.41 |

## 7. Pooled Client Throughput & Latency (`16` concurrent fibers/goroutines/tasks, `20,000` reqs)

| Client | H1.1 Plain RPS (p50 / p99 / p99.9 µs) | H2 TLS 1.3 RPS (p50 / p99 / p99.9 µs) |
| :--- | :---: | :---: |
| `perno` | 175,844 (86.0 / 188.4 / 254.0) | 246,749 (63.5 / 106.5 / 180.2) |
| `hyper` | 134,819 (120.1 / 203.2 / 306.2) | 165,635 (93.3 / 173.9 / 218.3) |
| `fasthttp` | 187,417 (81.1 / 196.0 / 330.0) | — |
| `nethttp` | 86,827 (173.6 / 535.9 / 845.1) | 120,054 (122.0 / 433.8 / 519.9) |

## 8. Honest Protocol & Architectural Notes

- **`perno_http.spi.H1Parser` vs. `httparse` / `picohttpparser`:** `httparse` and `picohttpparser` return raw pointer/offset slices over a caller-owned byte buffer without constructing an owned `Uri`, validating percent-escapes, interning `HeaderId`s, or populating a `HeaderMap` with refcounted `Bytes` slices. `perno_http.spi.find_crlf_crlf` measures pure SIMD scanning speed directly (**24.99 GB/s**), while `H1Parser.parse_head` measures full RFC 9112 parse + validation + `Request` head construction (**0.789 GB/s** on 10-header requests with the Mojo `1.3.0` `_parse_head_into_self` sret optimization).
- **`fasthttp` semantics & H1.1 P=16 pipelining:** `fasthttp` achieves high H1.1 throughput via H1.1-only mutable `RequestCtx` buffer reuse (no HTTP/2 support, non-owning slices invalidated on handler return), whereas `perno-http`, `hyper`, `actix-web`, and `net/http` provide full RFC 9112/9113 HTTP/1.1 + HTTP/2 and owned `Request`/`Response` lifetimes. With batched-refcount head parsing (`BytesMut.split_to_batch`) and pipelined batch-flushing, `perno-http` reaches **1.52M RPS** (1-core P=16) and **2.29M RPS** (4-core P=16, leading all tested servers) while also leading 1-core P=1 (**268.6K RPS**) and 4-core open-loop latency (**221.2 / 376.8 / 426.0 µs**).
- **macOS multi-core vs. Linux `SO_REUSEPORT`:** On macOS (no kernel `SO_REUSEPORT` round-robin load balancing), `HttpServer.serve_all_shards` accepts on Shard 0 and hands off FDs via `RigtorpSpsc` rings; on loopback P=1 microbenchmarks this cross-thread handoff makes 4-core P=1 lower than 1-core (**206.3K** vs **268.6K** RPS), whereas multi-core H1.1 TLS 1.3 (**177.1K** vs **143.1K** RPS) and P=16 pipelining (**2.29M** vs **1.52M** RPS) scale strongly across P-cores. On Linux, every shard binds independently with `SO_REUSEPORT`.
- **HTTP/2, 64 KiB streaming & TLS 1.3 trade-offs:** On 4-core HTTP/2, `perno-http` leads all tested servers on both H2 TLS 1.3 (**727.9K RPS** vs `hyper` `457.8K`, C `libnghttp2` `286.1K`, Go `net/http` `139.2K`) and `h2c` prior knowledge (**757.1K RPS** vs `hyper` `532.3K`, `libnghttp2` `304.9K`, `net/http` `147.6K`), and `HttpClient` leads H2 TLS 1.3 pooled throughput and tail latency (**246.7K RPS**, **63.5 / 106.5 / 180.2 µs**). On 64 KiB chunked streaming (`BodyStream.from_chunks`), `perno-http` (**71.2K req/s**) outperforms `hyper` (`69.9K`) and `net/http` (`42.3K`) while trailing `fasthttp` (`84.9K`), which reuses mutable response buffers without owned chunk allocations. On single-core H1.1 TLS 1.3 (`143.1K` RPS), `perno-http` trails `fasthttp` (`190.2K`) and `actix-web` (`150.5K`), while scaling ahead of `fasthttp` (`174.9K`) and `hyper` (`164.4K`) at 4 cores (`177.1K` RPS, `165us` p50).
