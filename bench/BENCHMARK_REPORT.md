# Perno-HTTP Comparative Benchmark Report

## 1. Environment & Methodology

- **Hardware:** Apple M1 (`4` P-cores, multi-core bench `4` workers)
- **OS / Kernel:** macOS 27.2.1 (27.2.0)
- **Mojo:** `Mojo 1.3.0.dev2026120718 (25bd6a76)` (`-O3 --Werror`)
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo build --release`)
- **Go:** `go version go1.27.4 darwin/arm64` (`go build`)
- **C:** `Apple clang version 21.0.0 (clang-2100.4.1.1)` (`clang -O3`)
- **OpenSSL:** `OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)`
- **Load Generators:** `wrk 4.2.0 [kqueue] Copyright (C) 2012 Will Glozer`, `oha 1.17.0`, `h2load nghttp2/1.71.0`, plus open-loop Mojo `HdrLatencyHistogram`
- **Parity Controls:** Identical `Date` + `Content-Length` headers (`Hello, World!`, 13 B), identical TLS 1.3 cipher (`TLS_AES_128_GCM_SHA256`) and ECDSA P-256 certificate chain, warmup before measured windows.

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
| `perno_h1_short_get` | 113 | 319.91 | 3.126 | **0.353** | Full parse + RFC 9110 `Uri` + `HeaderMap` + `Bytes` slices |
| `perno_h1_full_10hdr_get` | 547 | 803.75 | 1.244 | **0.681** | Full parse + RFC 9110 `Uri` + `HeaderMap` + `Bytes` slices |
| `perno_h1_pipelined_16x` | 1808 | 4445.96 | 0.225 | **0.407** | Full parse + RFC 9110 `Uri` + `HeaderMap` + `Bytes` slices |
| `perno_simd_find_crlf_crlf` | 547 | 26.76 | 37.366 | **20.439** | SIMD CRLF scan |
| `httparse_short_get` | 113 | 78.33 | 12.766 | **1.443** | Pointer/span parse only |
| `httparse_full_10hdr_get` | 547 | 157.17 | 6.362 | **3.480** | Pointer/span parse only |
| `httparse_pipelined_16x` | 1808 | 1116.49 | 0.896 | **1.619** | Pointer/span parse only |
| `picohttpparser_short_get` | 113 | 67.09 | 14.905 | **1.684** | Pointer/span parse only |
| `picohttpparser_full_10hdr_get` | 547 | 195.82 | 5.107 | **2.793** | Pointer/span parse only |
| `picohttpparser_pipelined_16x` | 1808 | 820.93 | 1.218 | **2.202** | Pointer/span parse only |

## 3. HTTP/1.1 Plaintext Saturation (`wrk` P=1 & P=16) & Open-Loop `HdrLatencyHistogram`

| Framework | 1-Core P=1 RPS | 1-Core P=16 RPS | 4-Core P=1 RPS | 4-Core P=16 RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `perno` | 196,046 | 273,963 | 163,685 | 345,714 | 237.6 / 393.2 / 458.8 |
| `hyper` | 226,574 | 372,029 | 209,112 | 620,183 | 237.6 / 393.2 / 475.1 |
| `actix` | 220,542 | 1,060,938 | 213,532 | 2,243,391 | 237.6 / 376.8 / 458.8 |
| `fasthttp` | 230,202 | 1,591,203 | 212,005 | 2,424,875 | 237.6 / 393.2 / 622.6 |
| `nethttp` | 121,937 | 161,643 | 180,187 | 381,498 | 245.8 / 409.6 / 458.8 |

## 4. HTTP/1.1 TLS 1.3 (`TLS_AES_128_GCM_SHA256`, ECDSA P-256) via `h2load --h1`

| Framework | 1-Core RPS (p50 / p99) | 4-Core RPS (p50 / p99) |
| :--- | :---: | :---: |
| `perno` | 170,139 (191us / 270us) | 161,993 (183us / 418us) |
| `hyper` | 193,984 (166us / 238us) | 172,854 (175us / 378us) |
| `actix` | 191,984 (162us / 245us) | 183,272 (169us / 362us) |
| `fasthttp` | 201,906 (155us / 312us) | 180,422 (166us / 375us) |
| `nethttp` | 106,388 (296us / 639us) | 151,039 (176us / 642us) |

## 5. HTTP/2 Multiplexed (`h2` TLS 1.3 ALPN & `h2c` Prior Knowledge) via `h2load`

| Framework | H2 TLS 1.3 RPS | Open-Loop H2 TLS p50 / p99 / p99.9 (µs) | `h2c` Prior-Knowledge RPS |
| :--- | :---: | :---: | :---: |
| `perno` | 333,624 | 262.1 / 393.2 / 442.4 | 204,732 |
| `hyper` | 472,237 | 254.0 / 393.2 / 442.4 | 551,516 |
| `nethttp` | 146,596 | 262.1 / 409.6 / 491.5 | 154,269 |
| `nghttp2` | 289,830 | 245.8 / 393.2 / 458.8 | 306,884 |

## 6. Streaming 64 KiB (4 × 16 KiB Chunked) via `oha`

| Framework | Throughput (req/s) | p50 / p99 (ms) |
| :--- | :---: | :---: |
| `perno` | 32,160 | 0.43 / 1.10 |
| `hyper` | 74,199 | 0.21 / 0.34 |
| `fasthttp` | 92,466 | 0.16 / 0.38 |
| `nethttp` | 47,063 | 0.30 / 0.93 |

## 7. Pooled Client Throughput & Latency (`16` concurrent fibers/goroutines/tasks, `20,000` reqs)

| Client | H1.1 Plain RPS (p50 / p99 / p99.9 µs) | H2 TLS 1.3 RPS (p50 / p99 / p99.9 µs) |
| :--- | :---: | :---: |
| `perno` | 149,077 (94.2 / 458.8 / 852.0) | 123,916 (139.3 / 163.8 / 172.0) |
| `hyper` | 132,291 (121.1 / 209.0 / 315.2) | 147,489 (100.8 / 181.8 / 213.8) |
| `fasthttp` | 162,831 (91.7 / 242.5 / 349.3) | — |
| `nethttp` | 91,263 (165.4 / 460.5 / 621.9) | 123,177 (118.5 / 376.9 / 451.5) |

## 8. Honest Protocol & Architectural Notes

- **`perno_http.spi.H1Parser` vs. `httparse` / `picohttpparser`:** `httparse` and `picohttpparser` return raw pointer/offset slices over a caller-owned byte buffer without constructing an owned `Uri`, validating percent-escapes, interning `HeaderId`s, or populating a `HeaderMap` with refcounted `Bytes` slices. `perno_http.spi.find_crlf_crlf` measures pure SIMD scanning speed directly (**20.44 GB/s**), while `H1Parser.parse_head` measures full RFC 9112 parse + validation + `Request` head construction.
- **`fasthttp` semantics & H1.1 P=16 pipelining:** `fasthttp` achieves extreme H1.1 throughput via H1.1-only mutable `RequestCtx` buffer reuse (no HTTP/2 support, non-owning slices invalidated on handler return), whereas `perno-http`, `hyper`, `actix-web`, and `net/http` provide full RFC 9112/9113 HTTP/1.1 + HTTP/2 and owned `Request`/`Response` lifetimes. On P=16 pipelined batches, `actix-web` and `fasthttp` execute tight H1.1 pipeline fast-paths, whereas `perno-http` constructs full owned `Request`/`Response` pairs per request.
- **macOS multi-core vs. Linux `SO_REUSEPORT`:** On macOS (no kernel `SO_REUSEPORT` round-robin load balancing), `HttpServer.serve_all_shards` accepts on Shard 0 and hands off FDs via `RigtorpSpsc` rings; on loopback microbenchmarks this cross-thread handoff makes 4-core P=1 slightly lower than 1-core (`163.7K` vs `196.0K` RPS), whereas on Linux every shard binds independently with `SO_REUSEPORT`.
- **HTTP/2 `h2c` & 64 KiB streaming gaps:** On H2 TLS 1.3, `perno-http` (`333.6K` RPS) outperforms C `libnghttp2` (`289.8K`) and Go `net/http` (`146.6K`), and `HttpClient` achieves the lowest H2 TLS p99/p99.9 tail (`163.8 / 172.0 µs`). On `h2c` and 64 KiB `BodyStream.from_chunks` streaming, `perno-http` trails `hyper` (`551.5K` / `74.2K`) and `fasthttp` (`92.5K`) because `perno-http` spawns a full per-stream `IoGroup` fiber per H2 request and allocates an `_InMemBodyState` box for `BodyStream.from_chunks`.
