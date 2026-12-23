# Changelog

All notable changes to Perno-HTTP (`perno-http`, plus optional sibling packages `perno-compress` and `perno-ws`) are documented in this file.
Perno-HTTP follows semantic versioning across lockstep `0.x` ecosystem releases (`perno`, `perno-tls`, `perno-http`, `perno-compress`, `perno-ws`, `perno-web`).

## [Unreleased]

## [v1.3.2] - 2026-12-22

Patch release for Mojo `1.3.0` (`package.version = "0.2.0"` across `perno-http`, `perno-compress`, and `perno-ws`).

### Changed

- **Upstream Pins (`v1.3.2` stack)**:
  - Updated pinned upstream `perno` (`be7a4b2`) and `perno-tls` (`8777e02`) dependencies (and CI packaging checkouts) from `v1.3.1` to `v1.3.2` and refreshed `pixi.lock`.

## [v1.3.1] - 2026-12-22

Patch release for Mojo `1.3.0` (`package.version = "0.2.0"` across `perno-http`, `perno-compress`, and `perno-ws`).

### Changed

- **Packaging & Upstream Pins (`pixi-build-mojo >=0.3.0,<1`, `v1.3.1` stack)**:
  - Updated `pixi.toml`, `perno_compress/pixi.toml`, and `perno_ws/pixi.toml` to require `pixi-build-mojo >=0.3.0,<1` with explicit `format = "precompiled"` under `[package.build.config.pkg]`.
  - Updated pinned upstream `perno` and `perno-tls` dependencies (and CI packaging checkouts) from `v1.3.0` to `v1.3.1` and refreshed `pixi.lock`.

### Added

- **Configurable Connection Metadata & Multi-Shard Observability (`perno_http`)**:
  - Added backward-compatible `ServerConfig.capture_connection_info: Bool = True` (skipping `ArcConnectionInfo` allocation and `getsockname`/`getpeername` per accept when `False`) and `ServerConfig.capture_tls_connection_info: Bool = True` (skipping eager `tls.connection_info()` DER/`BIO_new`/`X509_NAME_print_ex` serialization on TLS accept while preserving `is_tls` and `alpn`).
  - Added `ServerConfig.body_read_timeout: Optional[Duration] = Optional(Duration.secs(30))` wired into HTTP/1.1 server streaming body leases (`H1ServerBodyLease`) to mitigate Slow-POST / stalled-chunk clients.
  - Added `stats: Optional[MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]]` across all `HttpServer.serve_all_shards` overloads (zero-contention per-shard counters aggregated on shutdown via `HttpRuntimeStats.add_from`) plus the `(Service, UpgradeHandler)` convenience overload.
- **Configurable Brotli Arenas & Pool Caps (`perno_compress`)**:
  - Added configurable `arena_bytes` on `BrotliEncoder` (`BROTLI_DEFAULT_ENC_ARENA_BYTES = 4 MiB`, `BROTLI_LARGE_ENC_ARENA_BYTES = 12 MiB`) and `BrotliDecoder` (`BROTLI_DEFAULT_DEC_ARENA_BYTES = 2 MiB`, `BROTLI_LARGE_DEC_ARENA_BYTES = 5 MiB`), plus `CompressionConfig.brotli_encoder_arena_bytes` and `DecompressionClientLayer` pool caps (`max_pooled_brotli_decoders = 1`, `max_pooled_decoders_per_codec = 4`, `brotli_decoder_arena_bytes`) cutting idle client Brotli reservations from 20+ MiB/shard to <= 2 MiB/shard at `alloc_spy == 0`.
  - Consolidated anti-bomb input/output accounting into `DecompressionBudget` (`perno_compress.spi`) across DEFLATE/gzip/zlib, Zstd, Brotli, and identity decoders.
- **Benchmarks & Interop**:
  - Added HPACK (`encode`, `decode`, Huffman) and HTTP/2 (`H2FrameHeader.decode`, `H2Codec.step`) microbenchmarks to `bench/bench_http_parsers.mojo`, live RFC 8441 Extended CONNECT interop coverage in `tests/test_curl_h2spec_interop.mojo`, and `oha` macOS fallback in `bench/run_benchmarks.sh`.

### Changed

- **Mojo `1.3.0` Idioms & Upstream Hygiene**:
  - Migrated 100% of `ImmUntrackedOrigin` / `MutUntrackedOrigin` to `ImmUnsafeUntrackedOrigin` / `MutUnsafeUntrackedOrigin` across `perno_http`, `perno_compress`, `tests`, `bench`, and `examples`.
  - Replaced raw `__mlir_op."pop.global_alloc"` singletons in `perno_compress/ffi/{zstd,brotli}.mojo` with `std.ffi._Global` and added `cpu_relax()` + `sched_yield` backoff during cold-start FFI `dlopen` contention.
  - Cleaned internal upstream `perno.{core,io,sched}.*` and `perno_tls.backend.openssl3` imports in `tests/` and `bench/` to public `perno` / `perno.spi` / `perno_tls` / `perno_tls.spi` facades.
  - Refreshed `PERNO_WEB_GUIDE.md` to `0.2.0` / `v1.3.0` tags and stable `mojo ==1.3.0`.

### Fixed

- **Wave 1 Hardening (`e6ae19f`, `5cf125a`)**:
  - Threaded `request_timeout` and `StopToken` into streaming client request body reads (`H1ClientConn`, `H2ClientConn`), raised `H2Codec` `_RECENT_RESET_CAP` to `256`, tightened `Extensions` `Send` / upgrade-capture semantics (eliminating speculative heap allocation on untrusted `Connection: upgrade` headers), added peak buffer high-water shrinking, aligned RFC 8441 `2xx` CONNECT responses, tightened `alloc_spy.c` 40-byte `WPACKET` caller attribution, and hardened `perno_ws` split control frames, H1 close bounds, linear guards, TLS caching, and sanitizers.

## [v1.3.0] - 2026-12-20

Tagged at commit `d148542` (package version `0.2.0`, aligned to stable Mojo `1.3.0` (`421b1046`)).

### Changed

- Upgraded `perno-http`, `perno-compress`, and `perno-ws` to stable **Mojo `1.3.0` (`421b1046`)** on `https://conda.modular.com/max/`, exact-pinning `mojo ==1.3.0` / `mojo-compiler ==1.3.0` across Pixi manifests, Conda recipes, CI workflows, `_compat` version metadata, and documentation.
- Updated pinned upstream dependencies to `perno` `v1.3.0` (`14a2689`) and `perno-tls` `v1.3.0` (`43c1cff`), refreshing `pixi.lock` for `osx-arm64`, `linux-64`, and `linux-aarch64`.

### Performance

- Added `H1Parser._parse_head_into_self -> Bool` behind an `@inline(.always)` `H1Parser.parse_head` wrapper in `perno_http/spi/h1_codec.mojo`, eliminating the Mojo `1.3.0` `Optional[H1Head]` sret scalarization regression on the HTTP/1.1 parsing hot path.
- Replaced hot-path `unsafe_from_address` pointer reconstructions in `_BrotliArena` (`perno_compress/perno_compress/ffi/brotli.mojo`) with provenance-preserving `unsafe_offset` arithmetic.
- Refreshed comparative benchmarks (`bench/BENCHMARK_REPORT.md`, `docs/benchmarks.md`, and `README.md`) on stable Mojo `1.3.0` (`421b1046`).

### Fixed

- Updated `pop.global_alloc` `Pointer` constructors in `perno_compress/perno_compress/ffi/{brotli,zstd}.mojo` from `_mlir_value=` to `kgen_pointer=` for Mojo `1.3.0` compatibility.
- Trimmed Linux `x86_64` `-O0` fiber stack frames in `HeaderId.from_span`, `HttpClient.send`, and detached `H2StreamSlot` teardown, and replaced bare `external_call` `malloc`/`free` in `perno_compress` with `std.memory` `alloc`/`free`.

## [0.2.0] - 2026-12-11

100% source-additive core release (`0` breaking changes to Tier-1 `perno_http` or Tier-2 `perno_http.spi`; Tier-1 prelude remains locked at **55 / 55** symbols; `size_of[Request]() <= 1152 B`; core `perno-http` remains 100% free of `zstd`, `libbrotli*`, `perno-compress`, and `perno-ws`).

### Added — Core `perno-http` `0.2.0`

- **RFC 8441 HTTP/2 Extended CONNECT (`perno_http`, `perno_http.spi`)**:
  - `H2SettingId.ENABLE_CONNECT_PROTOCOL = 0x8` and additive `H2SettingsConfig.enable_connect_protocol: Bool = False` (strict monotonic `0 -> 1` transitions; rejects values `> 1` or `1 -> 0` with `PROTOCOL_ERROR`).
  - `HpackPseudoHeaders.protocol: Optional[Bytes]` (validates `1*tchar`, rejects duplicates, non-`CONNECT`, and response `:protocol`) and `H2ExtendedConnectProtocol(Bytes)` (`Send`) attached in `req.extensions` (zero growth to `Request` size).
  - Server routing of Extended CONNECT `:path` -> `req.uri`, `:authority` -> `Host`, and suppression of automatic `Content-Length` on `2xx CONNECT` responses.
  - Bidirectional `H2StreamIo` + split `(H2StreamReadHalf, H2StreamWriteHalf)` in `perno_http.spi` (supporting both server `H2StreamIo.from_server_parts(...)` and client streams, with non-aborting `read_with(timeout=...)` and deterministic drop order).
  - `H2ClientConn` / `ClientConnection`: `peer_enable_connect_protocol()`, `wait_peer_settings(...)`, `open_extended_connect(...)`, and `into_extended_connect(...)`.
  - `ClientConnection.send_upgrade(...)` & `H1ClientConn.send_upgrade(...)` for HTTP/1.1 `101 Switching Protocols` upgrades, preserving parser-buffered trailing bytes in `UpgradedIo.prebuf`.
- **RFC 6265 `CookieJar` (`perno_http`, `perno_http.spi`)**:
  - Added `Cookie.expires: Optional[UInt64]` parsed via `parse_http_date` and formatted via `format_imf_fixdate` in `perno_http.spi`.
  - Added shard-local (`!Send`) `CookieJar` and `Send` `CookieJarConfig` (`max_total_cookies=4096`, `max_cookies_per_domain=50`, `max_cookie_bytes=4096`, virtual-clock `io.io_wall_now_ns()`, LRU eviction, IP-literal and bare-TLD `Domain=` rejection, `Secure`, `__Host-`, and `__Secure-` prefix enforcement, `Max-Age` precedence over `Expires`, RFC 6265 §5.4 sorting).
  - Added `.cookie_store(Bool)` and `.cookie_jar(CookieJarConfig)` to Tier-1 `ClientBuilder`, wired into `HttpClient.send` and redirect loops (stripping manual `Cookie` headers on cross-origin redirects).
- **Shared Sans-I/O Multipart (`perno_http.spi`)**:
  - `MultipartParser`, `MultipartLimits`, `PartHeader`, `MultipartPartMeta`, `MultipartEvent`, `validate_multipart_boundary`, and `parse_multipart_boundary` powered by `perno.bytes.find_subslice`.
  - Streaming `MultipartForm` / `MultipartPart` upload encoder with 128-bit `io.io_fill_random` boundaries, RFC 7578 parameter escaping, in-memory `Body.full` fast path, and `BodyChannel` streaming producer support for `HttpClient`.
- **Additional Interned `HeaderId` Tags**:
  - Added `HeaderId.SEC_FETCH_SITE`, `HeaderId.X_CSRF_TOKEN`, and `HeaderId.SEC_WEBSOCKET_EXTENSIONS`.

### Added — Optional Sibling Package `perno-compress` `0.2.0` (`perno_compress/`)

- Pure-Mojo `Crc32`, `Adler32`, pooled `DeflateEncoder`/`DeflateDecoder` (`alloc_spy == 0`), `GzipEncoder`/`GzipDecoder`, `ZlibEncoder`/`ZlibDecoder`, plus RFC 7692 sync-flush `RawDeflateStreamEncoder`/`RawDeflateStreamDecoder` in `perno_compress.spi` (zero `zstd`/`brotli` `dlopen` cost).
- Lazy `OwnedDLHandle` `ZstdLib` (`libzstd.1`, `10500 <= ZSTD_versionNumber() < 20000`, web-tier default level `3`, `ZSTD_d_windowLogMax = 23` 8 MiB cap, pooled `ZSTD_CCtx`/`ZSTD_DCtx`, `alloc_spy == 0`) and `BrotliLib` (`libbrotlicommon.1` opened first with `RTLD.NOW | RTLD.GLOBAL` and closed last, `(Brotli*Version() >> 24) == 1`, web-tier default quality `4`, shard-local `brotli_alloc_func`/`brotli_free_func` arena achieving `alloc_spy == 0` at quality 4 with transparent `malloc`/`free` fallback for large windows).
- Incremental `DecompressionLimits` (`16 MiB` output cap, `100:1` ratio cap after `64 KiB` floor, max 2 layers), `has_no_transform(headers)`, unified `StreamEncoder`/`StreamDecoder`, and `DecompressionClientLayer` for transparent `HttpClient` response decompression over `BodyChannel`.

### Added — Optional Sibling Package `perno-ws` `0.2.0` (`perno_ws/`)

- RFC 6455 WebSocket engine (`WsFrameCodec`, `WebSocket`, `WsReadHalf`/`WsWriteHalf` via zero-vtable `WsTransport` supporting both HTTP/1.1 `UpgradedIo` and RFC 8441 HTTP/2 `H2StreamIo`, SIMD 16-byte XOR masking, bounded `close()` timeout, colocated `sha1`/`base64`).
- RFC 7692 `permessage-deflate` over `perno_compress.spi`'s pure-Mojo pooled DEFLATE (default `no_context_takeover=True`, `max_decompressed_message_bytes = WsConfig.max_message_bytes` across fragments, `1002` rejection of `RSV1=1` when unnegotiated, `1009` rejection on decompression bombs, extension negotiation parser/formatter).
- DST-deterministic `WsHeartbeat` / `WsHeartbeatConfig` automatic ping/pong keepalive loop (`io.io_now_ns()`).
- `WsClient` / `ws_connect` supporting both HTTP/1.1 `101 Switching Protocols` and RFC 8441 HTTP/2 Extended CONNECT (including live TLS 1.3 `h2` ALPN, multiplexed streams via `connect_h2_on`, and `H2_THEN_H1` fallback).

### Changed

- Pinned upstream `perno` `0.2.0` (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`) and `perno-tls` `0.2.0` (`f2f3fe24c94242913fb7079f05be439078c155a5`); tightened `conda.recipe/recipe.yaml` to `perno >=0.2.0,<0.3` and `perno-tls >=0.2.0,<0.3`.
- Added strict core `perno-http` zero-leakage CI checks verifying `.conda` `info/index.json`, `pixi.lock`, `conda.recipe/recipe.yaml`, and consumer `$PREFIX` remain free of `zstd`/`libbrotli*`/`perno-compress`/`perno-ws`.

### Migration Notes (`0.1.0 -> 0.2.0`)

- No breaking API changes: all `0.1.0` Tier-1 `perno_http` and Tier-2 `perno_http.spi` imports compile unchanged.
- Precompiled `.mojoc` artifacts remain exact-pinned to `mojo-compiler ==1.3.0.dev2026120805`.

## [0.1.0] - 2026-12-10

- Initial public release of Perno-HTTP: zero-alloc (`alloc_spy == 0`) HTTP/1.1 and HTTP/2 Sans-I/O SIMD codecs, `HttpServer` (`serve_all_shards`, `MakeService`/`LayeredMakeService`, `UpgradedIo`, `BodyChannel`, `DateCache`, two-phase `GOAWAY` linger), shard-local pooled `HttpClient` & `ClientConnection` (`no_tls()`, `probe_idle_healthy`, H2 single-flight coalescing, redirects), RFC 9110/6265 wire helpers, security/smuggling defenses, and `SimProactor` DST.
