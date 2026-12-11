# Architecture & Zero-Allocation Memory Lifecycle

`perno-http` achieves **`alloc_spy == 0`** in steady-state HTTP/1.1 and HTTP/2 request/response processing by combining `perno.bytes` batched-refcount slab recycling, compact stack-resident message types, `MaybeUninit` small-vector headers, SIMD Sans-I/O codecs, and per-shard caches. All library modules in `perno_http/` import strictly from public upstream facades (`perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls`) with zero private field surgery and zero proactor bitcast ladders.

> **Related Guides:** [Getting Started](getting-started.md) · [Server](server.md) · [Client](client.md) · [Testing & DST](testing-dst-and-sanitizers.md)

---

## 1. Compact Value Layout & `ConnReadSlab` / `ConnWriteBuf` Recycling

1. **Compact Message Structs:** `BodyStream` boxes optional trailers lazily (`Optional[MutPointer[HeaderMap, ...]]`), and `HeaderMap` stores `12` `MaybeUninit[HeaderEntry]` inline slots (constructed only on write, moved on remove, SIMD-validated), keeping core structs small on fiber stacks (`size_of[Body]() <= 256`, `size_of[HeaderMap]() <= 800`, `size_of[Request]() <= 1152`, `size_of[Response]() <= 1024`, `size_of[Extensions]() == 8`).
2. **`ConnReadSlab` (`perno_http.slab`) & Batched Refcounts:** Preallocates a `64 KiB` `BytesMut` slab per connection and uses safe `BytesMut.{writable_spare_span, commit_written, reclaim_if_unique}` APIs. When `H1Parser.parse_head` sees a complete strict-CRLF head (`find_crlf_crlf`), `_parse_head_batch` calls `BytesMut.split_to_batch(head_len, 32)` to reserve slice references in **one atomic `fetch_add`** per request instead of per-header refcount increments. Once the handler drops `Request` and `HeaderMap.clear()` runs, the slab block refcount returns to `1` and `reclaim_if_unique()` recycles the exact same `64 KiB` allocation in place (`alloc_spy == 0`).
3. **`ConnWriteBuf` (`perno_http.slab`):** Holds a single reusable `BufChain` (`chain.clear()` retains `List[Bytes]` capacity) and `16 KiB` `BytesMut` scratch buffer. Single-pass `H1Encoder` serializes responses into `scratch`, pushes frozen slices into `chain`, flushes via `MaybeTlsStream.write_chain_with`, and reclaims `scratch` in place via `reset_after_write()`.
4. **Hot-Path Parse & Body Fast-Paths:**
   - Buffered fixed-length H1 bodies already resident in `ConnReadSlab` are handed to handlers as zero-copy `Body.full(slab.split_to(cl))` without constructing a `BodyStream`.
   - Streaming H1 responses coalesce chunks up to `64 KiB` before flushing; H2 responses coalesce `HEADERS` + `DATA` frames into a single writer enqueue; client H2 `DATA` writes avoid intermediate copies; `BodyEvent.take_data()` moves chunks out cleanly.
   - `Method._match_standard_tag` uses length-switched word matching; origin-form `Uri.parse` runs in a single pass; `Uri.path_span()` and `Uri.query_span()` expose borrowed spans with zero atomic RMWs.

---

## 2. `HeaderMap` (`12` Inline Slots) & `HeaderId` (`75` Interned Tags)

- `HeaderMap` stores up to `HeaderMap.INLINE_CAP` (`12`) `HeaderEntry` structs inline inside `Array[MaybeUninit[HeaderEntry], 12]` (zero construction cost for unused slots) before spilling to `_overflow: List[HeaderEntry]`.
- `HeaderId` maps **`75`** common HTTP/1.1 & HTTP/2 lowercase header names to a `1`-byte tag (`UInt8`), including web security, CSRF, CORS, WebSocket, and SSE headers (`X_CONTENT_TYPE_OPTIONS`, `X_FRAME_OPTIONS`, `REFERRER_POLICY`, `STRICT_TRANSPORT_SECURITY`, `SEC_FETCH_SITE`, `X_CSRF_TOKEN`, `SEC_WEBSOCKET_PROTOCOL`, `SEC_WEBSOCKET_EXTENSIONS`, `ACCESS_CONTROL_REQUEST_METHOD`, `ACCESS_CONTROL_REQUEST_HEADERS`, `X_ACCEL_BUFFERING`). When `id != HeaderId.CUSTOM`, `HeaderEntry.name` remains empty `Bytes()` and resolves from static bytes (`id.as_static_bytes()`).

---

## 3. `Extensions` (`8`-Byte Type-Indexed Map)

- `size_of[Extensions]() == 8` (`Optional[MutPointer[_ExtensionsBox, MutUntrackedOrigin]]` null-pointer niche): **zero heap allocations when empty**.
- Keys use `reflect[T].name()` + compile-time 64-bit FNV-1a hash with exact `StaticString` byte-slice verification on lookup (zero collision risk, immune to LLVM ICF).
- Enforces `T: Send & Deinitable` on `insert()` (keeping `Extensions` itself `Send`, while `Request`/`Response` remain `!Send` due to shard-local `BodyStream`s) and stores a monomorphized destructor function pointer (`_typed_drop[T]`) per entry.

---

## 4. `BodyChannel` & `H1ServerBodyLease`

- **`BodyChannel` (Tier 1, `BodySender` in `perno_http.spi`):** `var tx, body = BodyChannel.open(io, capacity=16, stop_token=tok)` creates a bounded streaming `(BodySender, Body)` pair with backpressure (`send_data`, `try_send_data`, `send_trailers`, `close`, `fail`) and automatic peer-disconnect cancellation (`tx.peer_stop_token()`), replacing internal `H2BodySlot` plumbing.
- **`H1ServerBodyLease`:** H1 streaming request bodies (`BodyStream.from_h1_server`) track active connection-buffer leases so returning early or dropping a `BodyStream` after the connection exits cannot dangle into freed stack/slab memory; `BodyStream.next_chunk` also threads `timeout` and `StopToken` cleanly.

---

## 5. Tier-2 Sans-I/O SIMD Codecs & RFC Wire Helpers (`perno_http.spi`)

All routines in `perno_http.spi` perform zero I/O and zero blocking:

```mojo
from std.testing import assert_equal, assert_true

from perno.bytes import BytesMut
from perno_http import HeaderMap
from perno_http.spi import (
    Cookie,
    H1Parser,
    PrefaceMatch,
    find_crlf_crlf,
    is_h2_preface_prefix,
    parse_byte_range,
    parse_http_date,
    parse_media_type,
    scan_header_name_end,
    validate_header_value_simd,
)


def main() raises:
    var raw = "GET /hello?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert_true(find_crlf_crlf(raw.as_bytes()) >= 0)

    var name_scan = scan_header_name_end("Content-Type: text/plain".as_bytes())
    assert_equal(name_scan[0], 12)
    assert_true(name_scan[1])
    assert_true(validate_header_value_simd("text/plain; charset=utf-8".as_bytes()))

    assert_equal(
        is_h2_preface_prefix("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_bytes()),
        PrefaceMatch.MATCHED,
    )

    var buf = BytesMut(capacity=128)
    buf.extend(raw)
    var parser = H1Parser()
    var hdrs = HeaderMap()
    var head = parser.parse_head(buf, hdrs)
    assert_true(Bool(head))
    var h = head.unsafe_take()
    assert_equal(String(from_utf8_lossy=h.uri.path_span()), "/hello")
    assert_equal(String(from_utf8_lossy=h.uri.query_span().value()), "x=1")

    assert_equal(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT".as_bytes()).value(),
        UInt64(784111777),
    )
    assert_true(parse_byte_range("bytes=0-49".as_bytes(), Int64(100)).is_partial())
    var mt = parse_media_type("application/json; charset=utf-8".as_bytes())
    assert_equal(String(from_utf8_lossy=mt.essence.as_span()), "application/json")
    var ck = Cookie(name=String("sid"), value=String("abc"))
    assert_true(len(ck.to_set_cookie_bytes()) > 0)
```

- **SIMD Scanners (`perno_http.spi.simd_scan`):** Delegates `find_byte`, `find_crlf`, `find_crlf_crlf`, `ascii_tolower_simd`, and `ascii_tolower_inplace_simd` to `perno.bytes` portable SIMD, while `find_cr_or_lf` and `scan_header_name_end` use `pack_bits` + `count_trailing_zeros` with nibble/range masks.
- **RFC 9110 & RFC 6265 Wire Helpers (`perno_http.spi`):** `parse_http_date` (all 3 RFC 9110 date formats), `format_imf_fixdate` / `IMF_FIXDATE_LEN`, `ByteRangeSpec` / `parse_byte_range` / `format_content_range`, `etag_strong_eq` / `etag_weak_eq` / `if_match_matches` / `if_none_match_matches` / `if_range_matches`, `parse_accept_encoding` / `select_accept_encoding` / `parse_content_encoding_tokens`, `parse_media_type`, `Cookie` / `SameSite` / `parse_cookie_header`, `percent_decode_span` / `QueryPairIter`, `trim_ows`, `ascii_eq_ignore_case`, and `validate_header_name` / `validate_header_value`.
- **HPACK (`HpackDecoder`, `HpackEncoder`):** Implements RFC 7541 static table (`61` entries), dynamic table ring buffer with dynamic `Date` caching, RFC 7541 §4.2 min+final dynamic table size updates, RFC 7541 Appendix B Huffman coding (validating EOS padding per §5.2), and RFC 9113 leading/trailing SP/HTAB rejection. `HpackDecoder` recycles an internal `BytesMut` scratch buffer for zero-alloc steady-state decoding.
- **HTTP/2 (`H2Codec`, `H2FrameHeader`):** Implements strict RFC 9113 frame encoding/decoding plus RFC 8441 Extended CONNECT (`H2SettingId.ENABLE_CONNECT_PROTOCOL = 0x8`, `:protocol` pseudo-header validation, `H2ExtendedConnectProtocol`, `H2StreamIo`), O(1) `H2StreamIndexMap` stream lookup, `_was_recently_reset` post-reset tracking, `conn_recv_window` refunding, `0x7FFF_FFFF` stream-ID exhaustion cap, `:path`/`:authority == host` validation, `Content-Length` sum verification, and CVE-2023-44487 / CVE-2024-27316 flood caps.

---

## 6. `DateCache` (Zero Global / Zero `libc` IMF-Fixdate)

`DateCache` is shard/server-owned (`!Sync`) and uses Howard Hinnant's pure-integer `civil_from_days` algorithm (`format_imf_fixdate`) to format exact 29-byte RFC 9110 §5.6.7 IMF-fixdate timestamps (`"Day, DD Mon YYYY HH:MM:SS GMT"`), recomputing at most once per Unix second directly from `io.io_wall_now_ns() // 1_000_000_000` (virtual under `SimProactor`, zero proactor bitcasts).

---

## 7. v0.2.0 Core Protocol Extensions & Zero-Leakage Sibling Boundary

- **RFC 8441 Extended CONNECT (`H2ExtendedConnectProtocol`, `H2StreamIo`):** `H2SettingsConfig.enable_connect_protocol` advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (monotonic `0 -> 1`, rejecting values `> 1` with `PROTOCOL_ERROR`). Incoming Extended CONNECT streams attach `H2ExtendedConnectProtocol(Bytes)` to `req.extensions` (keeping `size_of[Request]() == 1016 B <= 1152 B`) and expose bidirectional `H2StreamIo` (`into_split`, `close_with`, `abort`) without leaking internal H2 driver frames.
- **RFC 6265 `CookieJar` (`perno_http.spi`):** Per-shard cookie store bounded by `CookieJarConfig` (`max_total_cookies = 4096`, `max_cookies_per_domain = 50`, `max_cookie_bytes = 4096`) with LRU eviction, `io.io_wall_now_ns()` expiration (`Cookie.expires` via `parse_http_date` & `Max-Age`), IP-literal / bare-TLD `Domain=` rejection, and `Secure` / `__Host-` / `__Secure-` enforcement.
- **Shared Sans-I/O Multipart (`perno_http.spi`):** `MultipartParser` parses arbitrary chunk boundaries using `perno.bytes.find_subslice` under `MultipartLimits`; `MultipartForm` / `MultipartPart` encode RFC 7578 uploads with `io.io_fill_random` boundaries into either replayable `Bytes` or backpressured `BodyChannel` streams.
- **Zero-Leakage Sibling Split:** [`perno_compress`](../perno_compress/README.md) (`zstd`, `libbrotli*`, pure-Mojo DEFLATE) and [`perno_ws`](../perno_ws/README.md) (RFC 6455/7692/8441) live as opt-in subdirectory packages in this repository. Core `perno_http` keeps its Tier-1 prelude strictly at `55/55` symbols and is gated in CI (`test-zero-leakage`, `.conda` `info/index.json`, and consumer `pixi.lock`) to never pull `zstd`, `libbrotli*`, `perno_compress`, or `perno_ws`.
