# Architecture & Zero-Allocation Memory Lifecycle

`perno-http` achieves **`alloc_spy == 0`** in steady-state HTTP/1.1 and HTTP/2 request/response processing by combining `perno.bytes` refcounted slab recycling, inline small-vector headers, SIMD Sans-I/O codecs, and stack-resident per-shard caches.

> **Related Guides:** [Getting Started](getting-started.md) · [Server](server.md) · [Client](client.md) · [Testing & DST](testing-dst-and-sanitizers.md)

---

## 1. `ConnReadSlab` & `ConnWriteBuf` Recycling

1. **`ConnReadSlab` (`perno_http.slab`):** Preallocates a `64 KiB` `BytesMut` slab per connection. `Uri`, `Method`, `HeaderEntry.value`, and `Body.Full` hold zero-copy `Bytes` slices into this block. When a handler completes and drops `Request` (and `HeaderMap.clear()` zeroes inline slots), the slab refcount returns to `1`, allowing `BytesMut.reserve()` to reclaim the exact same `64 KiB` allocation in-place with zero `malloc`/`free` calls.
2. **`ConnWriteBuf` (`perno_http.slab`):** Holds a single reusable `BufChain` (`chain.clear()` retains `List[Bytes]` vector capacity) and `16 KiB` `BytesMut` scratch buffer. Responses serialize into `scratch`, push frozen slices into `chain`, flush via `MaybeTlsStream.write_chain(io, chain)`, and reset via `reset_after_write()`.

---

## 2. `HeaderMap` (16 Inline Slots) & `HeaderId`

- `HeaderMap` stores up to `HeaderMap.INLINE_CAP` (`16`) `HeaderEntry` structs inline inside an `Array[HeaderEntry, 16]` before spilling to `_overflow: List[HeaderEntry]`.
- `HeaderId` maps `64` common HTTP/1.1 & HTTP/2 lowercase header names to a `1`-byte tag (`UInt8`). When `id != HeaderId.CUSTOM`, `HeaderEntry.name` remains empty `Bytes()` and resolves from static bytes (`id.as_static_bytes()`).

---

## 3. `Extensions` (8-Byte Type-Indexed Map)

- `size_of[Extensions]() == 8` (`Optional[MutPointer[_ExtensionsBox, MutUntrackedOrigin]]` null-pointer niche): **zero heap allocations when empty**.
- Keys use `reflect[T].name()` + compile-time 64-bit FNV-1a hash with exact `StaticString` byte-slice verification on lookup (zero collision risk, immune to LLVM ICF).
- Enforces `T: Send & Deinitable` on `insert()` and stores a monomorphized destructor function pointer (`_typed_drop[T]`) per entry.

---

## 4. Tier-2 Sans-I/O SIMD Codecs (`perno_http.spi`)

All routines in `perno_http.spi` perform zero I/O and zero blocking:

```mojo
from std.testing import assert_equal, assert_true

from perno.bytes import BytesMut
from perno_http import HeaderMap
from perno_http.spi import (
    H1Parser,
    PrefaceMatch,
    find_crlf_crlf,
    is_h2_preface_prefix,
    scan_header_name_end,
    validate_header_value_simd,
)


def main() raises:
    var raw = "GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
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
    assert_equal(String(from_utf8_lossy=head.value().uri.path().as_span()), "/hello")
```

- **HPACK (`HpackDecoder`, `HpackEncoder`):** Implements RFC 7541 static table (`61` entries), dynamic table ring buffer with configurable cap, and RFC 7541 Appendix B Huffman coding (validating EOS padding per §5.2). `HpackDecoder` recycles an internal `BytesMut` scratch buffer for zero-alloc steady-state decoding.
- **HTTP/2 (`H2Codec`, `H2FrameHeader`):** Implements strict RFC 9113 frame encoding/decoding, stream/connection flow control, pseudo-header validation, `Content-Length` sum verification, and CVE-2023-44487 / CVE-2024-27316 flood caps.

---

## 5. `DateCache` (Zero Global / Zero `libc` IMF-Fixdate)

`DateCache` is shard/server-owned (`!Sync`) and uses Howard Hinnant's pure-integer `civil_from_days` algorithm to format exact 29-byte RFC 9110 §5.6.7 IMF-fixdate timestamps (`"Day, DD Mon YYYY HH:MM:SS GMT"`), recomputing at most once per Unix second from the injected `Io` clock (`SimProactor.wall_now_ns()` or `WallClock.now_unix_secs()`).
