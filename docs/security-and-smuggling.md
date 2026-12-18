# Security Hardening, Request-Smuggling Defenses & Compile-Time Safety

`perno-http` enforces RFC 9110/9112/9113 protocol hardening at runtime and linear ownership / Tier-1 isolation at compile time.

> **Related Guides:** [Server](server.md) · [Client](client.md) · [Testing & DST](testing-dst-and-sanitizers.md)

---

## 1. HTTP/1.1 & URI Smuggling / Parser Defenses (RFC 9110 / RFC 9112)

- **Strict CRLF (`strict_crlf=True`):** Rejects bare `\n` and bare `\r` line endings.
- **Line folding, URI & `Host` syntax:** Rejects obs-fold (`SP`/`HTAB` starting a header line), whitespace before `:` (`Name : val`), NUL/CTL bytes in header values (`validate_header_value_simd`), forbidden URI characters and fragments (`#`) in wire targets, invalid `Host` header syntax/ports/userinfo, and `Host` mismatches against absolute-form URI authorities.
- **`Content-Length` + `Transfer-Encoding`:** Simultaneously present `Content-Length` and `Transfer-Encoding` raises `HttpErrorCode.SMUGGLING_CL_TE` (`400 Bad Request`).
- **Conflicting `Content-Length`:** Multiple or comma-separated `Content-Length` headers with differing values or non-digit bytes raise `400 Bad Request`.
- **Transfer-Encoding & HTTP/1.0 validation:** Rejects `Transfer-Encoding: chunked` on HTTP/1.0 requests and suppresses chunked framing on HTTP/1.0 responses; accepts only `Transfer-Encoding: chunked` on HTTP/1.1 (must be final/only coding) and rejects `gzip`, `deflate`, `compress`, `x-gzip`, duplicate `chunked`, or unknown transfer codings with `400`/`501` (`UNSUPPORTED_TRANSFER_ENCODING`), while passing `Content-Encoding`, `Accept-Encoding`, `Vary`, and `ETag` untouched.
- **Lifetime & Resource Limits (`LimitsConfig`, `H1ServerBodyLease`):** Caps `max_request_line_bytes` (`8 KiB` → `414`), `max_header_bytes` (`64 KiB` → `431`), `max_header_count` (`100` → `431`), `max_chunk_ext_bytes` (`1 KiB`), and `max_body_bytes` (`16 MiB` → `413`). `H1ServerBodyLease` prevents dangling slab-pointer UAF if a streaming H1 request body outlives the connection loop.

---

## 2. HTTP/2 DoS & CVE Defenses (RFC 9113)

- **CVE-2024-27316 (`CONTINUATION` flood):** Enforces `max_continuation_frames` (default `8` consecutive `CONTINUATION` frames) and `max_header_block_bytes` (`64 KiB`), responding with `H2ErrorCode.ENHANCE_YOUR_CALM` + `GOAWAY`.
- **CVE-2023-44487 (Rapid Reset) & Control Floods:** Sliding-window rate caps (`flood_window_ns = 1s`) on `RST_STREAM` (`200`), non-ACK `PING` (`100`), non-ACK `SETTINGS` (`100`), and zero-length `DATA` without `END_STREAM` (`100`) trigger `ENHANCE_YOUR_CALM` + `GOAWAY`.
- **Strict RFC 9113 stream & pseudo-header rules:** Validates `:path` syntax and `:authority == host` equality, tracks recently reset streams (`_was_recently_reset`), refunds `conn_recv_window` on unconsumed frames, and enforces the `0x7FFF_FFFF` 31-bit stream-ID exhaustion cap.
- **HPACK limits:** Caps dynamic table size (`4096` default), enforces RFC 7541 §4.2 min+final dynamic table size updates, rejects post-header dynamic table size updates (`COMPRESSION_ERROR`), rejects leading/trailing `SP`/`HTAB` in HTTP/2 field values, validates RFC 7541 §5.2 Huffman EOS padding, and enforces `SETTINGS_MAX_HEADER_LIST_SIZE`.
- **Server Push disabled:** Server forces `SETTINGS_ENABLE_PUSH = 0`; client rejects `PUSH_PROMISE` with `PROTOCOL_ERROR`.

---

## 3. Compile-Time Linear & Tier-1 Isolation Guarantees

Every `Closing*` guard and `LinearBody` is `not Deinitable`, `BodySender` is `not Copyable`, `CookieJar` is `!Send`, and `Extensions.insert` requires `T: Send & Deinitable` (`pixi run test-compile-fail` verifies `13` compile-fail guards).

### Dropping `ClosingHttpConnection`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno.spi import Io
from perno_http import ClosingHttpConnection


def _bad[io_origin: MutOrigin, I: Io](var g: ClosingHttpConnection[io_origin=io_origin, I=I]):
    pass


def main():
    pass
```

**Fixed:** Consume via `.serve(...)`, `.close()`, or `.abort()`:

```mojo
from perno.spi import Io
from perno_http import ClosingHttpConnection


def _good[io_origin: MutOrigin, I: Io](var g: ClosingHttpConnection[io_origin=io_origin, I=I]):
    g^.close()


def main():
    pass
```

### Dropping `ClosingClient` or `ClosingClientConnection`

**Broken (`ClosingClient`):**
<!-- doc-test: compile-fail -->
```mojo
from perno.spi import Io
from perno_http import ClosingClient


def _bad[I: Io, io_origin: MutOrigin](var c: ClosingClient[I, io_origin]):
    pass


def main():
    pass
```

**Broken (`ClosingClientConnection`):**
<!-- doc-test: compile-fail -->
```mojo
from perno.spi import Io
from perno_http import ClosingClientConnection


def _bad[I: Io, io_origin: MutOrigin](var c: ClosingClientConnection[I, io_origin]):
    pass


def main():
    pass
```

**Fixed:** Always wrap in `with client^.closing(io) as c:` or call `.close()`:

```mojo
from perno.spi import Io
from perno_http import ClosingClient, ClosingClientConnection


def _good[
    I: Io, io_origin: MutOrigin
](var c: ClosingClient[I, io_origin], var cc: ClosingClientConnection[I, io_origin]):
    with c^ as _:
        with cc^ as _:
            pass


def main():
    pass
```

### Dropping `ClosingUpgradedIo` or `LinearBody`

**Broken (`ClosingUpgradedIo`):**
<!-- doc-test: compile-fail -->
```mojo
from perno.spi import Io
from perno_http import ClosingUpgradedIo


def _bad[io_origin: MutOrigin, I: Io](var u: ClosingUpgradedIo[io_origin=io_origin, I=I]):
    pass


def main():
    pass
```

**Broken (`LinearBody`):**
<!-- doc-test: compile-fail -->
```mojo
from perno_http import LinearBody


def _bad(var b: LinearBody):
    pass


def main():
    pass
```

**Fixed:**

```mojo
from perno.spi import Io
from perno_http import ClosingUpgradedIo, LinearBody


def _good[
    io_origin: MutOrigin, I: Io
](var u: ClosingUpgradedIo[io_origin=io_origin, I=I], var b: LinearBody):
    with u^ as _:
        b^.abort()


def main():
    pass
```

### Importing Tier-2 SPI Internals from Tier-1 `perno_http`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_http import H1Parser


def main():
    _ = H1Parser()
```

**Fixed:** Import Sans-I/O codecs from `perno_http.spi`:

```mojo
from perno_http.spi import H1Parser


def main():
    var p = H1Parser()
    _ = p.is_done()
```
