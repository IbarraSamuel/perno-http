# Perno-Compress (`perno_compress`)

**Perno-Compress** (`perno-compress 0.2.0`) is the **optional, opt-in** HTTP & WebSocket compression sibling package for [**Perno-HTTP**](../README.md), living in the `perno_compress/` subdirectory of the `perno-http` monorepo.

Core `perno-http` stays **100% free** of `zstd`, `libbrotli*`, and `perno_compress` dependencies — users who do not need HTTP compression pay zero native C library overhead.

---

## Highlights

- **Pure-Mojo Pooled DEFLATE / Gzip / Zlib & RFC 7692 Sync-Flush (`alloc_spy == 0`):**
  - Pure-Mojo `Crc32` / `Adler32` checksums and reusable `DeflateEncoder`/`DeflateDecoder`, `GzipEncoder`/`GzipDecoder`, `ZlibEncoder`/`ZlibDecoder` (default level `6`).
  - `RawDeflateStreamEncoder` / `RawDeflateStreamDecoder` (`perno_compress.spi`) implement RFC 7692 `permessage-deflate` sync-flush (with and without context takeover, rejecting trailing bytes after `BFINAL`) with **zero `dlopen` cost** — `perno_ws` consumes them without ever loading `libzstd` or `libbrotli`.
- **Lazy Versioned `OwnedDLHandle` Native Codecs (Zero Startup `dlopen`, Zero Ambient Leaks):**
  - **Zstd (`ZstdEncoder` / `ZstdDecoder`, `ZstdLib`):** Opens strictly versioned `libzstd.1.{dylib,so.1}`, asserts `10500 <= ZSTD_versionNumber() < 20000`, defaults to **web-tier level `3`**, enforces RFC 9659 `ZSTD_d_windowLogMax = 23` (`8 MiB` window cap across all frames), **never** pre-allocates from untrusted `ZSTD_getFrameContentSize()`, and pools `ZSTD_CCtx` / `ZSTD_DCtx` (`alloc_spy == 0` steady state).
  - **Brotli (`BrotliEncoder` / `BrotliDecoder`, `BrotliLib`):** Opens `libbrotlicommon.1` first (`RTLD.NOW | RTLD.GLOBAL`, destroyed last in `BrotliLib` field teardown) followed by `libbrotlidec.1` and `libbrotlienc.1` (`RTLD.NOW | RTLD.LOCAL`), asserts `(version >> 24) == 1`, defaults to **web-tier quality `4` / `lgwin = 20`**, enforces RFC 7932 §9.1 `max_wbits = 22` (`4 MiB` cap), and wires a custom shard-local coalescing slab arena (`12 MiB` encoder / `5 MiB` decoder) into `brotli_alloc_func`/`brotli_free_func` — achieving **`alloc_spy == 0` and `0` arena fallbacks** on `>= 1 MiB` payloads at default quality `4`, while gracefully falling back to Mojo `std.memory.alloc`/`dealloc` for caller-configured large windows (e.g., quality `11` / `lgwin = 24`, zero leaks under LSan & `alloc_spy`).
  - **Graceful Availability Probing:** Load failures are cached per process; check `ContentEncoding.is_available()`, `ZstdLib.is_available()`, or `BrotliLib.is_available()` before advertising optional encodings. Both `ZstdLib()` and `BrotliLib()` also expose non-singleton constructors for strict LSan `detect_leaks=1` verification.
- **Incremental Bomb Protection & `DecompressionClientLayer`:**
  - `DecompressionLimits` (`max_output_bytes = 16 MiB`, `max_expansion_ratio = 100` after a `64 KiB` floor, `max_layers = 2`) is checked incrementally on every decoded output chunk before growth, defeating `windowLog=31` and 100:1+ zip/gzip/zstd/brotli bombs.
  - `has_no_transform(headers)`, `is_compressible_content_type(ct)`, `negotiate_content_encoding(headers)`, and `parse_content_encodings(headers)` cover RFC 9110/9111 HTTP semantics (`Cache-Control: no-transform` respected).
  - `DecompressionClientLayer` wraps any `perno_http` client `Service` to advertise `Accept-Encoding` and transparently decompress `zstd`, `br`, `gzip`, and `deflate` response bodies (including stacked encodings up to `max_layers`) over `BodyChannel`, while passing `HEAD`, `Range`, `206 Partial Content`, and `0`-byte bodies straight through.

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `26 <= 35` gated)* | `perno_compress` | `PERNO_COMPRESS_VERSION`, `CompressError`, `CompressErrorCode`, `DecompressionLimits`, `ContentEncoding`, `CompressionConfig`, `StreamEncoder`, `StreamDecoder`, `compress`, `decompress`, `has_no_transform`, `is_compressible_content_type`, `negotiate_content_encoding`, `parse_content_encodings`, `DecompressionClientLayer`, `DecompressionClientService`, `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`, `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder`, `ZstdEncoder`, `ZstdDecoder`, `BrotliEncoder`, `BrotliDecoder` |
| **Tier 2** *(Systems Interface)* | `perno_compress.spi` | `RawDeflateStreamEncoder`, `RawDeflateStreamDecoder`, `Crc32`, `crc32`, `crc32_update`, `Adler32`, `adler32`, `adler32_update`, `ZstdLib`, `BrotliLib`, `DEFLATE_DEFAULT_LEVEL`, `ZSTD_DEFAULT_LEVEL` (`3`), `ZSTD_WINDOW_LOG_MAX` (`23`), `ZSTD_SONAME`, `BROTLI_DEFAULT_QUALITY` (`4`), `BROTLI_DEFAULT_LGWIN` (`20`), `BROTLI_DEFAULT_MAX_WBITS` (`22`), `BROTLI_{COMMON,DEC,ENC}_SONAME`, `check_decompression_limits` |

---

## Installation (`pixi-build-mojo`)

Opt in by adding `perno-compress` alongside `perno-http` pinned to the exact same commit SHA:

```toml
[workspace]
name = "my-compress-app"
version = "0.2.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120805"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_compress" }
```

`perno-compress` resolves `zstd >=1.5,<2`, `libbrotlidec >=1.0,<2`, and `libbrotlienc >=1.0,<2` automatically in your Pixi environment without touching core `perno-http`.

---

## Quickstart

### One-Shot, Streaming & Bomb-Guarded Codecs

```mojo
from std.testing import assert_equal, assert_true

from perno.bytes import Bytes, BytesMut
from perno_compress import (
    BrotliDecoder,
    BrotliEncoder,
    CompressionConfig,
    ContentEncoding,
    DecompressionLimits,
    StreamDecoder,
    StreamEncoder,
    ZstdDecoder,
    ZstdEncoder,
    compress,
    decompress,
)


def main() raises:
    var payload = "perno-compress web-tier zstd (level 3) & brotli (quality 4)! " * 8
    var raw = payload.as_bytes()

    # One-shot Zstd (level 3) & Brotli (quality 4, slab arena)
    var z_wire = ZstdEncoder.encode(raw)
    assert_equal(ZstdDecoder.decode(z_wire.as_span()), Bytes.copy_from(raw))

    var b_wire = BrotliEncoder.encode(raw)
    assert_equal(BrotliDecoder.decode(b_wire.as_span()), Bytes.copy_from(raw))

    # Unified streaming encoder/decoder with explicit DecompressionLimits
    var limits = DecompressionLimits(
        max_output_bytes=16 * 1024 * 1024,
        max_expansion_ratio=100,
    )
    var enc = StreamEncoder(ContentEncoding.GZIP, CompressionConfig())
    var wire = BytesMut(capacity=256)
    enc.write(raw, wire)
    enc.finish(wire)

    var dec = StreamDecoder(ContentEncoding.GZIP, limits)
    var out = BytesMut(capacity=len(raw))
    dec.write(wire.as_span(), out)
    dec.finish(out)
    assert_equal(out^.freeze(), Bytes.copy_from(raw))
    assert_true(ContentEncoding.ZSTD.is_available())
    assert_true(ContentEncoding.BROTLI.is_available())
    _ = decompress(ContentEncoding.DEFLATE, compress(ContentEncoding.DEFLATE, raw).as_span())
```

### Transparent Client Decompression (`DecompressionClientLayer`)

```mojo
from std.testing import assert_equal, assert_false, assert_true

from perno import FiberIo, StopToken, sim_run
from perno.service import Service
from perno.spi import Io, Send, SimProactor
from perno_http import Body, HeaderId, HttpError, Request, Response, StatusCode
from perno_compress import (
    DecompressionClientLayer,
    compress,
    negotiate_content_encoding,
)


@fieldwise_init
struct MockServer(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        var enc = negotiate_content_encoding(req.headers)
        var body_bytes: Body
        try:
            body_bytes = Body.full(compress(enc, "hello compressed world".as_bytes()))
        except err:
            raise err.to_http_error()
        var resp = Response(status=StatusCode.OK, body=body_bytes^)
        if not enc.is_identity():
            resp.headers.append(HeaderId.CONTENT_ENCODING, enc.as_static_string())
        return resp^


def main() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var svc = MockServer() | DecompressionClientLayer()
        var resp = svc.call(io, Request.get("/data"), StopToken())
        assert_equal(resp.status, StatusCode.OK)
        assert_false(resp.headers.contains(HeaderId.CONTENT_ENCODING))
        var plain = resp.take_body().collect(io)
        assert_equal(String(from_utf8_lossy=plain.as_span()), "hello compressed world")
        svc.on_shard_shutdown(io)
        return True

    assert_true(sim_run(_entry, seed=1, strict_fds=True).into_value())
```

---

## Build & Verification Commands (from Repo Root)

```bash
pixi run -e compress test-compress            # Prelude, DEFLATE/RFC 7692, Zstd/Brotli bombs & CLI interop, client DST, lifecycle, alloc_spy == 0
pixi run -e compress test-compress-alloc-spy  # Strict alloc_spy == 0 (q4 >= 1 MiB zero-fallback + q11/lgwin24 fallback live_delta == 0)
pixi run -e compress test-compress-asan       # ASan + UBSan (+ LSan detect_leaks=1 on Linux non-singleton teardown)
pixi run -e compress test-compress-tsan       # TSan concurrent shared-lib + shard-local codecs
pixi run -e compress test-compress-mojoc      # Isolated precompiled perno_compress.mojoc consumer (mojo run + -O3)
pixi run -e compress test-compress-pixi-build # Fresh temp pixi-build-mojo consumer workspace
```
