# Perno-Compress (`perno_compress`)

**Optional, zero-allocation HTTP & WebSocket compression sibling package for [Perno-HTTP](../README.md).**

`perno-compress` (`0.2.0`) lives in the `perno_compress/` subdirectory of `perno-http`. Core `perno-http` remains **100% free** of `zstd`, `libbrotli*`, and `perno_compress` dependencies — users who do not need compression pay zero native library overhead.

## Features

- **Pure-Mojo DEFLATE / Gzip / Zlib & RFC 7692 Sync-Flush:** Pooled encoders/decoders (`alloc_spy == 0`) with zero `dlopen` cost; consumed by [`perno-ws`](../perno_ws/README.md) without loading `libzstd` or `libbrotli`.
- **Lazy Versioned Zstd & Brotli FFI:** Loads `libzstd.1` (default level `3`, `windowLogMax = 23`) and `libbrotli*` (default quality `4`, shard-local slab arena with large-window fallback) lazily on first use with `alloc_spy == 0` steady state.
- **Incremental Decompression Bomb Protection:** `DecompressionLimits` (`16 MiB` output cap, `100:1` ratio cap after `64 KiB`, max `2` layers) checks every chunk before growth.
- **Transparent Client Middleware:** `DecompressionClientLayer` advertises `Accept-Encoding` and streams decompressed responses over `BodyChannel` while passing `HEAD`, `Range`, `206`, and empty bodies untouched.

## Installation

Add `perno-compress` alongside `perno-http` in your `pixi.toml` (`mojo ==1.3.0`):

```toml
[workspace]
name = "my-compress-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.0" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.0", subdirectory = "perno_compress" }
```

Pixi resolves `zstd >=1.5,<2`, `libbrotlidec >=1.0,<2`, and `libbrotlienc >=1.0,<2` automatically without touching core `perno-http`.

## Quickstart

One-shot Zstd/Brotli and streaming bomb-guarded Gzip compression:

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
    var payload = "perno-compress zstd (level 3) & brotli (quality 4)! " * 8
    var raw = payload.as_bytes()

    var z_wire = ZstdEncoder.encode(raw)
    assert_equal(ZstdDecoder.decode(z_wire.as_span()), Bytes.copy_from(raw))

    var b_wire = BrotliEncoder.encode(raw)
    assert_equal(BrotliDecoder.decode(b_wire.as_span()), Bytes.copy_from(raw))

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
    _ = decompress(
        ContentEncoding.DEFLATE, compress(ContentEncoding.DEFLATE, raw).as_span()
    )
```

## API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `26 <= 35` gated)* | `perno_compress` | `StreamEncoder`, `StreamDecoder`, `compress`, `decompress`, `ContentEncoding`, `CompressionConfig`, `DecompressionLimits`, `DecompressionClientLayer`, `Deflate*`/`Gzip*`/`Zlib*`/`Zstd*`/`Brotli*` encoders & decoders, `has_no_transform`, `negotiate_content_encoding`, `CompressError` |
| **Tier 2** *(Systems Interface)* | `perno_compress.spi` | `RawDeflateStreamEncoder`, `RawDeflateStreamDecoder`, `Crc32`/`Adler32`, `ZstdLib`, `BrotliLib`, `check_decompression_limits`, default level/window constants |

## See Also

- [Perno-HTTP README](../README.md) · [Compatibility & Packaging](../docs/compatibility.md) · [Contributing & Test Commands](../CONTRIBUTING.md) · [Security Policy](../SECURITY.md) · [Apache-2.0 License](../LICENSE)
