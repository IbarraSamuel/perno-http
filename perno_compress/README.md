# Perno-Compress (`perno_compress`)

**Optional HTTP & WebSocket compression for [Perno-HTTP](../README.md).**

`perno-compress` adds Gzip, Deflate, Zlib, Zstd, and Brotli support plus automatic client response decompression. Keeping it in a separate package means core `perno-http` stays lightweight — you only pull in Zstd and Brotli libraries when you opt in.

## What It Offers

- **Built-in pure-Mojo compression:** Pooled DEFLATE, Gzip, and Zlib codecs with no native library loading (also reused by [`perno-ws`](../perno_ws/README.md)).
- **Lazy Zstd & Brotli support:** Loads `libzstd` and `libbrotli` only when first used, with steady zero-allocation streaming after warmup.
- **Decompression-bomb protection:** Enforces output size, expansion ratio, and layer caps on every incoming chunk.
- **Automatic client decompression:** Drop-in middleware advertises `Accept-Encoding` and streams decoded response bodies transparently.

## Installation

Add `perno-compress` alongside `perno-http` in your `pixi.toml`:

```toml
[workspace]
name = "my-compress-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3", subdirectory = "perno_compress" }
```

Pixi installs `zstd` and `libbrotli` automatically without modifying core `perno-http`.

## Quickstart

One-shot Zstd and Brotli plus streaming, size-guarded Gzip:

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

## Learn More

- [Technical Reference (`REFERENCE.md`)](REFERENCE.md) — Default compression settings, bomb-protection limits, middleware behavior, and complete API list.
- [Agent Guide (`AGENTS.md`)](AGENTS.md) — Quick reference for AI coding agents working with `perno-compress`.
- [Perno-HTTP README](../README.md) · [Compatibility & Packaging](../docs/compatibility.md) · [Contributing](../CONTRIBUTING.md) · [Security Policy](../SECURITY.md) · [License](../LICENSE)
