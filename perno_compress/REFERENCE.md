# `perno_compress` Technical Reference

Detailed defaults, native library behavior, safety limits, and full public API surface moved out of [`README.md`](README.md).

## Codec Defaults & Native Libraries

- **Pure-Mojo DEFLATE / Gzip / Zlib & RFC 7692 Sync-Flush:** Pooled encoders/decoders (`alloc_spy == 0`) with zero `dlopen` cost. Consumed by [`perno-ws`](../perno_ws/README.md) without loading `libzstd` or `libbrotli`.
- **Lazy Versioned Zstd FFI:** Loads `libzstd.1` lazily on first use with default level `3`, `windowLogMax = 23`, and `alloc_spy == 0` steady state.
- **Lazy Versioned Brotli FFI:** Loads `libbrotlicommon.1` / `libbrotlienc.1` / `libbrotlidec.1` lazily on first use with default quality `4` and a shard-local slab arena with large-window fallback (`alloc_spy == 0` steady state).
- **Conda Dependencies:** Core `perno-http` remains free of native compression libs. Installing `perno-compress` resolves `zstd >=1.5,<2`, `libbrotlidec >=1.0,<2`, and `libbrotlienc >=1.0,<2`.

## Decompression-Bomb Protection (`DecompressionLimits`)

`DecompressionLimits` checks every chunk before growing output buffers:
- Default output cap: `16 MiB`.
- Default expansion ratio cap: `100:1` (enforced after `64 KiB` of output).
- Default max stacked encoding layers: `2`.

## `DecompressionClientLayer` Behavior

- Advertises `Accept-Encoding` automatically.
- Streams decompressed responses over `BodyChannel`.
- Leaves `HEAD`, `Range`, `206 Partial Content`, and empty bodies untouched.

## Complete API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `26 <= 35` gated)* | `perno_compress` | `StreamEncoder`, `StreamDecoder`, `compress`, `decompress`, `ContentEncoding`, `CompressionConfig`, `DecompressionLimits`, `DecompressionClientLayer`, `DecompressionClientService`, `DeflateEncoder`/`DeflateDecoder`, `GzipEncoder`/`GzipDecoder`, `ZlibEncoder`/`ZlibDecoder`, `ZstdEncoder`/`ZstdDecoder`, `BrotliEncoder`/`BrotliDecoder`, `has_no_transform`, `is_compressible_content_type`, `negotiate_content_encoding`, `parse_content_encodings`, `CompressError`, `CompressErrorCode`, `PERNO_COMPRESS_VERSION` |
| **Tier 2** *(Systems Interface)* | `perno_compress.spi` | `RawDeflateStreamEncoder`, `RawDeflateStreamDecoder`, `Crc32`/`Adler32`, `ZstdLib`, `BrotliLib`, `check_decompression_limits`, default level/window constants |

## See Also

- [Perno-Compress README](README.md) · [Agent Guide](AGENTS.md) · [Compatibility & Packaging](../docs/compatibility.md) · [Contributing](../CONTRIBUTING.md)
