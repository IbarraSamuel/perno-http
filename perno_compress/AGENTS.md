# AGENTS.md — `perno-compress`

Concise guide for AI coding agents using or editing `perno_compress/`. See [`../AGENTS.md`](../AGENTS.md) for core `perno-http` conventions and CI invariants.

## Purpose & Packaging

Optional HTTP & WebSocket compression package providing pooled pure-Mojo DEFLATE/Gzip/Zlib (RFC 7692 sync-flush), lazy `OwnedDLHandle` Zstd (`libzstd.1`) & Brotli (`libbrotli*`), bomb-guarded streaming limits (`DecompressionLimits`), and `DecompressionClientLayer`.

```toml
[workspace]
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-http = ">=1.3.3,<1.4"
perno-compress = ">=1.3.3,<1.4"
```

## Public Imports

- **Tier 1 (`perno_compress`, `26 <= 35` cap):** `StreamEncoder`, `StreamDecoder`, `compress`, `decompress`, `ContentEncoding`, `CompressionConfig`, `DecompressionLimits`, `DecompressionClientLayer`, `DecompressionClientService`, `Deflate*`/`Gzip*`/`Zlib*`/`Zstd*`/`Brotli*` encoders & decoders, `has_no_transform`, `is_compressible_content_type`, `negotiate_content_encoding`, `parse_content_encodings`, `CompressError`, `CompressErrorCode`, `PERNO_COMPRESS_VERSION`.
- **Tier 2 (`perno_compress.spi`):** `RawDeflateStreamEncoder`, `RawDeflateStreamDecoder`, `Crc32`/`Adler32`, `ZstdLib`, `BrotliLib`, `check_decompression_limits`.

## Key Traps & Rules

- **Never leak into core `perno-http`:** Do not import `perno_compress`, `zstd`, or `libbrotli*` from `perno_http/` or root `pixi.toml` `[package]`/`[dependencies]`.
- **Always pass `DecompressionLimits`** when decoding untrusted wire data (`StreamDecoder`).
- **Keep pure-Mojo DEFLATE free of `dlopen`:** `perno-ws` imports `perno_compress` solely for pure-Mojo DEFLATE so WebSockets never load `libzstd` or `libbrotli`.
- **Doc tests:** `tests/test_docs.mojo` runs with `PERNO_HTTP_DOCS_TARGET=compress` against `perno_compress/README.md` (`compiled >= 1`).

## Verification Commands (from repo root)

```bash
pixi run --frozen -e compress test-compress            # Full suite (prelude, docs, alloc_spy == 0, CLI interop)
pixi run --frozen -e compress test-compress-docs       # Compile perno_compress/README.md (--Werror)
pixi run --frozen -e compress test-compress-asan       # ASan + UBSan (+ LSan on Linux)
pixi run --frozen -e compress test-compress-tsan       # TSan
pixi run --frozen -e compress test-compress-mojoc      # Isolated .mojoc consumer check
```

Reference: [`REFERENCE.md`](REFERENCE.md) · Commit prefix: `[perno-compress]`.
