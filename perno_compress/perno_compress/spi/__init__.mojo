"""Tier-2 Systems Programming Interface (`perno_compress.spi`).

Exports:
  - Pure-Mojo RFC 7692 `permessage-deflate` streaming codecs (`RawDeflateStreamEncoder`,
    `RawDeflateStreamDecoder`) with zero `dlopen` overhead for `perno_ws`
  - Pure-Mojo CRC-32 & Adler-32 checksums (`crc32`, `crc32_update`, `Crc32`,
    `adler32`, `adler32_update`, `Adler32`)
  - Reusable DEFLATE/gzip/zlib/Zstd/Brotli encoders & decoders
  - Non-singleton native FFI library loaders (`ZstdLib`, `BrotliLib`) & SONAME/level constants
"""

from perno_compress.codec import (
    CompressionConfig,
    ContentEncoding,
    StreamDecoder,
    StreamEncoder,
    has_no_transform,
    is_compressible_content_type,
    negotiate_content_encoding,
    parse_content_encodings,
)
from perno_compress.deflate import (
    DEFLATE_DEFAULT_LEVEL,
    Adler32,
    Crc32,
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    RawDeflateStreamDecoder,
    RawDeflateStreamEncoder,
    ZlibDecoder,
    ZlibEncoder,
    adler32,
    adler32_update,
    crc32,
    crc32_update,
)
from perno_compress.error import (
    CompressError,
    CompressErrorCode,
    DecompressionBudget,
    DecompressionLimits,
    check_decompression_limits,
)
from perno_compress.ffi.brotli import (
    BROTLI_COMMON_SONAME,
    BROTLI_DEC_SONAME,
    BROTLI_DEFAULT_DEC_ARENA_BYTES,
    BROTLI_DEFAULT_ENC_ARENA_BYTES,
    BROTLI_DEFAULT_LGWIN,
    BROTLI_DEFAULT_MAX_WBITS,
    BROTLI_DEFAULT_QUALITY,
    BROTLI_ENC_SONAME,
    BROTLI_LARGE_DEC_ARENA_BYTES,
    BROTLI_LARGE_ENC_ARENA_BYTES,
    BrotliDecoder,
    BrotliEncoder,
    BrotliLib,
)
from perno_compress.ffi.zstd import (
    ZSTD_DEFAULT_LEVEL,
    ZSTD_SONAME,
    ZSTD_WINDOW_LOG_MAX,
    ZstdDecoder,
    ZstdEncoder,
    ZstdLib,
)
