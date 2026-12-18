"""Perno-Compress — Optional HTTP & WebSocket compression package for Perno-HTTP.

### Three-Tier API Stability
- **Tier 1 (`perno_compress`)**: Curated application prelude (`<= 35` symbols) —
  `PERNO_COMPRESS_VERSION`, `CompressError`, `CompressErrorCode`,
  `DecompressionLimits`, `ContentEncoding`, `CompressionConfig`,
  `StreamEncoder`, `StreamDecoder`, `compress`, `decompress`,
  `has_no_transform`, `is_compressible_content_type`,
  `negotiate_content_encoding`, `parse_content_encodings`,
  `DecompressionClientLayer`, `DecompressionClientService`,
  `DeflateEncoder`/`DeflateDecoder`, `GzipEncoder`/`GzipDecoder`,
  `ZlibEncoder`/`ZlibDecoder`, `ZstdEncoder`/`ZstdDecoder`,
  `BrotliEncoder`/`BrotliDecoder`.
- **Tier 2 (`perno_compress.spi`)**: Low-level RFC 7692 `RawDeflateStreamEncoder`
  / `RawDeflateStreamDecoder`, checksums (`crc32`, `adler32`), and native FFI
  library handles (`ZstdLib`, `BrotliLib`) for `perno_ws` and sanitizer harnesses.
- **Internal (`perno_compress._compat`)**: Isolated Mojo 1.3.0 compatibility shims.
"""

from perno_compress._compat import PERNO_COMPRESS_VERSION
from perno_compress.client_layer import (
    DecompressionClientLayer,
    DecompressionClientService,
)
from perno_compress.codec import (
    CompressionConfig,
    ContentEncoding,
    StreamDecoder,
    StreamEncoder,
    compress,
    decompress,
    has_no_transform,
    is_compressible_content_type,
    negotiate_content_encoding,
    parse_content_encodings,
)
from perno_compress.deflate import (
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    ZlibDecoder,
    ZlibEncoder,
)
from perno_compress.error import (
    CompressError,
    CompressErrorCode,
    DecompressionLimits,
)
from perno_compress.ffi.brotli import BrotliDecoder, BrotliEncoder
from perno_compress.ffi.zstd import ZstdDecoder, ZstdEncoder
