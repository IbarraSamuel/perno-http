"""Compression error types (`CompressErrorCode`, `CompressError`) and `DecompressionLimits`."""

from perno.spi import Send, Sync
from perno_http import HttpError, HttpErrorCode


# ===-----------------------------------------------------------------------===#
# CompressErrorCode
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct CompressErrorCode(
    Copyable,
    Defaultable,
    Equatable,
    Hashable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
    Writable,
):
    """Compact numeric error codes for pure-Mojo and native compression codecs.
    """

    var code: Int32

    comptime OK = Self(0)
    comptime CORRUPT_DATA = Self(1)
    comptime DECOMPRESSION_BOMB = Self(2)
    comptime OUTPUT_TOO_LARGE = Self(3)
    comptime INPUT_TOO_LARGE = Self(4)
    comptime TOO_MANY_LAYERS = Self(5)
    comptime CODEC_UNAVAILABLE = Self(6)
    comptime INVALID_CONFIG = Self(7)
    comptime IO = Self(8)
    comptime INTERNAL = Self(9)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def name(self) -> StaticString:
        match self.code:
            case 0:
                return "OK"
            case 1:
                return "CORRUPT_DATA"
            case 2:
                return "DECOMPRESSION_BOMB"
            case 3:
                return "OUTPUT_TOO_LARGE"
            case 4:
                return "INPUT_TOO_LARGE"
            case 5:
                return "TOO_MANY_LAYERS"
            case 6:
                return "CODEC_UNAVAILABLE"
            case 7:
                return "INVALID_CONFIG"
            case 8:
                return "IO"
            case 9:
                return "INTERNAL"
            case _:
                return "UNKNOWN"

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name())


# ===-----------------------------------------------------------------------===#
# CompressError
# ===-----------------------------------------------------------------------===#


struct CompressError(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Structured compression/decompression error convertible to `HttpError`."""

    var code: CompressErrorCode
    var message: StaticString
    var detail: String

    @inline(.always)
    def __init__(
        out self,
        code: CompressErrorCode,
        message: StaticString = "",
        var detail: String = String(),
    ):
        self.code = code
        self.message = message
        self.detail = detail^

    @staticmethod
    @inline(.always)
    def simple(code: CompressErrorCode, message: StaticString = "") -> Self:
        return Self(code=code, message=message)

    @staticmethod
    @inline(.always)
    def corrupt(message: StaticString = "corrupt compressed stream") -> Self:
        return Self(code=CompressErrorCode.CORRUPT_DATA, message=message)

    @staticmethod
    @inline(.always)
    def bomb(
        message: StaticString = "decompression expansion ratio exceeded",
    ) -> Self:
        return Self(code=CompressErrorCode.DECOMPRESSION_BOMB, message=message)

    @staticmethod
    @inline(.always)
    def output_too_large(
        message: StaticString = "decompressed output exceeds limit",
    ) -> Self:
        return Self(code=CompressErrorCode.OUTPUT_TOO_LARGE, message=message)

    @staticmethod
    @inline(.always)
    def input_too_large(
        message: StaticString = "compressed input exceeds limit",
    ) -> Self:
        return Self(code=CompressErrorCode.INPUT_TOO_LARGE, message=message)

    @staticmethod
    @inline(.always)
    def too_many_layers(
        message: StaticString = "too many content-encoding layers",
    ) -> Self:
        return Self(code=CompressErrorCode.TOO_MANY_LAYERS, message=message)

    @staticmethod
    @inline(.always)
    def codec_unavailable(
        message: StaticString = "compression codec unavailable",
    ) -> Self:
        return Self(code=CompressErrorCode.CODEC_UNAVAILABLE, message=message)

    @staticmethod
    @inline(.always)
    def invalid_config(
        message: StaticString = "invalid compression configuration",
    ) -> Self:
        return Self(code=CompressErrorCode.INVALID_CONFIG, message=message)

    @staticmethod
    @inline(.always)
    def internal(
        message: StaticString = "internal compression error",
    ) -> Self:
        return Self(code=CompressErrorCode.INTERNAL, message=message)

    @inline(.always)
    def is_limit_error(self) -> Bool:
        return (
            self.code == CompressErrorCode.DECOMPRESSION_BOMB
            or self.code == CompressErrorCode.OUTPUT_TOO_LARGE
            or self.code == CompressErrorCode.INPUT_TOO_LARGE
        )

    @inline(.always)
    def http_status_u16(self) -> UInt16:
        """Maps compression errors to canonical HTTP status codes (`413`/`415`/`400`/`501`/`500`).
        """
        match self.code.code:
            case (
                == CompressErrorCode.DECOMPRESSION_BOMB.code |
                == CompressErrorCode.OUTPUT_TOO_LARGE.code |
                == CompressErrorCode.INPUT_TOO_LARGE.code
            ):
                return 413
            case == CompressErrorCode.TOO_MANY_LAYERS.code:
                return 415
            case == CompressErrorCode.CORRUPT_DATA.code:
                return 400
            case == CompressErrorCode.CODEC_UNAVAILABLE.code:
                return 501
            case _:
                return 500

    def to_http_error(self) -> HttpError:
        """Converts `self` into a structured `perno_http.HttpError`."""
        var http_code: HttpErrorCode
        match self.code.code:
            case (
                == CompressErrorCode.DECOMPRESSION_BOMB.code |
                == CompressErrorCode.OUTPUT_TOO_LARGE.code |
                == CompressErrorCode.INPUT_TOO_LARGE.code
            ):
                http_code = HttpErrorCode.BODY_TOO_LARGE
            case (
                == CompressErrorCode.CORRUPT_DATA.code |
                == CompressErrorCode.TOO_MANY_LAYERS.code
            ):
                http_code = HttpErrorCode.COMPRESSION_ERROR
            case == CompressErrorCode.INVALID_CONFIG.code:
                http_code = HttpErrorCode.INVALID_CONFIG
            case == CompressErrorCode.IO.code:
                http_code = HttpErrorCode.IO
            case _:
                http_code = HttpErrorCode.INTERNAL_ERROR
        return HttpError(
            code=http_code,
            message=self.message,
            detail=self.detail,
        )

    def __eq__(self, other: Self) -> Bool:
        return self.code == other.code

    def write_to(self, mut writer: Some[Writer]):
        writer.write("CompressError(", self.code)
        if self.message.byte_length() > 0:
            writer.write(": ", self.message)
        if self.detail.byte_length() > 0:
            writer.write(" (", self.detail, ")")
        writer.write(")")


# ===-----------------------------------------------------------------------===#
# DecompressionLimits (Incremental Anti-Bomb Protection)
# ===-----------------------------------------------------------------------===#


struct DecompressionLimits(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
    Writable,
):
    """Strict incremental decompression-bomb protection limits.

    Defaults:
      - `max_compressed_bytes = 16 MiB`
      - `max_output_bytes = 16 MiB`
      - `max_expansion_ratio = 100` (enforced once output exceeds `ratio_floor_bytes`)
      - `ratio_floor_bytes = 65536` (64 KiB)
      - `max_encoding_layers = 2`
    """

    var max_compressed_bytes: Int
    var max_output_bytes: Int
    var max_expansion_ratio: Int
    var ratio_floor_bytes: Int
    var max_encoding_layers: Int

    @inline(.always)
    def __init__(
        out self,
        max_compressed_bytes: Int = 16 * 1024 * 1024,
        max_output_bytes: Int = 16 * 1024 * 1024,
        max_expansion_ratio: Int = 100,
        ratio_floor_bytes: Int = 65536,
        max_encoding_layers: Int = 2,
    ):
        self.max_compressed_bytes = max_compressed_bytes
        self.max_output_bytes = max_output_bytes
        self.max_expansion_ratio = max_expansion_ratio
        self.ratio_floor_bytes = ratio_floor_bytes
        self.max_encoding_layers = max_encoding_layers

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "DecompressionLimits(max_compressed_bytes=",
            self.max_compressed_bytes,
            ", max_output_bytes=",
            self.max_output_bytes,
            ", max_expansion_ratio=",
            self.max_expansion_ratio,
            ", ratio_floor_bytes=",
            self.ratio_floor_bytes,
            ", max_encoding_layers=",
            self.max_encoding_layers,
            ")",
        )


@inline(.always)
def check_decompression_limits(
    produced: Int, compressed_basis: Int, limits: DecompressionLimits
) raises CompressError:
    """Enforces `max_output_bytes` and `max_expansion_ratio` (above `ratio_floor_bytes`).
    """
    if limits.max_output_bytes >= 0 and produced > limits.max_output_bytes:
        raise CompressError.output_too_large(
            "decompressed output exceeds max_output_bytes"
        )
    if produced > limits.ratio_floor_bytes and limits.max_expansion_ratio > 0:
        var denom = compressed_basis if compressed_basis > 0 else 1
        var max_denom = Int.max // limits.max_expansion_ratio
        if denom <= max_denom and produced > denom * limits.max_expansion_ratio:
            raise CompressError.bomb(
                "decompression expansion ratio exceeds limit"
            )


struct DecompressionBudget(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
):
    """Shared zero-overhead incremental anti-bomb input/output accountant.

    Centralizes compressed-byte tracking, overflow-safe output accumulation,
    effective expansion-ratio basis selection, and `DecompressionLimits`
    enforcement across pure-Mojo DEFLATE/gzip/zlib, Zstd, Brotli, and identity
    streaming decoders.
    """

    var total_in: Int
    var total_out: Int

    @inline(.always)
    def __init__(out self):
        self.total_in = 0
        self.total_out = 0

    @inline(.always)
    def reset(mut self):
        self.total_in = 0
        self.total_out = 0

    @inline(.always)
    def account_input(
        mut self,
        n: Int,
        limits: DecompressionLimits,
        msg: StaticString = "compressed input exceeds max_compressed_bytes",
    ) raises CompressError:
        if n > 0:
            self.total_in += n
            if (
                limits.max_compressed_bytes >= 0
                and self.total_in > limits.max_compressed_bytes
            ):
                raise CompressError.input_too_large(msg)

    @inline(.always)
    def effective_basis(self, compressed_basis: Int) -> Int:
        return compressed_basis if compressed_basis >= 0 else self.total_in

    @inline(.always)
    def check_output(
        self,
        delta: Int,
        compressed_basis: Int,
        limits: DecompressionLimits,
    ) raises CompressError:
        check_decompression_limits(
            self.total_out + delta,
            self.effective_basis(compressed_basis),
            limits,
        )

    @inline(.always)
    def account_output(
        mut self,
        delta: Int,
        compressed_basis: Int,
        limits: DecompressionLimits,
    ) raises CompressError:
        if delta > 0:
            self.check_output(delta, compressed_basis, limits)
            self.total_out += delta
