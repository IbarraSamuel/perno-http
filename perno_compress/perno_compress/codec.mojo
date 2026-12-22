"""Unified `ContentEncoding`, negotiation, `CompressionConfig`, `StreamEncoder`, and `StreamDecoder`."""

from std.collections import List, Span

from perno.bytes import Bytes, BytesMut
from perno.spi import Send, Sync
from perno_http import HeaderId, HeaderMap
from perno_http.spi import (
    ascii_eq_ignore_case,
    ascii_starts_with_ignore_case,
    parse_accept_encoding,
    parse_content_encoding_tokens,
    trim_ows,
)
from perno_compress.deflate import (
    DEFLATE_DEFAULT_LEVEL,
    GzipDecoder,
    GzipEncoder,
    ZlibDecoder,
    ZlibEncoder,
)
from perno_compress.error import (
    CompressError,
    DecompressionBudget,
    DecompressionLimits,
)
from perno_compress.ffi.brotli import (
    BROTLI_DEFAULT_DEC_ARENA_BYTES,
    BROTLI_DEFAULT_ENC_ARENA_BYTES,
    BROTLI_DEFAULT_LGWIN,
    BROTLI_DEFAULT_MAX_WBITS,
    BROTLI_DEFAULT_QUALITY,
    BrotliDecoder,
    BrotliEncoder,
    BrotliLib,
)
from perno_compress.ffi.zstd import (
    ZSTD_DEFAULT_LEVEL,
    ZSTD_WINDOW_LOG_MAX,
    ZstdDecoder,
    ZstdEncoder,
    ZstdLib,
)


# ===-----------------------------------------------------------------------===#
# ContentEncoding
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct ContentEncoding(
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
    """HTTP content-coding identifier (`identity`, `gzip`, `deflate`, `br`, `zstd`).
    """

    var code: UInt8

    comptime IDENTITY = Self(0)
    comptime GZIP = Self(1)
    comptime DEFLATE = Self(2)
    comptime BROTLI = Self(3)
    comptime ZSTD = Self(4)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def is_identity(self) -> Bool:
        return self.code == 0

    def is_available(self) -> Bool:
        """Returns `True` iff this encoding is backed by an available codec in the current process.
        """
        if self.code == Self.ZSTD.code:
            return ZstdLib.is_available()
        if self.code == Self.BROTLI.code:
            return BrotliLib.is_available()
        return True

    @staticmethod
    def from_token(tok: Span[UInt8, _]) -> Optional[Self]:
        """Parses an RFC 9110 content-coding token (case-insensitive, OWS-trimmed).
        """
        var sp = trim_ows(tok)
        if len(sp) == 0:
            return None
        if ascii_eq_ignore_case(sp, "identity"):
            return Optional(Self.IDENTITY)
        if ascii_eq_ignore_case(sp, "gzip") or ascii_eq_ignore_case(
            sp, "x-gzip"
        ):
            return Optional(Self.GZIP)
        if ascii_eq_ignore_case(sp, "deflate"):
            return Optional(Self.DEFLATE)
        if ascii_eq_ignore_case(sp, "br"):
            return Optional(Self.BROTLI)
        if ascii_eq_ignore_case(sp, "zstd"):
            return Optional(Self.ZSTD)
        return None

    @staticmethod
    def from_token(tok: StringSpan) -> Optional[Self]:
        return Self.from_token(tok.as_bytes())

    @inline(.always)
    def as_static_string(self) -> StaticString:
        match self.code:
            case 0:
                return "identity"
            case 1:
                return "gzip"
            case 2:
                return "deflate"
            case 3:
                return "br"
            case 4:
                return "zstd"
            case _:
                return "identity"

    @inline(.always)
    def as_static_bytes(self) -> Bytes:
        return Bytes.from_static(self.as_static_string())

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_static_string())


# ===-----------------------------------------------------------------------===#
# CompressionConfig (Web-Tier Defaults: Zstd 3, Brotli 4, DEFLATE 6)
# ===-----------------------------------------------------------------------===#


struct CompressionConfig(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
    Writable,
):
    """Web-tier compression codec selection & quality settings.

    Defaults:
      - `zstd_level = 3`
      - `brotli_quality = 4` (web-tier default, NOT slow quality 11)
      - `brotli_lgwin = 20` (1 MiB arena-backed window)
      - `deflate_level = 6`
      - `min_compress_bytes = 256`
    """

    var enable_zstd: Bool
    var enable_brotli: Bool
    var enable_gzip: Bool
    var enable_deflate: Bool
    var zstd_level: Int
    var brotli_quality: Int
    var brotli_lgwin: Int
    var brotli_encoder_arena_bytes: Int
    var deflate_level: Int
    var min_compress_bytes: Int

    @inline(.always)
    def __init__(
        out self,
        *,
        enable_zstd: Bool = True,
        enable_brotli: Bool = True,
        enable_gzip: Bool = True,
        enable_deflate: Bool = True,
        zstd_level: Int = ZSTD_DEFAULT_LEVEL,
        brotli_quality: Int = BROTLI_DEFAULT_QUALITY,
        brotli_lgwin: Int = BROTLI_DEFAULT_LGWIN,
        brotli_encoder_arena_bytes: Int = BROTLI_DEFAULT_ENC_ARENA_BYTES,
        deflate_level: Int = DEFLATE_DEFAULT_LEVEL,
        min_compress_bytes: Int = 256,
    ):
        self.enable_zstd = enable_zstd
        self.enable_brotli = enable_brotli
        self.enable_gzip = enable_gzip
        self.enable_deflate = enable_deflate
        self.zstd_level = zstd_level
        self.brotli_quality = brotli_quality
        self.brotli_lgwin = brotli_lgwin
        self.brotli_encoder_arena_bytes = (
            brotli_encoder_arena_bytes if brotli_encoder_arena_bytes
            > 0 else BROTLI_DEFAULT_ENC_ARENA_BYTES
        )
        self.deflate_level = deflate_level
        self.min_compress_bytes = (
            min_compress_bytes if min_compress_bytes >= 0 else 0
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "CompressionConfig(zstd=",
            self.enable_zstd,
            "@",
            self.zstd_level,
            ", br=",
            self.enable_brotli,
            "@",
            self.brotli_quality,
            ", gzip=",
            self.enable_gzip,
            ", deflate=",
            self.enable_deflate,
            "@",
            self.deflate_level,
            ")",
        )


# ===-----------------------------------------------------------------------===#
# HTTP Negotiation & Header Guards (`Cache-Control: no-transform`, BREACH)
# ===-----------------------------------------------------------------------===#


def has_no_transform(headers: HeaderMap) -> Bool:
    """Returns `True` iff any `Cache-Control` header contains the `no-transform` directive.

    Honoring `Cache-Control: no-transform` is required by RFC 9111 §5.2.1.6 and
    provides an essential per-response opt-out against BREACH compression attacks.
    """
    var cc_vals = List[Bytes]()
    headers.get_all_into(HeaderId.CACHE_CONTROL, cc_vals)
    for vi in range(len(cc_vals)):
        var sp = cc_vals[vi].as_span()
        var n = len(sp)
        var pos = 0
        while pos < n:
            var in_quote = False
            var end = pos
            while end < n:
                var b = sp[end]
                if b == UInt8(ord('"')):
                    in_quote = not in_quote
                elif b == UInt8(ord("\\")) and in_quote and end + 1 < n:
                    end += 1
                elif b == UInt8(ord(",")) and not in_quote:
                    break
                end += 1
            var dir_sp = trim_ows(
                sp.unsafe_subspan(offset=pos, length=end - pos)
            )
            if ascii_eq_ignore_case(dir_sp, "no-transform"):
                return True
            pos = end + 1
    return False


def is_compressible_content_type(headers: HeaderMap) -> Bool:
    """Returns `False` for already-compressed media types and SSE streams."""
    var ct_opt = headers.get_span(HeaderId.CONTENT_TYPE)
    if not ct_opt:
        return True
    var ct_raw = ct_opt.value()
    var semi = len(ct_raw)
    for i in range(len(ct_raw)):
        if ct_raw[i] == UInt8(ord(";")):
            semi = i
            break
    var ct = trim_ows(ct_raw.unsafe_subspan(offset=0, length=semi))
    if len(ct) == 0:
        return True
    if ascii_eq_ignore_case(ct, "text/event-stream"):
        return False
    if ascii_eq_ignore_case(ct, "image/svg+xml"):
        return True
    if (
        ascii_starts_with_ignore_case(ct, "image/")
        or ascii_starts_with_ignore_case(ct, "video/")
        or ascii_starts_with_ignore_case(ct, "audio/")
    ):
        return False
    if (
        ascii_eq_ignore_case(ct, "application/zip")
        or ascii_eq_ignore_case(ct, "application/gzip")
        or ascii_eq_ignore_case(ct, "application/x-gzip")
        or ascii_eq_ignore_case(ct, "application/zstd")
        or ascii_eq_ignore_case(ct, "application/x-bzip2")
        or ascii_eq_ignore_case(ct, "application/x-xz")
        or ascii_eq_ignore_case(ct, "application/pdf")
        or ascii_eq_ignore_case(ct, "font/woff")
        or ascii_eq_ignore_case(ct, "font/woff2")
    ):
        return False
    return True


def negotiate_content_encoding(
    req_headers: HeaderMap,
    config: CompressionConfig = CompressionConfig(),
) -> ContentEncoding:
    """Negotiates best `ContentEncoding` from `Accept-Encoding` with tie-break `zstd > br > gzip > deflate`.
    """
    if (
        not config.enable_zstd
        and not config.enable_brotli
        and not config.enable_gzip
        and not config.enable_deflate
    ):
        return ContentEncoding.IDENTITY

    var ae_vals = List[Bytes]()
    req_headers.get_all_into(HeaderId.ACCEPT_ENCODING, ae_vals)
    if len(ae_vals) == 0:
        return ContentEncoding.IDENTITY

    var q_zstd = -1
    var q_br = -1
    var q_gzip = -1
    var q_deflate = -1
    var q_identity = -1
    var q_star = -1

    for vi in range(len(ae_vals)):
        var prefs = parse_accept_encoding(ae_vals[vi].as_span())
        for i in range(len(prefs)):
            var enc = prefs[i].encoding.as_span()
            var q = Int(prefs[i].q_milli)
            if ascii_eq_ignore_case(enc, "zstd"):
                if q > q_zstd or (q == 0 and q_zstd < 0):
                    q_zstd = q
            elif ascii_eq_ignore_case(enc, "br"):
                if q > q_br or (q == 0 and q_br < 0):
                    q_br = q
            elif ascii_eq_ignore_case(enc, "gzip") or ascii_eq_ignore_case(
                enc, "x-gzip"
            ):
                if q > q_gzip or (q == 0 and q_gzip < 0):
                    q_gzip = q
            elif ascii_eq_ignore_case(enc, "deflate"):
                if q > q_deflate or (q == 0 and q_deflate < 0):
                    q_deflate = q
            elif ascii_eq_ignore_case(enc, "identity"):
                if q > q_identity or (q == 0 and q_identity < 0):
                    q_identity = q
            elif len(enc) == 1 and enc[0] == UInt8(ord("*")):
                if q > q_star or (q == 0 and q_star < 0):
                    q_star = q

    var eff_zstd = (
        q_zstd if q_zstd >= 0 else (q_star if q_star >= 0 else 0)
    ) if config.enable_zstd else 0
    if eff_zstd > 0 and not ZstdLib.is_available():
        eff_zstd = 0
    var eff_br = (
        q_br if q_br >= 0 else (q_star if q_star >= 0 else 0)
    ) if config.enable_brotli else 0
    if eff_br > 0 and not BrotliLib.is_available():
        eff_br = 0
    var eff_gzip = (
        q_gzip if q_gzip >= 0 else (q_star if q_star >= 0 else 0)
    ) if config.enable_gzip else 0
    var eff_deflate = (
        q_deflate if q_deflate >= 0 else (q_star if q_star >= 0 else 0)
    ) if config.enable_deflate else 0
    var eff_id = q_identity if q_identity >= 0 else (
        q_star if q_star >= 0 else 1
    )

    var best_q = 0
    var best = ContentEncoding.IDENTITY
    if eff_zstd > best_q:
        best_q = eff_zstd
        best = ContentEncoding.ZSTD
    if eff_br > best_q:
        best_q = eff_br
        best = ContentEncoding.BROTLI
    if eff_gzip > best_q:
        best_q = eff_gzip
        best = ContentEncoding.GZIP
    if eff_deflate > best_q:
        best_q = eff_deflate
        best = ContentEncoding.DEFLATE

    if best_q == 0 or best_q < eff_id:
        return ContentEncoding.IDENTITY
    return best


def parse_content_encodings(
    headers: HeaderMap, max_layers: Int = 2
) raises CompressError -> List[ContentEncoding]:
    """Parses ordered `Content-Encoding` header tokens (excluding `identity`) and enforces `max_layers`.
    """
    var tokens = parse_content_encoding_tokens(headers)
    var layers = List[ContentEncoding]()
    for i in range(len(tokens)):
        var enc_opt = ContentEncoding.from_token(tokens[i].as_span())
        guard case .some(enc) = enc_opt else:
            raise CompressError.codec_unavailable(
                "unsupported content-encoding token"
            )
        if not enc.is_identity():
            layers.append(enc)
    if max_layers >= 0 and len(layers) > max_layers:
        raise CompressError.too_many_layers("too many content-encoding layers")
    return layers^


# ===-----------------------------------------------------------------------===#
# Unified Streaming Encoder & Decoder (All 5 Encodings, Lazy FFI Loading)
# ===-----------------------------------------------------------------------===#


struct StreamEncoder(Deinitable, Movable):
    """Unified streaming encoder across `identity`, `gzip`, `deflate` (zlib), `br`, and `zstd`.

    Pure-Mojo codecs (`identity`, `gzip`, `deflate`) never trigger native `dlopen`.
    """

    var _encoding: ContentEncoding
    var _gzip: Optional[GzipEncoder]
    var _zlib: Optional[ZlibEncoder]
    var _zstd: Optional[ZstdEncoder]
    var _brotli: Optional[BrotliEncoder]

    def __init__(
        out self,
        encoding: ContentEncoding,
        config: CompressionConfig = CompressionConfig(),
    ) raises CompressError:
        self._encoding = encoding
        self._gzip = None
        self._zlib = None
        self._zstd = None
        self._brotli = None
        if encoding == ContentEncoding.GZIP:
            self._gzip = Optional(GzipEncoder(level=config.deflate_level))
        elif encoding == ContentEncoding.DEFLATE:
            self._zlib = Optional(ZlibEncoder(level=config.deflate_level))
        elif encoding == ContentEncoding.ZSTD:
            self._zstd = Optional(ZstdEncoder(level=config.zstd_level))
        elif encoding == ContentEncoding.BROTLI:
            self._brotli = Optional(
                BrotliEncoder(
                    quality=config.brotli_quality,
                    lgwin=config.brotli_lgwin,
                    arena_bytes=config.brotli_encoder_arena_bytes,
                )
            )

    @inline(.always)
    def encoding(self) -> ContentEncoding:
        return self._encoding

    def reset(mut self) raises CompressError:
        if self._gzip:
            self._gzip.value().reset()
        elif self._zlib:
            self._zlib.value().reset()
        elif self._zstd:
            self._zstd.value().reset()
        elif self._brotli:
            self._brotli.value().reset()

    def write(
        mut self, chunk: Span[UInt8, _], mut out: BytesMut
    ) raises CompressError:
        if self._encoding == ContentEncoding.IDENTITY:
            if len(chunk) > 0:
                out.extend(chunk)
        elif self._gzip:
            self._gzip.value().write(chunk, out)
        elif self._zlib:
            self._zlib.value().write(chunk, out)
        elif self._zstd:
            self._zstd.value().write(chunk, out)
        elif self._brotli:
            self._brotli.value().write(chunk, out)

    def finish(mut self, mut out: BytesMut) raises CompressError:
        if self._encoding == ContentEncoding.IDENTITY:
            return
        elif self._gzip:
            self._gzip.value().finish(out)
        elif self._zlib:
            self._zlib.value().finish(out)
        elif self._zstd:
            self._zstd.value().finish(out)
        elif self._brotli:
            self._brotli.value().finish(out)

    def encode_into(
        mut self, src: Span[UInt8, _], mut out: BytesMut
    ) raises CompressError:
        if self._encoding == ContentEncoding.IDENTITY:
            if len(src) > 0:
                out.extend(src)
        elif self._gzip:
            self._gzip.value().encode_into(src, out)
        elif self._zlib:
            self._zlib.value().encode_into(src, out)
        elif self._zstd:
            self._zstd.value().encode_into(src, out)
        elif self._brotli:
            self._brotli.value().encode_into(src, out)


struct StreamDecoder(Deinitable, Movable):
    """Unified streaming decoder across `identity`, `gzip`, `deflate` (zlib), `br`, and `zstd`.

    Enforces `DecompressionLimits` incrementally on every output chunk.
    Pure-Mojo codecs (`identity`, `gzip`, `deflate`) never trigger native `dlopen`.
    """

    var _encoding: ContentEncoding
    var _limits: DecompressionLimits
    var _gzip: Optional[GzipDecoder]
    var _zlib: Optional[ZlibDecoder]
    var _zstd: Optional[ZstdDecoder]
    var _brotli: Optional[BrotliDecoder]
    var _id_budget: DecompressionBudget

    def __init__(
        out self,
        encoding: ContentEncoding,
        limits: DecompressionLimits = DecompressionLimits(),
        zstd_window_log_max: Int = ZSTD_WINDOW_LOG_MAX,
        brotli_max_wbits: Int = BROTLI_DEFAULT_MAX_WBITS,
        brotli_arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ) raises CompressError:
        self._encoding = encoding
        self._limits = limits
        self._gzip = None
        self._zlib = None
        self._zstd = None
        self._brotli = None
        self._id_budget = DecompressionBudget()
        if encoding == ContentEncoding.GZIP:
            self._gzip = Optional(GzipDecoder())
        elif encoding == ContentEncoding.DEFLATE:
            self._zlib = Optional(ZlibDecoder())
        elif encoding == ContentEncoding.ZSTD:
            self._zstd = Optional(
                ZstdDecoder(window_log_max=zstd_window_log_max)
            )
        elif encoding == ContentEncoding.BROTLI:
            self._brotli = Optional(
                BrotliDecoder(
                    max_wbits=brotli_max_wbits, arena_bytes=brotli_arena_bytes
                )
            )

    @inline(.always)
    def encoding(self) -> ContentEncoding:
        return self._encoding

    @inline(.always)
    def set_limits(mut self, limits: DecompressionLimits):
        self._limits = limits

    def reset(mut self) raises CompressError:
        self._id_budget.reset()
        if self._gzip:
            self._gzip.value().reset()
        elif self._zlib:
            self._zlib.value().reset()
        elif self._zstd:
            self._zstd.value().reset()
        elif self._brotli:
            self._brotli.value().reset()

    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        compressed_basis: Int = -1,
    ) raises CompressError:
        if self._encoding == ContentEncoding.IDENTITY:
            var n = len(chunk)
            if n > 0:
                self._id_budget.account_input(
                    n, self._limits, "input exceeds max_compressed_bytes"
                )
                self._id_budget.account_output(
                    n, compressed_basis, self._limits
                )
                out.extend(chunk)
        elif self._gzip:
            self._gzip.value().write(
                chunk, out, self._limits, compressed_basis=compressed_basis
            )
        elif self._zlib:
            self._zlib.value().write(
                chunk, out, self._limits, compressed_basis=compressed_basis
            )
        elif self._zstd:
            self._zstd.value().write(
                chunk, out, self._limits, compressed_basis=compressed_basis
            )
        elif self._brotli:
            self._brotli.value().write(
                chunk, out, self._limits, compressed_basis=compressed_basis
            )

    def finish(
        mut self, mut out: BytesMut, compressed_basis: Int = -1
    ) raises CompressError:
        if self._encoding == ContentEncoding.IDENTITY:
            return
        elif self._gzip:
            self._gzip.value().finish(
                out, self._limits, compressed_basis=compressed_basis
            )
        elif self._zlib:
            self._zlib.value().finish(
                out, self._limits, compressed_basis=compressed_basis
            )
        elif self._zstd:
            self._zstd.value().finish(
                out, self._limits, compressed_basis=compressed_basis
            )
        elif self._brotli:
            self._brotli.value().finish(
                out, self._limits, compressed_basis=compressed_basis
            )

    def decode_into(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        compressed_basis: Int = -1,
    ) raises CompressError:
        self.reset()
        var basis = compressed_basis if compressed_basis >= 0 else len(data)
        self.write(data, out, compressed_basis=basis)
        self.finish(out, compressed_basis=basis)


# ===-----------------------------------------------------------------------===#
# One-Shot Convenience Helpers
# ===-----------------------------------------------------------------------===#


def compress(
    encoding: ContentEncoding,
    data: Span[UInt8, _],
    config: CompressionConfig = CompressionConfig(),
) raises CompressError -> Bytes:
    """One-shot compression helper supporting all 5 `ContentEncoding` variants.
    """
    if encoding == ContentEncoding.IDENTITY:
        return Bytes.copy_from(data)
    var enc = StreamEncoder(encoding, config)
    var est = len(data) // 2 + 64
    if est < 64:
        est = 64
    var out = BytesMut(capacity=est)
    enc.encode_into(data, out)
    return out^.freeze()


def decompress(
    encoding: ContentEncoding,
    data: Span[UInt8, _],
    limits: DecompressionLimits = DecompressionLimits(),
    compressed_basis: Int = -1,
) raises CompressError -> Bytes:
    """One-shot decompression helper supporting all 5 `ContentEncoding` variants.
    """
    var dec = StreamDecoder(encoding, limits)
    var est = len(data) * 2
    if est > 65536:
        est = 65536
    if est < 64:
        est = 64
    var out = BytesMut(capacity=est)
    dec.decode_into(data, out, compressed_basis=compressed_basis)
    return out^.freeze()
