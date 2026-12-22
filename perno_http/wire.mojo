"""Shared RFC 9110 & RFC 6265 HTTP wire helpers (`perno_http.wire`).

Provides zero-copy/low-allocation protocol helpers shared across `perno-http`
clients/servers and upper web layers (`perno-web`):
- OWS & ASCII case-insensitive helpers (`trim_ows`, `is_http_tchar`, `ascii_eq_ignore_case`)
- RFC 9110 §14 `Range` / `Content-Range` parsing & formatting
- RFC 9110 §8.8.3 / §13 `ETag` strong/weak comparison & `If-Match`/`If-None-Match`/`If-Range`
- RFC 9110 §12.5.3 `Accept-Encoding` q-value negotiation, `Content-Encoding`, and media-type parameters
- RFC 6265 / 6265bis `Cookie` & `SameSite` wire parsing & serialization
"""

from std.builtin.globals import global_constant
from std.collections import Array, List, Span

from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_http.date_cache import (
    IMF_FIXDATE_LEN,
    format_imf_fixdate,
    parse_http_date,
)
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.spi.simd_scan import (
    _is_tchar_scalar,
    ascii_eq_ignore_case_simd,
)


# ===-----------------------------------------------------------------------===#
# OWS, Token & ASCII Case-Insensitive Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def is_http_tchar(b: UInt8) -> Bool:
    """Returns `True` iff `b` is a valid RFC 9110 §5.6.2 `tchar`."""
    return _is_tchar_scalar(b)


@inline(.always)
def _lower_ascii(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


@inline(.always)
def trim_ows[o: Origin](raw: Span[UInt8, o]) -> Span[UInt8, o]:
    """Trims leading and trailing RFC 9110 OWS (`SP` / `HTAB`)."""
    var start = 0
    var end = len(raw)
    while start < end and (raw[start] == 0x20 or raw[start] == 0x09):
        start += 1
    while end > start and (raw[end - 1] == 0x20 or raw[end - 1] == 0x09):
        end -= 1
    return raw.unsafe_subspan(offset=start, length=end - start)


@inline(.always)
def ascii_eq_ignore_case(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    """SIMD ASCII case-insensitive span equality."""
    return ascii_eq_ignore_case_simd(a, b)


@inline(.always)
def ascii_eq_ignore_case(a: Span[UInt8, _], b: StaticString) -> Bool:
    return ascii_eq_ignore_case_simd(a, b.as_bytes())


@inline(.always)
def ascii_starts_with_ignore_case(
    haystack: Span[UInt8, _], prefix: Span[UInt8, _]
) -> Bool:
    if len(haystack) < len(prefix):
        return False
    return ascii_eq_ignore_case_simd(
        haystack.unsafe_subspan(offset=0, length=len(prefix)), prefix
    )


@inline(.always)
def ascii_starts_with_ignore_case(
    haystack: Span[UInt8, _], prefix: StaticString
) -> Bool:
    return ascii_starts_with_ignore_case(haystack, prefix.as_bytes())


def _parse_i64_digits(sp: Span[UInt8, _]) -> Optional[Int64]:
    if len(sp) == 0:
        return None
    var acc: Int64 = 0
    for i in range(len(sp)):
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        var d = Int64(b - UInt8(ord("0")))
        if acc > (Int64.max - d) // Int64(10):
            return None
        acc = acc * Int64(10) + d
    return Optional(acc)


def _parse_signed_i64(sp: Span[UInt8, _]) -> Optional[Int64]:
    var s = trim_ows(sp)
    if len(s) == 0:
        return None
    var neg = False
    var start = 0
    if s[0] == UInt8(ord("-")):
        neg = True
        start = 1
    elif s[0] == UInt8(ord("+")):
        start = 1
    if start >= len(s):
        return None
    var mag = _parse_i64_digits(
        s.unsafe_subspan(offset=start, length=len(s) - start)
    )
    if not mag:
        return None
    var v = mag.value()
    return Optional(-v if neg else v)


# ===-----------------------------------------------------------------------===#
# RFC 9110 §14 Byte Range & Content-Range
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct ByteRangeSpec(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    TrivialRegisterPassable,
    Writable,
):
    """Parsed single RFC 9110 §14.1.2 `Range: bytes=...` outcome."""

    comptime NONE: UInt8 = 0
    comptime PARTIAL: UInt8 = 1
    comptime UNSATISFIABLE: UInt8 = 2

    var kind: UInt8
    var start: Int64
    var end: Int64

    @inline(.always)
    def __init__(out self):
        self.kind = Self.NONE
        self.start = 0
        self.end = 0

    @inline(.always)
    def is_none(self) -> Bool:
        return self.kind == Self.NONE

    @inline(.always)
    def is_partial(self) -> Bool:
        return self.kind == Self.PARTIAL

    @inline(.always)
    def is_unsatisfiable(self) -> Bool:
        return self.kind == Self.UNSATISFIABLE

    @inline(.always)
    def content_length(self) -> Int64:
        if self.kind != Self.PARTIAL or self.end < self.start:
            return 0
        return self.end - self.start + 1

    def write_to(self, mut writer: Some[Writer]):
        if self.kind == Self.NONE:
            writer.write("ByteRangeSpec(NONE)")
        elif self.kind == Self.PARTIAL:
            writer.write(
                "ByteRangeSpec(PARTIAL ", self.start, "-", self.end, ")"
            )
        else:
            writer.write("ByteRangeSpec(UNSATISFIABLE)")


def parse_byte_range(
    range_header: Span[UInt8, _], total_len: Int64
) -> ByteRangeSpec:
    """Parses a single RFC 9110 §14.1.2 `bytes=` range header against `total_len`.

    Multi-range requests fall back to `ByteRangeSpec.NONE` (serve full `200 OK`)
    per RFC 9110 §14.2.
    """
    var r_sp = trim_ows(range_header)
    if len(r_sp) < 6 or not ascii_starts_with_ignore_case(r_sp, "bytes="):
        return ByteRangeSpec(ByteRangeSpec.NONE, 0, 0)

    var spec = trim_ows(r_sp.unsafe_subspan(offset=6, length=len(r_sp) - 6))
    if len(spec) == 0:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)

    for i in range(len(spec)):
        if spec[i] == UInt8(ord(",")):
            return ByteRangeSpec(ByteRangeSpec.NONE, 0, 0)

    var dash = -1
    for i in range(len(spec)):
        if spec[i] == UInt8(ord("-")):
            dash = i
            break
    if dash < 0 or total_len <= 0:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)

    var start_sp = trim_ows(spec.unsafe_subspan(offset=0, length=dash))
    var end_sp = trim_ows(
        spec.unsafe_subspan(offset=dash + 1, length=len(spec) - (dash + 1))
    )
    if len(start_sp) == 0 and len(end_sp) == 0:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)

    if len(start_sp) == 0:
        var suf_opt = _parse_i64_digits(end_sp)
        if not suf_opt:
            return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)
        var suf = suf_opt.value()
        if suf <= 0:
            return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)
        var start = total_len - suf if suf < total_len else Int64(0)
        return ByteRangeSpec(ByteRangeSpec.PARTIAL, start, total_len - 1)

    var s_opt = _parse_i64_digits(start_sp)
    if not s_opt:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)
    var start = s_opt.value()
    if start >= total_len:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)

    if len(end_sp) == 0:
        return ByteRangeSpec(ByteRangeSpec.PARTIAL, start, total_len - 1)

    var e_opt = _parse_i64_digits(end_sp)
    if not e_opt:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)
    var end = e_opt.value()
    if end < start:
        return ByteRangeSpec(ByteRangeSpec.UNSATISFIABLE, 0, 0)
    if end >= total_len:
        end = total_len - 1
    return ByteRangeSpec(ByteRangeSpec.PARTIAL, start, end)


def parse_byte_range_from_headers(
    headers: HeaderMap, total_len: Int64
) -> ByteRangeSpec:
    """Extracts and parses the `Range` header from `headers`."""
    if case .some(r_sp) = headers.get_span(HeaderId.RANGE):
        return parse_byte_range(r_sp, total_len)
    return ByteRangeSpec(ByteRangeSpec.NONE, 0, 0)


def format_content_range(start: Int64, end: Int64, total_len: Int64) -> Bytes:
    """Formats `Content-Range: bytes <start>-<end>/<total_len>`."""
    var s = String("bytes ", start, "-", end, "/", total_len)
    return Bytes.copy_from(s.as_bytes())


def format_unsatisfied_content_range(total_len: Int64) -> Bytes:
    """Formats `Content-Range: bytes */<total_len>` for `416 Range Not Satisfiable`.
    """
    var s = String("bytes */", total_len)
    return Bytes.copy_from(s.as_bytes())


# ===-----------------------------------------------------------------------===#
# RFC 9110 §8.8.3 & §13 ETag & Conditional Request Matching
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_weak_etag_span(sp: Span[UInt8, _]) -> Bool:
    """RFC 9110 §8.8.3 weak indicator (`%s\"W/\"`, strictly case-sensitive)."""
    return (
        len(sp) >= 2 and sp[0] == UInt8(ord("W")) and sp[1] == UInt8(ord("/"))
    )


@inline(.always)
def _strip_weak_etag_prefix[o: Origin](sp: Span[UInt8, o]) -> Span[UInt8, o]:
    if _is_weak_etag_span(sp):
        return sp.unsafe_subspan(offset=2, length=len(sp) - 2)
    return sp


@inline(.always)
def _is_valid_etag_quoted(sp: Span[UInt8, _]) -> Bool:
    var n = len(sp)
    if n < 2 or sp[0] != UInt8(ord('"')) or sp[n - 1] != UInt8(ord('"')):
        return False
    for i in range(1, n - 1):
        var b = sp[i]
        if b == UInt8(ord('"')) or b < 0x21 or b == 0x7F:
            return False
    return True


def etag_strong_eq(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    """RFC 9110 §8.8.3.2 strong ETag comparison (both must be strong and byte-equal).
    """
    var sa = trim_ows(a)
    var sb = trim_ows(b)
    if _is_weak_etag_span(sa) or _is_weak_etag_span(sb):
        return False
    if not _is_valid_etag_quoted(sa) or not _is_valid_etag_quoted(sb):
        return False
    return sa == sb


def etag_weak_eq(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    """RFC 9110 §8.8.3.2 weak ETag comparison (opaque-tag byte equality)."""
    var sa = _strip_weak_etag_prefix(trim_ows(a))
    var sb = _strip_weak_etag_prefix(trim_ows(b))
    if not _is_valid_etag_quoted(sa) or not _is_valid_etag_quoted(sb):
        return False
    return sa == sb


def weaken_etag(etag: Span[UInt8, _]) -> Bytes:
    """Prepends `W/` to a strong ETag if not already weak (e.g. after content-coding).
    """
    var sp = trim_ows(etag)
    if _is_weak_etag_span(sp):
        return Bytes.copy_from(sp)
    var bm = BytesMut(capacity=2 + len(sp))
    bm.extend("W/".as_bytes())
    bm.extend(sp)
    return bm^.freeze()


def _etag_list_matches(
    headers: HeaderMap,
    header_id: HeaderId,
    server_etag: Span[UInt8, _],
    strong: Bool,
) -> Bool:
    var vals = List[Bytes]()
    headers.get_all_into(header_id, vals)
    if len(vals) == 0:
        return False
    for vi in range(len(vals)):
        var sp = vals[vi].as_span()
        var n = len(sp)
        var pos = 0
        while pos < n:
            while pos < n and (
                sp[pos] == 0x20 or sp[pos] == 0x09 or sp[pos] == UInt8(ord(","))
            ):
                pos += 1
            if pos >= n:
                break
            var start = pos
            var in_quote = False
            while pos < n:
                var c = sp[pos]
                if c == UInt8(ord('"')):
                    in_quote = not in_quote
                elif c == UInt8(ord(",")) and not in_quote:
                    break
                pos += 1
            var item = trim_ows(
                sp.unsafe_subspan(offset=start, length=pos - start)
            )
            if len(item) == 1 and item[0] == UInt8(ord("*")):
                return True
            if strong:
                if etag_strong_eq(item, server_etag):
                    return True
            else:
                if etag_weak_eq(item, server_etag):
                    return True
            pos += 1
    return False


def if_none_match_matches(
    headers: HeaderMap, server_etag: Span[UInt8, _]
) -> Bool:
    """RFC 9110 §13.1.2 `If-None-Match` weak comparison check."""
    return _etag_list_matches(
        headers, HeaderId.IF_NONE_MATCH, server_etag, strong=False
    )


def if_match_matches(headers: HeaderMap, server_etag: Span[UInt8, _]) -> Bool:
    """RFC 9110 §13.1.1 `If-Match` strong comparison check."""
    return _etag_list_matches(
        headers, HeaderId.IF_MATCH, server_etag, strong=True
    )


def if_range_matches(
    headers: HeaderMap,
    server_etag: Span[UInt8, _],
    last_modified_secs: UInt64,
) -> Bool:
    """RFC 9110 §13.1.5 `If-Range` check (returns `True` if Range may be honored).

    When `If-Range` is absent, returns `True`. When it starts with `"` or `W/`,
    performs strong ETag comparison (weak ETags always fail `If-Range`).
    Otherwise parses as HTTP-date and requires exact equality with
    `last_modified_secs`.
    """
    var ir_opt = headers.get_span(HeaderId.IF_RANGE)
    if not ir_opt:
        return True
    var ir = trim_ows(ir_opt.value())
    if len(ir) == 0:
        return False
    if ir[0] == UInt8(ord('"')) or _is_weak_etag_span(ir):
        return etag_strong_eq(ir, server_etag)
    if case .some(dt_secs) = parse_http_date(ir):
        return dt_secs == last_modified_secs
    return False


# ===-----------------------------------------------------------------------===#
# RFC 9110 §12.5.3 Accept-Encoding, Content-Encoding & Media-Type Parameters
# ===-----------------------------------------------------------------------===#


def _parse_qvalue_milli(sp: Span[UInt8, _]) -> Optional[UInt16]:
    """Parses RFC 9110 §12.4.2 qvalue (`0`..`1` with <=3 fractional digits) into `0..1000`.
    """
    var s = trim_ows(sp)
    var n = len(s)
    if n == 0 or n > 5:
        return None
    if s[0] == UInt8(ord("1")):
        if n == 1:
            return Optional(UInt16(1000))
        if s[1] != UInt8(ord(".")):
            return None
        for i in range(2, n):
            if s[i] != UInt8(ord("0")):
                return None
        return Optional(UInt16(1000))
    if s[0] == UInt8(ord("0")):
        if n == 1:
            return Optional(UInt16(0))
        if s[1] != UInt8(ord(".")):
            return None
        var val = 0
        var mult = 100
        for i in range(2, n):
            var b = s[i]
            if b < UInt8(ord("0")) or b > UInt8(ord("9")):
                return None
            val += Int(b - UInt8(ord("0"))) * mult
            mult //= 10
        return Optional(UInt16(val))
    return None


@fieldwise_init
struct EncodingPreference(
    Copyable, Deinitable, Equatable, Movable, Send, Writable
):
    """Single parsed `Accept-Encoding` item `(encoding, q_milli in 0..1000)`."""

    var encoding: Bytes
    var q_milli: UInt16

    def __init__(out self, *, copy: Self):
        self.encoding = copy.encoding.copy()
        self.q_milli = copy.q_milli

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            StringSpan(unsafe_from_utf8=self.encoding.as_span()),
            ";q=",
            self.q_milli,
        )


def parse_accept_encoding(raw: Span[UInt8, _]) -> List[EncodingPreference]:
    """Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value into lowercased preferences.
    """
    var out = List[EncodingPreference]()
    var n = len(raw)
    var pos = 0
    while pos < n:
        var comma = pos
        while comma < n and raw[comma] != UInt8(ord(",")):
            comma += 1
        var item = trim_ows(raw.unsafe_subspan(offset=pos, length=comma - pos))
        pos = comma + 1
        if len(item) == 0:
            continue

        var semi = -1
        for i in range(len(item)):
            if item[i] == UInt8(ord(";")):
                semi = i
                break
        var tok = trim_ows(
            item.unsafe_subspan(offset=0, length=semi) if semi >= 0 else item
        )
        if len(tok) == 0:
            continue

        var q: UInt16 = 1000
        var valid_q = True
        if semi >= 0:
            var p = semi + 1
            while p < len(item):
                var next_s = p
                while next_s < len(item) and item[next_s] != UInt8(ord(";")):
                    next_s += 1
                var param = trim_ows(
                    item.unsafe_subspan(offset=p, length=next_s - p)
                )
                p = next_s + 1
                var eq = -1
                for j in range(len(param)):
                    if param[j] == UInt8(ord("=")):
                        eq = j
                        break
                if eq > 0:
                    var pk = trim_ows(param.unsafe_subspan(offset=0, length=eq))
                    var pv = trim_ows(
                        param.unsafe_subspan(
                            offset=eq + 1, length=len(param) - eq - 1
                        )
                    )
                    if ascii_eq_ignore_case(pk, "q"):
                        var q_opt = _parse_qvalue_milli(pv)
                        if q_opt:
                            q = q_opt.value()
                        else:
                            valid_q = False
                            break
        if not valid_q:
            continue
        var bm = BytesMut(capacity=len(tok))
        for i in range(len(tok)):
            bm.push(_lower_ascii(tok[i]))
        out.append(EncodingPreference(bm^.freeze(), q))
    return out^


def select_accept_encoding(
    headers: HeaderMap,
    allow_gzip: Bool = True,
    allow_deflate: Bool = True,
    allow_br: Bool = False,
    allow_zstd: Bool = False,
) -> StaticString:
    """Negotiates best content coding (`zstd` / `br` / `gzip` / `deflate`, or `""`).
    """
    var vals = List[Bytes]()
    headers.get_all_into(HeaderId.ACCEPT_ENCODING, vals)
    if len(vals) == 0:
        return ""

    var q_zstd: Int = -1
    var q_br: Int = -1
    var q_gzip: Int = -1
    var q_deflate: Int = -1
    var q_star: Int = -1

    for vi in range(len(vals)):
        var prefs = parse_accept_encoding(vals[vi].as_span())
        for i in range(len(prefs)):
            var enc = prefs[i].encoding.as_span()
            var q = Int(prefs[i].q_milli)
            if ascii_eq_ignore_case(enc, "zstd"):
                q_zstd = q
            elif ascii_eq_ignore_case(enc, "br"):
                q_br = q
            elif ascii_eq_ignore_case(enc, "gzip") or ascii_eq_ignore_case(
                enc, "x-gzip"
            ):
                q_gzip = q
            elif ascii_eq_ignore_case(enc, "deflate"):
                q_deflate = q
            elif len(enc) == 1 and enc[0] == UInt8(ord("*")):
                q_star = q

    var eff_zstd = (q_zstd if q_zstd >= 0 else q_star) if allow_zstd else 0
    var eff_br = (q_br if q_br >= 0 else q_star) if allow_br else 0
    var eff_gzip = (q_gzip if q_gzip >= 0 else q_star) if allow_gzip else 0
    var eff_deflate = (
        q_deflate if q_deflate >= 0 else q_star
    ) if allow_deflate else 0

    var best_q = 0
    var best: StaticString = ""
    if eff_zstd > best_q:
        best_q = eff_zstd
        best = "zstd"
    if eff_br > best_q:
        best_q = eff_br
        best = "br"
    if eff_gzip > best_q:
        best_q = eff_gzip
        best = "gzip"
    if eff_deflate > best_q:
        best = "deflate"
    return best


def parse_content_encoding_tokens(headers: HeaderMap) -> List[Bytes]:
    """Returns ordered, lowercased RFC 9110 §8.4 `Content-Encoding` coding tokens.
    """
    var out = List[Bytes]()
    var vals = List[Bytes]()
    headers.get_all_into(HeaderId.CONTENT_ENCODING, vals)
    for vi in range(len(vals)):
        var sp = vals[vi].as_span()
        var n = len(sp)
        var pos = 0
        while pos < n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var tok = trim_ows(
                sp.unsafe_subspan(offset=pos, length=comma - pos)
            )
            pos = comma + 1
            if len(tok) == 0:
                continue
            var bm = BytesMut(capacity=len(tok))
            for i in range(len(tok)):
                bm.push(_lower_ascii(tok[i]))
            out.append(bm^.freeze())
    return out^


@fieldwise_init
struct MediaTypeParam(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Single RFC 9110 §8.3.1 media-type parameter `(name, value)`."""

    var name: Bytes
    var value: Bytes

    def __init__(out self, *, copy: Self):
        self.name = copy.name.copy()
        self.value = copy.value.copy()

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            StringSpan(unsafe_from_utf8=self.name.as_span()),
            "=",
            StringSpan(unsafe_from_utf8=self.value.as_span()),
        )


struct MediaType(Copyable, Deinitable, Movable, Send):
    """Parsed RFC 9110 §8.3.1 media type (`type/subtype` essence + parameters).
    """

    var essence: Bytes
    var params: List[MediaTypeParam]

    def __init__(
        out self, var essence: Bytes, var params: List[MediaTypeParam]
    ):
        self.essence = essence^
        self.params = params^

    def __init__(out self, *, copy: Self):
        self.essence = copy.essence.copy()
        self.params = copy.params.copy()

    def param(self, name: StaticString) -> Optional[Bytes]:
        for i in range(len(self.params)):
            if ascii_eq_ignore_case(self.params[i].name.as_span(), name):
                return Optional(self.params[i].value.copy())
        return None


def parse_media_type(raw: Span[UInt8, _]) raises HttpError -> MediaType:
    """Parses `type/subtype; k=v; boundary="abc"` into lowercased essence & parameters.
    """
    var sp = trim_ows(raw)
    var n = len(sp)
    if n == 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE, "empty media type"
        )
    var semi = n
    for i in range(n):
        if sp[i] == UInt8(ord(";")):
            semi = i
            break
    var essence_raw = trim_ows(sp.unsafe_subspan(offset=0, length=semi))
    var slash = -1
    for i in range(len(essence_raw)):
        var b = essence_raw[i]
        if b == UInt8(ord("/")):
            if slash >= 0:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "multiple '/' in media type",
                )
            slash = i
        elif not is_http_tchar(b):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid character in media type",
            )
    if slash <= 0 or slash >= len(essence_raw) - 1:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "media type must be type/subtype",
        )
    var ebm = BytesMut(capacity=len(essence_raw))
    for i in range(len(essence_raw)):
        ebm.push(_lower_ascii(essence_raw[i]))
    var params = List[MediaTypeParam]()
    var pos = semi + 1
    while pos < n:
        while pos < n and (
            sp[pos] == 0x20 or sp[pos] == 0x09 or sp[pos] == UInt8(ord(";"))
        ):
            pos += 1
        if pos >= n:
            break
        var k_start = pos
        while (
            pos < n
            and sp[pos] != UInt8(ord("="))
            and sp[pos] != UInt8(ord(";"))
        ):
            pos += 1
        if pos >= n or sp[pos] != UInt8(ord("=")):
            pos += 1
            continue
        var k_sp = trim_ows(
            sp.unsafe_subspan(offset=k_start, length=pos - k_start)
        )
        pos += 1  # skip '='
        while pos < n and (sp[pos] == 0x20 or sp[pos] == 0x09):
            pos += 1
        var vbm = BytesMut()
        if pos < n and sp[pos] == UInt8(ord('"')):
            pos += 1  # skip opening '"'
            while pos < n and sp[pos] != UInt8(ord('"')):
                if sp[pos] == UInt8(ord("\\")) and pos + 1 < n:
                    vbm.push(sp[pos + 1])
                    pos += 2
                else:
                    vbm.push(sp[pos])
                    pos += 1
            if pos < n and sp[pos] == UInt8(ord('"')):
                pos += 1
            while pos < n and sp[pos] != UInt8(ord(";")):
                pos += 1
        else:
            var v_start = pos
            while pos < n and sp[pos] != UInt8(ord(";")):
                pos += 1
            var v_sp = trim_ows(
                sp.unsafe_subspan(offset=v_start, length=pos - v_start)
            )
            vbm.extend(v_sp)
        if len(k_sp) > 0:
            var kbm = BytesMut(capacity=len(k_sp))
            for i in range(len(k_sp)):
                kbm.push(_lower_ascii(k_sp[i]))
            params.append(MediaTypeParam(kbm^.freeze(), vbm^.freeze()))
    return MediaType(ebm^.freeze(), params^)


# ===-----------------------------------------------------------------------===#
# RFC 6265 / 6265bis Cookie & SameSite Wire Codec
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct SameSite(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """RFC 6265bis `SameSite` cookie attribute (`Lax`, `Strict`, `None_`)."""

    var code: UInt8

    comptime Lax = Self(0)
    comptime Strict = Self(1)
    comptime None_ = Self(2)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def as_static_string(self) -> StaticString:
        if self.code == 1:
            return "Strict"
        if self.code == 2:
            return "None"
        return "Lax"

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_static_string())


def _build_cookie_octet_lut() -> Array[UInt8, 256]:
    var lut = Array[UInt8, 256](fill=UInt8(0))
    lut[0x21] = UInt8(1)
    for i in range(0x23, 0x2C):
        lut[i] = UInt8(1)
    for i in range(0x2D, 0x3B):
        lut[i] = UInt8(1)
    for i in range(0x3C, 0x5C):
        lut[i] = UInt8(1)
    for i in range(0x5D, 0x7F):
        lut[i] = UInt8(1)
    return lut^


comptime _COOKIE_OCTET_LUT: Array[UInt8, 256] = _build_cookie_octet_lut()


@inline(.always)
def _is_cookie_octet(b: UInt8) -> Bool:
    return global_constant[_COOKIE_OCTET_LUT]()[Int(b)] != 0


def validate_cookie_name(name: Span[UInt8, _]) raises HttpError:
    """Validates a cookie name per RFC 6265 §4.1.1 (`1*tchar`)."""
    if len(name) == 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE, "cookie name cannot be empty"
        )
    for i in range(len(name)):
        if not is_http_tchar(name[i]):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid character in cookie name",
            )


def validate_cookie_value(val: Span[UInt8, _]) raises HttpError:
    """Validates a cookie value per RFC 6265 §4.1.1."""
    var n = len(val)
    if n == 0:
        return
    var start = 0
    var end = n
    if n >= 2 and val[0] == UInt8(ord('"')) and val[n - 1] == UInt8(ord('"')):
        start = 1
        end = n - 1
    for i in range(start, end):
        if not _is_cookie_octet(val[i]):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid character in cookie value",
            )


def validate_cookie_domain(domain: Span[UInt8, _]) raises HttpError:
    var n = len(domain)
    if n == 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE, "cookie domain cannot be empty"
        )
    for i in range(n):
        var b = domain[i]
        if (
            b <= 0x20
            or b >= 0x7F
            or b == UInt8(ord(";"))
            or b == UInt8(ord(","))
        ):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid character in cookie domain",
            )


def validate_cookie_path(path: Span[UInt8, _]) raises HttpError:
    var n = len(path)
    if n == 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE, "cookie path cannot be empty"
        )
    for i in range(n):
        var b = path[i]
        if b < 0x20 or b >= 0x7F or b == UInt8(ord(";")):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid character in cookie path",
            )


@fieldwise_init
struct CookiePair(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Single parsed `Cookie:` request header `name=value` pair."""

    var name: Bytes
    var value: Bytes

    def __init__(out self, *, copy: Self):
        self.name = copy.name.copy()
        self.value = copy.value.copy()

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            StringSpan(unsafe_from_utf8=self.name.as_span()),
            "=",
            StringSpan(unsafe_from_utf8=self.value.as_span()),
        )


struct Cookie(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """RFC 6265 / 6265bis HTTP cookie wire representation with secure defaults.
    """

    var name: String
    var value: String
    var http_only: Bool
    var secure: Bool
    var same_site: Optional[SameSite]
    var path: Optional[String]
    var domain: Optional[String]
    var max_age: Optional[Int64]
    var expires: Optional[UInt64]

    def __init__(
        out self,
        var name: String,
        var value: String,
        http_only: Bool = True,
        secure: Bool = True,
        same_site: Optional[SameSite] = Optional(SameSite.Lax),
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        max_age: Optional[Int64] = None,
        expires: Optional[UInt64] = None,
    ):
        self.name = name^
        self.value = value^
        self.http_only = http_only
        self.secure = secure
        self.same_site = same_site
        self.path = path^
        self.domain = domain^
        self.max_age = max_age
        self.expires = expires

    def __init__(out self, *, copy: Self):
        self.name = copy.name
        self.value = copy.value
        self.http_only = copy.http_only
        self.secure = copy.secure
        self.same_site = copy.same_site
        self.path = copy.path.copy()
        self.domain = copy.domain.copy()
        self.max_age = copy.max_age
        self.expires = copy.expires

    def validate(self) raises HttpError:
        """Enforces RFC 6265 syntax, `__Host-`/`__Secure-` prefixes, and `SameSite=None` -> `Secure`.
        """
        var nb = self.name.as_bytes()
        validate_cookie_name(nb)
        validate_cookie_value(self.value.as_bytes())
        if case .some(ref p) = self.path:
            validate_cookie_path(p.as_bytes())
        if case .some(ref d) = self.domain:
            validate_cookie_domain(d.as_bytes())
        if case .some(ss) = self.same_site:
            if ss == SameSite.None_ and not self.secure:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "SameSite=None cookies require Secure attribute",
                )
        if ascii_starts_with_ignore_case(nb, "__Secure-") and not self.secure:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "__Secure- cookies require Secure attribute",
            )
        if ascii_starts_with_ignore_case(nb, "__Host-"):
            if not self.secure:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "__Host- cookies require Secure attribute",
                )
            if Bool(self.domain):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "__Host- cookies must not specify Domain",
                )
            var ok_path = False
            if case .some(ref p) = self.path:
                ok_path = p == "/"
            if not ok_path:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "__Host- cookies require Path=/",
                )

    def to_set_cookie_bytes(self) raises HttpError -> Bytes:
        """Validates and serializes `self` into a `Set-Cookie` header value."""
        self.validate()
        var bm = BytesMut(
            capacity=self.name.byte_length() + self.value.byte_length() + 64
        )
        bm.extend(self.name.as_bytes())
        bm.push(UInt8(ord("=")))
        bm.extend(self.value.as_bytes())
        if case .some(ref p) = self.path:
            bm.extend("; Path=".as_bytes())
            bm.extend(p.as_bytes())
        if case .some(ref d) = self.domain:
            bm.extend("; Domain=".as_bytes())
            bm.extend(d.as_bytes())
        if case .some(ma) = self.max_age:
            bm.extend("; Max-Age=".as_bytes())
            var ma_s = String(ma)
            bm.extend(ma_s.as_bytes())
        if case .some(exp) = self.expires:
            bm.extend("; Expires=".as_bytes())
            var dbuf = Array[UInt8, IMF_FIXDATE_LEN](fill=UInt8(0))
            format_imf_fixdate(exp, dbuf)
            bm.extend(Span(dbuf))
        if self.http_only:
            bm.extend("; HttpOnly".as_bytes())
        if self.secure:
            bm.extend("; Secure".as_bytes())
        if case .some(ss) = self.same_site:
            bm.extend("; SameSite=".as_bytes())
            bm.extend(ss.as_static_string().as_bytes())
        return bm^.freeze()

    @staticmethod
    def parse_set_cookie(raw: Span[UInt8, _]) raises HttpError -> Self:
        """Parses a `Set-Cookie` header value into a `Cookie`."""
        var sp = trim_ows(raw)
        var n = len(sp)
        var semi = n
        for i in range(n):
            if sp[i] == UInt8(ord(";")):
                semi = i
                break
        var nv = trim_ows(sp.unsafe_subspan(offset=0, length=semi))
        var eq = -1
        for i in range(len(nv)):
            if nv[i] == UInt8(ord("=")):
                eq = i
                break
        if eq <= 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "malformed Set-Cookie name=value pair",
            )
        var name_sp = trim_ows(nv.unsafe_subspan(offset=0, length=eq))
        var val_sp = trim_ows(
            nv.unsafe_subspan(offset=eq + 1, length=len(nv) - eq - 1)
        )
        validate_cookie_name(name_sp)
        validate_cookie_value(val_sp)
        var out = Self(
            name=String(from_utf8_lossy=name_sp),
            value=String(from_utf8_lossy=val_sp),
            http_only=False,
            secure=False,
            same_site=None,
            path=None,
            domain=None,
            max_age=None,
            expires=None,
        )
        var pos = semi + 1
        while pos < n:
            var next_s = pos
            while next_s < n and sp[next_s] != UInt8(ord(";")):
                next_s += 1
            var attr = trim_ows(
                sp.unsafe_subspan(offset=pos, length=next_s - pos)
            )
            pos = next_s + 1
            if len(attr) == 0:
                continue
            var aeq = -1
            for i in range(len(attr)):
                if attr[i] == UInt8(ord("=")):
                    aeq = i
                    break
            if aeq < 0:
                if ascii_eq_ignore_case(attr, "httponly"):
                    out.http_only = True
                elif ascii_eq_ignore_case(attr, "secure"):
                    out.secure = True
            else:
                var ak = trim_ows(attr.unsafe_subspan(offset=0, length=aeq))
                var av = trim_ows(
                    attr.unsafe_subspan(
                        offset=aeq + 1, length=len(attr) - aeq - 1
                    )
                )
                if ascii_eq_ignore_case(ak, "path"):
                    if len(av) > 0:
                        out.path = Optional(String(from_utf8_lossy=av))
                elif ascii_eq_ignore_case(ak, "domain"):
                    if len(av) > 0:
                        out.domain = Optional(String(from_utf8_lossy=av))
                elif ascii_eq_ignore_case(ak, "max-age"):
                    out.max_age = _parse_signed_i64(av)
                elif ascii_eq_ignore_case(ak, "expires"):
                    if case .some(exp_secs) = parse_http_date(av):
                        out.expires = Optional(exp_secs)
                elif ascii_eq_ignore_case(ak, "samesite"):
                    if ascii_eq_ignore_case(av, "strict"):
                        out.same_site = Optional(SameSite.Strict)
                    elif ascii_eq_ignore_case(av, "lax"):
                        out.same_site = Optional(SameSite.Lax)
                    elif ascii_eq_ignore_case(av, "none"):
                        out.same_site = Optional(SameSite.None_)
        return out^

    def __eq__(self, other: Self) -> Bool:
        return (
            self.name == other.name
            and self.value == other.value
            and self.http_only == other.http_only
            and self.secure == other.secure
            and self.same_site == other.same_site
            and self.path == other.path
            and self.domain == other.domain
            and self.max_age == other.max_age
            and self.expires == other.expires
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name, "=", self.value)


def parse_cookie_header(raw: Span[UInt8, _]) -> List[CookiePair]:
    """Parses an RFC 6265 §4.2.1 `Cookie` request header into `(name, value)` pairs.
    """
    var out = List[CookiePair]()
    var n = len(raw)
    var pos = 0
    while pos < n:
        var semi = pos
        while semi < n and raw[semi] != UInt8(ord(";")):
            semi += 1
        var part = trim_ows(raw.unsafe_subspan(offset=pos, length=semi - pos))
        pos = semi + 1
        if len(part) == 0:
            continue
        var eq = -1
        for i in range(len(part)):
            if part[i] == UInt8(ord("=")):
                eq = i
                break
        if eq <= 0:
            continue
        var k = trim_ows(part.unsafe_subspan(offset=0, length=eq))
        var v = trim_ows(
            part.unsafe_subspan(offset=eq + 1, length=len(part) - eq - 1)
        )
        if len(k) == 0:
            continue
        if (
            len(v) >= 2
            and v[0] == UInt8(ord('"'))
            and v[len(v) - 1] == UInt8(ord('"'))
        ):
            v = v.unsafe_subspan(offset=1, length=len(v) - 2)
        out.append(CookiePair(Bytes.copy_from(k), Bytes.copy_from(v)))
    return out^
