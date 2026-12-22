"""Shared Sans-I/O RFC 2046/7578 `multipart/form-data` parser & streaming upload encoder (`perno_http.spi.multipart`).

Provides:
  - `MultipartLimits`, `PartHeader`, `MultipartPartMeta`, `MultipartEvent`,
    `validate_multipart_boundary`, `parse_multipart_boundary`, and incremental
    Sans-I/O `MultipartParser` (using `perno.bytes.find_subslice`).
  - Streaming `MultipartPart` / `MultipartForm` upload encoder (`io.io_fill_random`
    128-bit random boundary, RFC 7578 parameter escaping, in-memory `Body.full`
    or backpressured streaming `BodyChannel` upload for `HttpClient`).
"""

from std.builtin.globals import global_constant
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)

from perno import IoError, StopToken
from perno.bytes import Bytes, BytesMut, find_subslice, validate_utf8
from perno.spi import Io, Send, WaitNode, WorkerHandle
from perno_http._compat import forget_deinit
from perno_http.body import Body, BodyChannel, BodySender, BodyStream
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import (
    HeaderId,
    HeaderMap,
    validate_header_name,
    validate_header_value,
)
from perno_http.method import Method
from perno_http.request import Request
from perno_http.spi.simd_scan import _HEX_LOWER_LUT
from perno_http.uri import Uri
from perno_http.wire import ascii_eq_ignore_case, trim_ows


comptime MULTIPART_DEFAULT_MAX_BYTES: Int = 32 * 1024 * 1024
comptime MULTIPART_DEFAULT_MAX_PARTS: Int = 128
comptime MULTIPART_DEFAULT_MAX_PART_HEADERS: Int = 32
comptime MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES: Int = 8192
comptime MULTIPART_DEFAULT_MAX_FIELD_BYTES: Int = 1024 * 1024


# ===-----------------------------------------------------------------------===#
# MultipartLimits & RFC 2046 Boundary Validation
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct MultipartLimits(
    Copyable, Defaultable, Equatable, Movable, Send, TrivialRegisterPassable
):
    """Security & DoS bounds for incremental `MultipartParser`."""

    var max_body_bytes: Int
    var max_parts: Int
    var max_part_headers: Int
    var max_part_header_bytes: Int
    var max_field_bytes: Int

    @inline(.always)
    def __init__(out self):
        self.max_body_bytes = MULTIPART_DEFAULT_MAX_BYTES
        self.max_parts = MULTIPART_DEFAULT_MAX_PARTS
        self.max_part_headers = MULTIPART_DEFAULT_MAX_PART_HEADERS
        self.max_part_header_bytes = MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES
        self.max_field_bytes = MULTIPART_DEFAULT_MAX_FIELD_BYTES


def _build_boundary_char_lut() -> Array[UInt8, 256]:
    var lut = Array[UInt8, 256](fill=UInt8(0))
    for i in range(ord("0"), ord("9") + 1):
        lut[i] = UInt8(1)
    for i in range(ord("A"), ord("Z") + 1):
        lut[i] = UInt8(1)
    for i in range(ord("a"), ord("z") + 1):
        lut[i] = UInt8(1)
    lut[ord("'")] = UInt8(1)
    lut[ord("(")] = UInt8(1)
    lut[ord(")")] = UInt8(1)
    lut[ord("+")] = UInt8(1)
    lut[ord("_")] = UInt8(1)
    lut[ord(",")] = UInt8(1)
    lut[ord("-")] = UInt8(1)
    lut[ord(".")] = UInt8(1)
    lut[ord("/")] = UInt8(1)
    lut[ord(":")] = UInt8(1)
    lut[ord("=")] = UInt8(1)
    lut[ord("?")] = UInt8(1)
    lut[ord(" ")] = UInt8(1)
    return lut^


comptime _BOUNDARY_CHAR_LUT: Array[UInt8, 256] = _build_boundary_char_lut()


@inline(.always)
def _is_rfc2046_boundary_char(b: UInt8) -> Bool:
    return global_constant[_BOUNDARY_CHAR_LUT]()[Int(b)] != 0


def validate_multipart_boundary(b: Span[UInt8, _]) raises HttpError:
    """Validates RFC 2046 §5.1.1 boundary (1..70 chars, `bchars`, no trailing space).
    """
    var n = len(b)
    if n < 1 or n > 70:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "invalid multipart boundary length",
        )
    if b[n - 1] == UInt8(ord(" ")):
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "multipart boundary cannot end with space",
        )
    for i in range(n):
        if not _is_rfc2046_boundary_char(b[i]):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid character in multipart boundary",
            )


def parse_multipart_boundary(ct: Span[UInt8, _]) raises HttpError -> String:
    """Validates `multipart/form-data; boundary=...` and extracts the RFC 2046 boundary.
    """
    var n = len(ct)
    var semi = -1
    for i in range(n):
        if ct[i] == UInt8(ord(";")):
            semi = i
            break
    var media_end = semi if semi >= 0 else n
    var media = trim_ows(ct.unsafe_subspan(offset=0, length=media_end))
    if not ascii_eq_ignore_case(media, "multipart/form-data"):
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "expected Content-Type: multipart/form-data",
        )
    if semi < 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "missing multipart boundary parameter",
        )

    var found_boundary = False
    var boundary_str = String()
    var pos = semi + 1
    while pos < n:
        while pos < n and (
            ct[pos] == 0x20 or ct[pos] == 0x09 or ct[pos] == UInt8(ord(";"))
        ):
            pos += 1
        if pos >= n:
            break
        var eq = -1
        var p_end = pos
        var in_quotes = False
        while p_end < n:
            var c = ct[p_end]
            if c == UInt8(ord('"')):
                in_quotes = not in_quotes
            elif c == UInt8(ord("\\")) and in_quotes and p_end + 1 < n:
                p_end += 2
                continue
            elif c == UInt8(ord(";")) and not in_quotes:
                break
            elif c == UInt8(ord("=")) and eq < 0 and not in_quotes:
                eq = p_end
            p_end += 1
        if eq > pos:
            var pname = trim_ows(ct.unsafe_subspan(offset=pos, length=eq - pos))
            var pval = trim_ows(
                ct.unsafe_subspan(offset=eq + 1, length=p_end - (eq + 1))
            )
            if ascii_eq_ignore_case(pname, "boundary"):
                if found_boundary:
                    raise HttpError.simple(
                        HttpErrorCode.INVALID_HEADER_VALUE,
                        "duplicate multipart boundary parameter",
                    )
                if (
                    len(pval) >= 2
                    and pval[0] == UInt8(ord('"'))
                    and pval[len(pval) - 1] == UInt8(ord('"'))
                ):
                    var inner = pval.unsafe_subspan(
                        offset=1, length=len(pval) - 2
                    )
                    var unescaped = List[UInt8](capacity=len(inner))
                    var j = 0
                    while j < len(inner):
                        if inner[j] == UInt8(ord("\\")) and j + 1 < len(inner):
                            unescaped.append(inner[j + 1])
                            j += 2
                        else:
                            unescaped.append(inner[j])
                            j += 1
                    validate_multipart_boundary(Span(unescaped))
                    boundary_str = String(unsafe_from_utf8=Span(unescaped))
                else:
                    validate_multipart_boundary(pval)
                    boundary_str = String(unsafe_from_utf8=pval)
                found_boundary = True
        pos = p_end + 1

    if not found_boundary:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "missing multipart boundary parameter",
        )
    return boundary_str^


# ===-----------------------------------------------------------------------===#
# Sans-I/O Streaming MultipartParser
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct PartHeader(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    """Single header `(name, value)` inside a multipart part."""

    var name: String
    var value: String

    @inline(.always)
    def __init__(out self):
        self.name = String()
        self.value = String()

    def __eq__(self, other: Self) -> Bool:
        return self.name == other.name and self.value == other.value


struct MultipartPartMeta(Copyable, Defaultable, Deinitable, Movable, Send):
    """Parsed headers and `Content-Disposition` metadata for one multipart part.
    """

    var name: String
    var filename: Optional[String]
    var content_type: Optional[String]
    var headers: List[PartHeader]

    def __init__(out self):
        self.name = String()
        self.filename = None
        self.content_type = None
        self.headers = List[PartHeader]()

    def __init__(
        out self,
        var name: String,
        var filename: Optional[String],
        var content_type: Optional[String],
        var headers: List[PartHeader],
    ):
        self.name = name^
        self.filename = filename^
        self.content_type = content_type^
        self.headers = headers^

    def __init__(out self, *, copy: Self):
        self.name = copy.name
        self.filename = copy.filename.copy()
        self.content_type = copy.content_type.copy()
        self.headers = copy.headers.copy()


struct MultipartEvent(Deinitable, Movable):
    """Streaming event produced by `MultipartParser.next_event()`."""

    comptime KIND_NEED_MORE: UInt8 = 0
    comptime KIND_PART_HEADERS: UInt8 = 1
    comptime KIND_PART_DATA: UInt8 = 2
    comptime KIND_PART_END: UInt8 = 3
    comptime KIND_FINISHED: UInt8 = 4

    var kind: UInt8
    var meta: Optional[MultipartPartMeta]
    var data: Bytes

    @inline(.always)
    def __init__(out self, kind: UInt8):
        self.kind = kind
        self.meta = None
        self.data = Bytes()

    @inline(.always)
    def __init__(out self, var meta: MultipartPartMeta):
        self.kind = Self.KIND_PART_HEADERS
        self.meta = Optional(meta^)
        self.data = Bytes()

    @inline(.always)
    def __init__(out self, var data: Bytes):
        self.kind = Self.KIND_PART_DATA
        self.meta = None
        self.data = data^

    def __init__(out self, *, deinit move: Self):
        self.kind = move.kind
        self.meta = move.meta^
        self.data = move.data^

    @inline(.always)
    def take_data(deinit self) -> Bytes:
        return self.data^

    @inline(.always)
    def take_meta(deinit self) -> MultipartPartMeta:
        return self.meta.unsafe_take()


@inline(.always)
def _mp_find_subslice(
    haystack: Span[UInt8, _], needle: Span[UInt8, _], start: Int = 0
) -> Int:
    if start <= 0:
        return find_subslice(haystack, needle)
    if start > len(haystack):
        return -1
    var idx = find_subslice(
        haystack.unsafe_subspan(offset=start, length=len(haystack) - start),
        needle,
    )
    return start + idx if idx >= 0 else -1


def _parse_content_disposition(
    val: Span[UInt8, _],
    mut has_name: Bool,
    mut name_out: String,
    mut filename_out: Optional[String],
) raises HttpError:
    var n = len(val)
    var semi = -1
    for i in range(n):
        if val[i] == UInt8(ord(";")):
            semi = i
            break
    var disp_end = semi if semi >= 0 else n
    var disp = trim_ows(val.unsafe_subspan(offset=0, length=disp_end))
    if not ascii_eq_ignore_case(disp, "form-data"):
        raise HttpError.simple(
            HttpErrorCode.PROTOCOL_ERROR,
            "expected Content-Disposition: form-data",
        )
    if semi < 0:
        return

    var pos = semi + 1
    while pos < n:
        while pos < n and (
            val[pos] == 0x20 or val[pos] == 0x09 or val[pos] == UInt8(ord(";"))
        ):
            pos += 1
        if pos >= n:
            break
        var eq = -1
        var p_end = pos
        var in_quotes = False
        while p_end < n:
            var c = val[p_end]
            if c == UInt8(ord('"')):
                in_quotes = not in_quotes
            elif c == UInt8(ord("\\")) and in_quotes and p_end + 1 < n:
                p_end += 2
                continue
            elif c == UInt8(ord(";")) and not in_quotes:
                break
            elif c == UInt8(ord("=")) and eq < 0 and not in_quotes:
                eq = p_end
            p_end += 1
        if eq > pos:
            var pname = trim_ows(
                val.unsafe_subspan(offset=pos, length=eq - pos)
            )
            var pval = trim_ows(
                val.unsafe_subspan(offset=eq + 1, length=p_end - (eq + 1))
            )
            var decoded: String
            if (
                len(pval) >= 2
                and pval[0] == UInt8(ord('"'))
                and pval[len(pval) - 1] == UInt8(ord('"'))
            ):
                var inner = pval.unsafe_subspan(offset=1, length=len(pval) - 2)
                var unesc = List[UInt8](capacity=len(inner))
                var j = 0
                while j < len(inner):
                    if inner[j] == UInt8(ord("\\")) and j + 1 < len(inner):
                        unesc.append(inner[j + 1])
                        j += 2
                    else:
                        if inner[j] == 0x00:
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "NUL byte in Content-Disposition parameter",
                            )
                        unesc.append(inner[j])
                        j += 1
                if not validate_utf8(Span(unesc)):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "invalid UTF-8 in Content-Disposition parameter",
                    )
                decoded = String(unsafe_from_utf8=Span(unesc))
            else:
                for j in range(len(pval)):
                    if pval[j] == 0x00:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "NUL byte in Content-Disposition parameter",
                        )
                if not validate_utf8(pval):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "invalid UTF-8 in Content-Disposition parameter",
                    )
                decoded = String(unsafe_from_utf8=pval)

            if ascii_eq_ignore_case(pname, "name"):
                has_name = True
                name_out = decoded^
            elif ascii_eq_ignore_case(pname, "filename"):
                filename_out = Optional(decoded^)
        pos = p_end + 1


def _parse_part_header_block(
    block: Span[UInt8, _], max_headers: Int
) raises HttpError -> MultipartPartMeta:
    var n = len(block)
    var headers = List[PartHeader]()
    var has_name = False
    var field_name = String()
    var filename: Optional[String] = None
    var content_type: Optional[String] = None

    var pos = 0
    while pos < n:
        var crlf = _mp_find_subslice(block, "\r\n".as_bytes(), pos)
        var line_end = crlf if crlf >= 0 else n
        var line = block.unsafe_subspan(offset=pos, length=line_end - pos)
        pos = (crlf + 2) if crlf >= 0 else n
        if len(line) == 0:
            continue
        if len(headers) >= max_headers:
            raise HttpError.simple(
                HttpErrorCode.TOO_MANY_HEADERS,
                "multipart part exceeds max_part_headers",
            )
        var colon = -1
        for i in range(len(line)):
            if line[i] == UInt8(ord(":")):
                colon = i
                break
        if colon <= 0:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "malformed multipart part header",
            )
        var hname = line.unsafe_subspan(offset=0, length=colon)
        var hval = trim_ows(
            line.unsafe_subspan(
                offset=colon + 1, length=len(line) - (colon + 1)
            )
        )
        validate_header_name(hname)
        validate_header_value(hval)
        if not validate_utf8(hval):
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_VALUE,
                "invalid UTF-8 in multipart part header",
            )

        var hn_str = String(unsafe_from_utf8=hname)
        var hv_str = String(unsafe_from_utf8=hval)
        if ascii_eq_ignore_case(hname, "content-disposition"):
            _parse_content_disposition(hval, has_name, field_name, filename)
        elif ascii_eq_ignore_case(hname, "content-type"):
            content_type = Optional(hv_str)
        headers.append(PartHeader(hn_str^, hv_str^))

    if not has_name:
        raise HttpError.simple(
            HttpErrorCode.PROTOCOL_ERROR,
            "multipart part missing Content-Disposition name",
        )
    return MultipartPartMeta(field_name^, filename^, content_type^, headers^)


comptime _MP_STATE_PREAMBLE: UInt8 = 0
comptime _MP_STATE_HEADERS: UInt8 = 1
comptime _MP_STATE_BODY: UInt8 = 2
comptime _MP_STATE_EPILOGUE: UInt8 = 3
comptime _MP_STATE_FINISHED: UInt8 = 4


struct MultipartParser(Deinitable, Movable):
    """Streaming incremental RFC 2046/7578 multipart/form-data parser (Sans-I/O, arbitrary chunk splits).
    """

    var limits: MultipartLimits
    var _dash_boundary: Bytes  # "--" + boundary
    var _crlf_dash_boundary: Bytes  # "\r\n--" + boundary
    var _buf: BytesMut
    var _state: UInt8
    var _eof_seen: Bool
    var _total_bytes: Int
    var _preamble_bytes: Int
    var _part_count: Int
    var _current_part_bytes: Int
    var _current_part_is_file: Bool

    def __init__(
        out self,
        boundary: StringSpan,
        limits: MultipartLimits = MultipartLimits(),
    ) raises HttpError:
        validate_multipart_boundary(boundary.as_bytes())
        self.limits = limits
        var db = BytesMut(capacity=2 + boundary.byte_length())
        db.extend("--".as_bytes())
        db.extend(boundary.as_bytes())
        self._dash_boundary = db^.freeze()

        var cdb = BytesMut(capacity=4 + boundary.byte_length())
        cdb.extend("\r\n--".as_bytes())
        cdb.extend(boundary.as_bytes())
        self._crlf_dash_boundary = cdb^.freeze()

        self._buf = BytesMut(capacity=8192)
        self._state = _MP_STATE_PREAMBLE
        self._eof_seen = False
        self._total_bytes = 0
        self._preamble_bytes = 0
        self._part_count = 0
        self._current_part_bytes = 0
        self._current_part_is_file = False

    def __init__(out self, *, deinit move: Self):
        self.limits = move.limits
        self._dash_boundary = move._dash_boundary^
        self._crlf_dash_boundary = move._crlf_dash_boundary^
        self._buf = move._buf^
        self._state = move._state
        self._eof_seen = move._eof_seen
        self._total_bytes = move._total_bytes
        self._preamble_bytes = move._preamble_bytes
        self._part_count = move._part_count
        self._current_part_bytes = move._current_part_bytes
        self._current_part_is_file = move._current_part_is_file

    @inline(.always)
    def is_finished(self) -> Bool:
        return self._state == _MP_STATE_FINISHED

    @inline(.always)
    def eof_seen(self) -> Bool:
        return self._eof_seen

    def feed(mut self, chunk: Span[UInt8, _]) raises HttpError:
        """Feeds an incoming body chunk, enforcing `max_body_bytes` incrementally.
        """
        var clen = len(chunk)
        if clen == 0:
            return
        if self._total_bytes + clen > self.limits.max_body_bytes:
            raise HttpError.simple(
                HttpErrorCode.BODY_TOO_LARGE,
                "multipart body exceeds max_body_bytes",
            )
        self._total_bytes += clen
        if (
            self._state != _MP_STATE_EPILOGUE
            and self._state != _MP_STATE_FINISHED
        ):
            self._buf.extend(chunk)

    @inline(.always)
    def finish_eof(mut self):
        self._eof_seen = True

    def _emit_part_data(
        mut self, var data: Bytes
    ) raises HttpError -> MultipartEvent:
        var dlen = len(data)
        self._current_part_bytes += dlen
        if (
            not self._current_part_is_file
            and self._current_part_bytes > self.limits.max_field_bytes
        ):
            raise HttpError.simple(
                HttpErrorCode.BODY_TOO_LARGE,
                "multipart field exceeds max_field_bytes",
            )
        return MultipartEvent(data^)

    def next_event(mut self) raises HttpError -> MultipartEvent:
        """Advances the state machine, returning the next `MultipartEvent` or `KIND_NEED_MORE`.
        """
        while True:
            if self._state == _MP_STATE_FINISHED:
                return MultipartEvent(MultipartEvent.KIND_FINISHED)

            if self._state == _MP_STATE_EPILOGUE:
                self._buf.clear()
                self._state = _MP_STATE_FINISHED
                return MultipartEvent(MultipartEvent.KIND_FINISHED)

            if self._state == _MP_STATE_PREAMBLE:
                var db = self._dash_boundary.as_span()
                var dblen = len(db)
                var sp = self._buf.as_span()
                var pos = _mp_find_subslice(sp, db, 0)
                if pos < 0:
                    var keep = (dblen - 1) if len(sp) >= dblen else len(sp)
                    var drop_len = len(sp) - keep
                    if drop_len > 0:
                        self._preamble_bytes += drop_len
                        if (
                            self._preamble_bytes
                            > self.limits.max_part_header_bytes * 8
                        ):
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "multipart preamble exceeds limit",
                            )
                        self._buf.advance(drop_len)
                    if self._eof_seen:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "unexpected EOF before multipart boundary",
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                # Must be at start of stream OR preceded by '\n'
                if pos > 0 and sp[pos - 1] != 0x0A:
                    self._preamble_bytes += pos + 1
                    self._buf.advance(pos + 1)
                    continue

                var after = pos + dblen
                if len(sp) < after + 2:
                    if pos > 0:
                        self._preamble_bytes += pos
                        self._buf.advance(pos)
                    if self._eof_seen:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "truncated multipart boundary",
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                if sp[after] == UInt8(ord("-")) and sp[after + 1] == UInt8(
                    ord("-")
                ):
                    self._buf.advance(after + 2)
                    self._state = _MP_STATE_EPILOGUE
                    continue

                var k = after
                while k < len(sp) and (sp[k] == 0x20 or sp[k] == 0x09):
                    k += 1
                if k >= len(sp):
                    if pos > 0:
                        self._buf.advance(pos)
                    if self._eof_seen:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "truncated multipart boundary line",
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                if sp[k] == 0x0D:
                    if k + 1 >= len(sp):
                        if pos > 0:
                            self._buf.advance(pos)
                        if self._eof_seen:
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "truncated multipart boundary CRLF",
                            )
                        return MultipartEvent(MultipartEvent.KIND_NEED_MORE)
                    if sp[k + 1] == 0x0A:
                        self._part_count += 1
                        if self._part_count > self.limits.max_parts:
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "multipart exceeds max_parts",
                            )
                        self._buf.advance(k + 2)
                        self._state = _MP_STATE_HEADERS
                        continue

                # False match in preamble
                self._preamble_bytes += pos + 1
                self._buf.advance(pos + 1)
                continue

            if self._state == _MP_STATE_HEADERS:
                var sp = self._buf.as_span()
                var end_hdr = _mp_find_subslice(sp, "\r\n\r\n".as_bytes(), 0)
                if end_hdr < 0:
                    if len(sp) > self.limits.max_part_header_bytes:
                        raise HttpError.simple(
                            HttpErrorCode.HEADER_TOO_LARGE,
                            (
                                "multipart part headers exceed"
                                " max_part_header_bytes"
                            ),
                        )
                    if self._eof_seen:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "unexpected EOF in multipart part headers",
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                if end_hdr + 4 > self.limits.max_part_header_bytes:
                    raise HttpError.simple(
                        HttpErrorCode.HEADER_TOO_LARGE,
                        "multipart part headers exceed max_part_header_bytes",
                    )
                var meta = _parse_part_header_block(
                    sp.unsafe_subspan(offset=0, length=end_hdr),
                    self.limits.max_part_headers,
                )
                self._buf.advance(end_hdr + 4)
                self._current_part_bytes = 0
                self._current_part_is_file = Bool(meta.filename)
                self._state = _MP_STATE_BODY
                return MultipartEvent(meta^)

            # _MP_STATE_BODY
            var cdb = self._crlf_dash_boundary.as_span()
            var cdblen = len(cdb)
            var sp = self._buf.as_span()
            var pos = _mp_find_subslice(sp, cdb, 0)
            if pos < 0:
                var keep = (cdblen - 1) if len(sp) >= cdblen else len(sp)
                var safe_len = len(sp) - keep
                if safe_len > 0:
                    var chunk = self._buf.split_to(safe_len).freeze()
                    return self._emit_part_data(chunk^)
                if self._eof_seen:
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "unexpected EOF inside multipart part body",
                    )
                return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

            if pos > 0:
                var chunk = self._buf.split_to(pos).freeze()
                return self._emit_part_data(chunk^)

            # pos == 0: check suffix after "\r\n--" + boundary
            if len(sp) < cdblen + 2:
                if self._eof_seen:
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "unexpected EOF at multipart closing boundary",
                    )
                return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

            if sp[cdblen] == UInt8(ord("-")) and sp[cdblen + 1] == UInt8(
                ord("-")
            ):
                self._buf.advance(cdblen + 2)
                self._state = _MP_STATE_EPILOGUE
                return MultipartEvent(MultipartEvent.KIND_PART_END)

            var k = cdblen
            while k < len(sp) and (sp[k] == 0x20 or sp[k] == 0x09):
                k += 1
            if k >= len(sp):
                if self._eof_seen:
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "unexpected EOF after multipart boundary",
                    )
                return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

            if sp[k] == 0x0D:
                if k + 1 >= len(sp):
                    if self._eof_seen:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "unexpected EOF after multipart boundary CR",
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)
                if sp[k + 1] == 0x0A:
                    self._part_count += 1
                    if self._part_count > self.limits.max_parts:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "multipart exceeds max_parts",
                        )
                    self._buf.advance(k + 2)
                    self._state = _MP_STATE_HEADERS
                    return MultipartEvent(MultipartEvent.KIND_PART_END)

            # Not an actual boundary (binary body happened to contain "\r\n--boundary" + non-CRLF/non-"--")
            var false_chunk = self._buf.split_to(2).freeze()
            return self._emit_part_data(false_chunk^)


# ===-----------------------------------------------------------------------===#
# Streaming RFC 7578 Multipart Upload Encoder (`MultipartPart` / `MultipartForm`)
# ===-----------------------------------------------------------------------===#


def _write_rfc7578_param_escaped(mut dst: BytesMut, raw: Span[UInt8, _]):
    """RFC 7578 §4.2 / WHATWG safe parameter escaping (`"` -> `%22`, CR -> `%0D`, LF -> `%0A`, NUL -> `%00`).
    """
    for i in range(len(raw)):
        var b = raw[i]
        if b == UInt8(ord('"')):
            dst.extend("%22".as_bytes())
        elif b == 0x0D:
            dst.extend("%0D".as_bytes())
        elif b == 0x0A:
            dst.extend("%0A".as_bytes())
        elif b == 0x00:
            dst.extend("%00".as_bytes())
        else:
            dst.push(b)


def _generate_random_boundary[I: Io](mut io: I) raises HttpError -> String:
    """Generates a 128-bit random RFC 2046 boundary via `io.io_fill_random`."""
    var rnd = Array[UInt8, 16](fill=UInt8(0))
    try:
        io.io_fill_random(Span(rnd))
    except err:
        raise HttpError.from_io_error(
            err, "failed generating random multipart boundary"
        )
    ref hex = global_constant[_HEX_LOWER_LUT]()
    var out = String(capacity_bytes=49)
    out += "----PernoBoundary"
    for i in range(16):
        var b = rnd[i]
        out.append(Codepoint(hex[Int(b >> 4)]))
        out.append(Codepoint(hex[Int(b & 0x0F)]))
    return out^


struct MultipartPart(Deinitable, Movable):
    """Single upload part (`Bytes` or streaming `BodyStream`) for `MultipartForm`.
    """

    var name: String
    var filename: Optional[String]
    var content_type: Optional[String]
    var headers: List[PartHeader]
    var _data: Bytes
    var _stream: Optional[BodyStream]

    def __init__(
        out self,
        var name: String,
        var data: Bytes = Bytes(),
        var filename: Optional[String] = None,
        var content_type: Optional[String] = None,
    ):
        self.name = name^
        self.filename = filename^
        self.content_type = content_type^
        self.headers = List[PartHeader]()
        self._data = data^
        self._stream = None

    def __init__(out self, *, deinit move: Self):
        self.name = move.name^
        self.filename = move.filename^
        self.content_type = move.content_type^
        self.headers = move.headers^
        self._data = move._data^
        self._stream = move._stream^

    @staticmethod
    def text(var name: String, var value: String) -> Self:
        var data = Bytes.copy_from(value.as_bytes())
        return Self(name=name^, data=data^)

    @staticmethod
    def bytes(
        var name: String,
        var data: Bytes,
        var filename: Optional[String] = None,
        var content_type: Optional[String] = None,
    ) -> Self:
        return Self(
            name=name^,
            data=data^,
            filename=filename^,
            content_type=content_type^,
        )

    @staticmethod
    def stream(
        var name: String,
        var stream: BodyStream,
        var filename: Optional[String] = None,
        var content_type: Optional[String] = Optional(
            String("application/octet-stream")
        ),
    ) -> Self:
        var out = Self(
            name=name^,
            data=Bytes(),
            filename=filename^,
            content_type=content_type^,
        )
        out._stream = Optional(stream^)
        return out^

    def with_filename(deinit self, var filename: String) -> Self:
        var out = self^
        out.filename = Optional(filename^)
        return out^

    def with_content_type(deinit self, var content_type: String) -> Self:
        var out = self^
        out.content_type = Optional(content_type^)
        return out^

    def with_header(
        deinit self, var name: String, var value: String
    ) raises HttpError -> Self:
        validate_header_name(name.as_bytes())
        validate_header_value(value.as_bytes())
        var out = self^
        out.headers.append(PartHeader(name^, value^))
        return out^

    @inline(.always)
    def is_stream(self) -> Bool:
        return Bool(self._stream)

    def _encode_headers_into(
        self, boundary: StringSpan, is_first: Bool, mut dst: BytesMut
    ) raises HttpError:
        if is_first:
            dst.extend("--".as_bytes())
        else:
            dst.extend("\r\n--".as_bytes())
        dst.extend(boundary.as_bytes())
        dst.extend('\r\nContent-Disposition: form-data; name="'.as_bytes())
        _write_rfc7578_param_escaped(dst, self.name.as_bytes())
        dst.push(UInt8(ord('"')))
        if case .some(ref fname) = self.filename:
            dst.extend('; filename="'.as_bytes())
            _write_rfc7578_param_escaped(dst, fname.as_bytes())
            dst.push(UInt8(ord('"')))
        dst.extend("\r\n".as_bytes())
        if case .some(ref ct) = self.content_type:
            validate_header_value(ct.as_bytes())
            dst.extend("Content-Type: ".as_bytes())
            dst.extend(ct.as_bytes())
            dst.extend("\r\n".as_bytes())
        for i in range(len(self.headers)):
            validate_header_name(self.headers[i].name.as_bytes())
            validate_header_value(self.headers[i].value.as_bytes())
            dst.extend(self.headers[i].name.as_bytes())
            dst.extend(": ".as_bytes())
            dst.extend(self.headers[i].value.as_bytes())
            dst.extend("\r\n".as_bytes())
        dst.extend("\r\n".as_bytes())


struct _MultipartProducerBox(Deinitable, not Movable):
    var wait_node: WaitNode
    var form: Optional[MultipartForm]
    var sender: Optional[BodySender]
    var stop_token: StopToken

    def __init__(
        out self,
        var form: MultipartForm,
        var sender: BodySender,
        stop_token: StopToken,
    ):
        self.wait_node = WaitNode()
        self.form = Optional(form^)
        self.sender = Optional(sender^)
        self.stop_token = stop_token.copy()

    @staticmethod
    def allocate(
        var form: MultipartForm,
        var sender: BodySender,
        stop_token: StopToken,
    ) -> MutPointer[Self, MutUnsafeUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()
        var f_ptr = Pointer(to=form).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var s_ptr = Pointer(to=sender).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        def _init_box() {
            imm f_ptr, imm s_ptr, stop_token
        } -> _MultipartProducerBox:
            return _MultipartProducerBox(
                f_ptr.unsafe_take_pointee(),
                s_ptr.unsafe_take_pointee(),
                stop_token,
            )

        ptr.unsafe_write(init_with=_init_box)
        ptr[].wait_node.resume_fn = _multipart_producer_free_on_done
        forget_deinit(form^)
        forget_deinit(sender^)
        return ptr

    @staticmethod
    def free_box(ptr: MutPointer[Self, MutUnsafeUntrackedOrigin]):
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


def _multipart_producer_free_on_done(
    wn: MutPointer[WaitNode, MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box = wn.unsafe_bitcast[_MultipartProducerBox]()
    _MultipartProducerBox.free_box(box)


def _multipart_producer_fiber[
    I: Io
](
    io_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    arg: MutOpaquePointer[MutUnsafeUntrackedOrigin],
):
    ref io = io_opaque.unsafe_bitcast[I]()[]
    var box = arg.unsafe_bitcast[_MultipartProducerBox]()
    var form = box[].form.unsafe_take()
    var sender = box[].sender.unsafe_take()
    var stop_tok = box[].stop_token.copy()
    try:
        form^.write_to_sender(io, sender, stop_token=stop_tok)
        sender.close()
    except err:
        sender.fail(err^)
    # `box` is freed by `_multipart_producer_free_on_done` after the trampoline
    # finishes writing completion state into `box[].wait_node`.


struct MultipartForm(Deinitable, Movable):
    """RFC 7578 `multipart/form-data` upload builder for `HttpClient` (in-memory or streaming).
    """

    var boundary: String
    var parts: List[MultipartPart]

    def __init__(out self, var boundary: String) raises HttpError:
        validate_multipart_boundary(boundary.as_bytes())
        self.boundary = boundary^
        self.parts = List[MultipartPart]()

    def __init__(out self, *, deinit move: Self):
        self.boundary = move.boundary^
        self.parts = move.parts^

    @staticmethod
    def create[I: Io](mut io: I) raises HttpError -> Self:
        """Creates a `MultipartForm` with a 128-bit CSPRNG boundary via `io.io_fill_random`.
        """
        var b = _generate_random_boundary(io)
        return Self(b^)

    @staticmethod
    def with_boundary(boundary: StringSpan) raises HttpError -> Self:
        return Self(String(boundary))

    def part(deinit self, var p: MultipartPart) -> Self:
        var out = self^
        out.parts.append(p^)
        return out^

    def text(deinit self, var name: String, var value: String) -> Self:
        return self^.part(MultipartPart.text(name^, value^))

    def bytes(
        deinit self,
        var name: String,
        var data: Bytes,
        var filename: Optional[String] = None,
        var content_type: Optional[String] = None,
    ) -> Self:
        return self^.part(
            MultipartPart.bytes(name^, data^, filename^, content_type^)
        )

    def file_bytes(
        deinit self,
        var name: String,
        var filename: String,
        var data: Bytes,
        var content_type: Optional[String] = Optional(
            String("application/octet-stream")
        ),
    ) -> Self:
        return self^.part(
            MultipartPart.bytes(
                name^, data^, Optional(filename^), content_type^
            )
        )

    def stream_part(
        deinit self,
        var name: String,
        var stream: BodyStream,
        var filename: Optional[String] = None,
        var content_type: Optional[String] = Optional(
            String("application/octet-stream")
        ),
    ) -> Self:
        return self^.part(
            MultipartPart.stream(name^, stream^, filename^, content_type^)
        )

    def content_type_header(self) -> Bytes:
        """Returns `multipart/form-data; boundary=<boundary>` as `Bytes`."""
        var bm = BytesMut(capacity=30 + self.boundary.byte_length())
        bm.extend("multipart/form-data; boundary=".as_bytes())
        bm.extend(self.boundary.as_bytes())
        return bm^.freeze()

    def is_replayable(self) -> Bool:
        """Returns True iff every part is in-memory (`Bytes`) rather than streaming `BodyStream`.
        """
        for i in range(len(self.parts)):
            if self.parts[i].is_stream():
                return False
        return True

    def encode_bytes(deinit self) raises HttpError -> Bytes:
        """Encodes an all-in-memory `MultipartForm` into contiguous `Bytes`."""
        var bm = BytesMut(capacity=256)
        var n = len(self.parts)
        for i in range(n):
            ref p = self.parts[i]
            if p.is_stream():
                raise HttpError.simple(
                    HttpErrorCode.INVALID_CONFIG,
                    (
                        "cannot encode_bytes() on streaming MultipartForm; use"
                        " into_body(io)"
                    ),
                )
            p._encode_headers_into(self.boundary, i == 0, bm)
            if len(p._data) > 0:
                bm.extend(p._data.as_span())
        if n > 0:
            bm.extend("\r\n--".as_bytes())
        else:
            bm.extend("--".as_bytes())
        bm.extend(self.boundary.as_bytes())
        bm.extend("--\r\n".as_bytes())
        return bm^.freeze()

    def write_to_sender[
        I: Io
    ](
        deinit self,
        mut io: I,
        mut sender: BodySender,
        stop_token: StopToken = StopToken(),
    ) raises HttpError:
        """Streams all parts (both `Bytes` and `BodyStream`) into `sender` with backpressure.
        """
        var boundary = self.boundary
        var parts = self.parts^
        var n = len(parts)
        var peer_stop = sender.peer_stop_token()
        for i in range(n):
            if stop_token.stop_requested() or peer_stop.stop_requested():
                for k in range(i, n):
                    if parts[k]._stream:
                        var s = parts[k]._stream.unsafe_take()
                        s.abort()
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "multipart upload stopped"
                )
            var hbm = BytesMut(capacity=192)
            parts[i]._encode_headers_into(boundary, i == 0, hbm)
            sender.send_data(io, hbm^.freeze(), stop_token=stop_token)
            if parts[i]._stream:
                var bstream = parts[i]._stream.unsafe_take()
                while True:
                    var chunk_opt = bstream.next_chunk(
                        io, stop_token=stop_token
                    )
                    if not chunk_opt:
                        break
                    var chunk = chunk_opt.unsafe_take()
                    if len(chunk) > 0:
                        try:
                            sender.send_data(io, chunk^, stop_token=stop_token)
                        except err:
                            bstream.abort()
                            for k in range(i + 1, n):
                                if parts[k]._stream:
                                    var s2 = parts[k]._stream.unsafe_take()
                                    s2.abort()
                            raise err^
            elif len(parts[i]._data) > 0:
                sender.send_data(
                    io, parts[i]._data.copy(), stop_token=stop_token
                )

        var tail = BytesMut(capacity=boundary.byte_length() + 8)
        if n > 0:
            tail.extend("\r\n--".as_bytes())
        else:
            tail.extend("--".as_bytes())
        tail.extend(boundary.as_bytes())
        tail.extend("--\r\n".as_bytes())
        sender.send_data(io, tail^.freeze(), stop_token=stop_token)

    def into_body[
        I: Io
    ](
        deinit self,
        mut io: I,
        channel_capacity: Int = 16,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Bytes, Body]:
        """Builds `(Content-Type header value, Body)` ready for `HttpClient` upload.

        Uses zero-fiber `Body.full(...)` when all parts are in-memory, or a
        backpressured `BodyChannel` producer fiber when any part streams via `BodyStream`.

        WARNING: When streaming, `stop_token` is captured into a detached producer
        fiber that may outlive the calling stack frame if the body is dropped early.
        Do NOT pass a stack-pinned request-scoped `StopSource.token()` whose
        `StopSource` can be destroyed before the producer fiber exits; pass a
        long-lived/shard-scoped `StopToken` or default `StopToken()` instead.
        """
        var ct = self.content_type_header()
        if self.is_replayable():
            var raw = self^.encode_bytes()
            return (ct^, Body.full(raw^))
        if not io.supports_concurrency():
            # Synchronous fallback: materialize streaming parts sequentially
            var bm = BytesMut(capacity=1024)
            var boundary = self.boundary
            var parts = self.parts^
            var n = len(parts)
            for i in range(n):
                parts[i]._encode_headers_into(boundary, i == 0, bm)
                if parts[i]._stream:
                    var bs = parts[i]._stream.unsafe_take()
                    while True:
                        var c_opt = bs.next_chunk(io, stop_token=stop_token)
                        if not c_opt:
                            break
                        bm.extend(c_opt.unsafe_take().as_span())
                elif len(parts[i]._data) > 0:
                    bm.extend(parts[i]._data.as_span())
            if n > 0:
                bm.extend("\r\n--".as_bytes())
            else:
                bm.extend("--".as_bytes())
            bm.extend(boundary.as_bytes())
            bm.extend("--\r\n".as_bytes())
            return (ct^, Body.full(bm^.freeze()))

        var tx, body = BodyChannel.open(
            io, capacity=channel_capacity, stop_token=stop_token
        )
        var box = _MultipartProducerBox.allocate(self^, tx^, stop_token)
        var wn_ptr = Pointer(to=box[].wait_node).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        try:
            io.io_spawn_raw(
                _multipart_producer_fiber[I],
                box.unsafe_bitcast[NoneType](),
                wn_ptr,
            )
        except err:
            _MultipartProducerBox.free_box(box)
            body^.abort()
            raise HttpError.from_io_error(
                err, "failed spawning multipart upload fiber"
            )
        return (ct^, body^)

    def into_request[
        I: Io
    ](
        deinit self,
        mut io: I,
        uri: Uri,
        method: Method = Method.POST,
        channel_capacity: Int = 16,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Request:
        """Convenience helper producing a `Request` with `Content-Type` and multipart `Body`.
        """
        var ct, body = self^.into_body(
            io, channel_capacity=channel_capacity, stop_token=stop_token
        )
        var hdrs = HeaderMap()
        hdrs.append(HeaderId.CONTENT_TYPE, ct^)
        return Request(method=method, uri=uri.copy(), headers=hdrs^, body=body^)
