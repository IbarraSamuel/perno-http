"""Sans-I/O incremental HTTP/1.1 parser (`H1Parser`) and zero-alloc serializer (`H1Encoder`).

Implements RFC 9112 parsing and request-smuggling defenses (`strict_crlf`,
obs-fold rejection, whitespace-before-colon rejection, NUL/CTL rejection,
`Content-Length` + `Transfer-Encoding` rejection, conflicting/malformed `CL`
rejection, strict `Transfer-Encoding` coding validation, `HEAD` body omission,
`Expect: 100-continue` detection, and chunked trailers) over `BytesMut` /
`ConnReadSlab` and `ConnWriteBuf` with zero steady-state allocations.
"""

from std.collections import Array, Span

from perno.bytes import BufChain, Bytes, BytesBatch, BytesMut, find_crlf_crlf
from perno_http.body import (
    Body,
    BodyEvent,
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
)
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.spi.simd_scan import (
    ascii_eq_ignore_case_simd,
    find_byte,
    find_cr_or_lf,
    scan_header_name_end,
    validate_header_value_simd,
)
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_http.version import Version


# ===-----------------------------------------------------------------------===#
# Limits & Parsed Head Metadata
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct H1Limits(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    """Configurable HTTP/1.1 parser security limits."""

    var max_request_line_bytes: Int
    var max_header_bytes: Int
    var max_header_count: Int
    var max_chunk_ext_bytes: Int
    var max_chunk_size: Int
    var strict_crlf: Bool
    var require_host_in_h11: Bool

    def __init__(out self):
        self.max_request_line_bytes = 8192
        self.max_header_bytes = 65536
        self.max_header_count = 100
        self.max_chunk_ext_bytes = 1024
        self.max_chunk_size = 64 * 1024 * 1024
        self.strict_crlf = True
        self.require_host_in_h11 = True


struct H1Head(Copyable, Defaultable, Deinitable, Movable):
    """Parsed HTTP/1.1 request or response start-line + framing metadata."""

    var is_request: Bool
    var method: Method
    var uri: Uri
    var status: StatusCode
    var version: Version
    var keep_alive: Bool
    var is_chunked: Bool
    var content_length: Optional[Int]
    var has_body: Bool
    var close_delimited: Bool
    var expect_100_continue: Bool
    var is_upgrade: Bool

    def __init__(out self):
        self.is_request = True
        self.method = Method.GET
        self.uri = Uri()
        self.status = StatusCode.OK
        self.version = Version.HTTP_1_1
        self.keep_alive = True
        self.is_chunked = False
        self.content_length = None
        self.has_body = False
        self.close_delimited = False
        self.expect_100_continue = False
        self.is_upgrade = False


# ===-----------------------------------------------------------------------===#
# Internal Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_ows(b: UInt8) -> Bool:
    return b == UInt8(0x20) or b == UInt8(0x09)


@inline(.always)
def _is_digit(b: UInt8) -> Bool:
    return b >= UInt8(ord("0")) and b <= UInt8(ord("9"))


@inline(.always)
def _hex_digit_val(b: UInt8) -> Int:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("f")):
        return Int(b - UInt8(ord("a"))) + 10
    if b >= UInt8(ord("A")) and b <= UInt8(ord("F")):
        return Int(b - UInt8(ord("A"))) + 10
    return -1


@inline(.always)
def _is_tchar_scalar(b: UInt8) -> Bool:
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return True
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return True
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return True
    return (
        b == UInt8(ord("!"))
        or b == UInt8(ord("#"))
        or b == UInt8(ord("$"))
        or b == UInt8(ord("%"))
        or b == UInt8(ord("&"))
        or b == UInt8(ord("'"))
        or b == UInt8(ord("*"))
        or b == UInt8(ord("+"))
        or b == UInt8(ord("-"))
        or b == UInt8(ord("."))
        or b == UInt8(ord("^"))
        or b == UInt8(ord("_"))
        or b == UInt8(ord("`"))
        or b == UInt8(ord("|"))
        or b == UInt8(ord("~"))
    )


def _trim_ows_bounds(
    span: Span[UInt8, _], start: Int, end: Int
) -> Tuple[Int, Int]:
    var s = start
    var e = end
    while s < e and _is_ows(span[s]):
        s += 1
    while e > s and _is_ows(span[e - 1]):
        e -= 1
    return (s, e)


def _parse_content_length_value(span: Span[UInt8, _]) raises HttpError -> Int:
    """Parses RFC 9110 `Content-Length` (1*DIGIT, or comma-separated identical 1*DIGIT).
    """
    var n = len(span)
    if n == 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_CONTENT_LENGTH, "empty Content-Length"
        )
    var first_val: Optional[Int] = None
    var pos = 0
    while pos <= n:
        var comma = -1
        for i in range(pos, n):
            if span[i] == UInt8(ord(",")):
                comma = i
                break
        var seg_end = comma if comma >= 0 else n
        var bounds = _trim_ows_bounds(span, pos, seg_end)
        var s = bounds[0]
        var e = bounds[1]
        if s >= e:
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONTENT_LENGTH,
                "empty item in Content-Length",
            )
        var val: UInt64 = 0
        var max_u = UInt64(Int.max)
        for i in range(s, e):
            var b = span[i]
            if not _is_digit(b):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_CONTENT_LENGTH,
                    "non-digit byte in Content-Length",
                )
            var d = UInt64(b - UInt8(ord("0")))
            if val > (max_u - d) // UInt64(10):
                raise HttpError.simple(
                    HttpErrorCode.BODY_TOO_LARGE,
                    "Content-Length overflows Int",
                )
            val = val * UInt64(10) + d
        var iv = Int(val)
        if case .some(prev) = first_val:
            if prev != iv:
                raise HttpError.simple(
                    HttpErrorCode.CONFLICTING_CONTENT_LENGTH,
                    "conflicting comma-separated Content-Length values",
                )
        else:
            first_val = Optional(iv)
        if comma < 0:
            break
        pos = comma + 1
    return first_val.or_else(0)


def _parse_http_version(span: Span[UInt8, _]) raises HttpError -> Version:
    var n = len(span)
    if (
        n == 8
        and span[0] == UInt8(ord("H"))
        and span[1] == UInt8(ord("T"))
        and span[2] == UInt8(ord("T"))
        and span[3] == UInt8(ord("P"))
        and span[4] == UInt8(ord("/"))
        and span[5] == UInt8(ord("1"))
        and span[6] == UInt8(ord("."))
    ):
        if span[7] == UInt8(ord("1")):
            return Version.HTTP_1_1
        if span[7] == UInt8(ord("0")):
            return Version.HTTP_1_0
        raise HttpError.simple(
            HttpErrorCode.INVALID_VERSION, "unsupported HTTP/1.x minor version"
        )
    if (
        n == 8
        and span[0] == UInt8(ord("H"))
        and span[1] == UInt8(ord("T"))
        and span[2] == UInt8(ord("T"))
        and span[3] == UInt8(ord("P"))
        and span[4] == UInt8(ord("/"))
        and _is_digit(span[5])
        and span[6] == UInt8(ord("."))
        and _is_digit(span[7])
    ):
        raise HttpError.simple(
            HttpErrorCode.INVALID_VERSION, "unsupported HTTP version"
        )
    raise HttpError.simple(
        HttpErrorCode.PROTOCOL_ERROR, "malformed HTTP version token"
    )


def _find_line_end(
    span: Span[UInt8, _],
    strict_crlf: Bool,
    max_len: Int,
    too_large_code: HttpErrorCode,
    is_eof: Bool,
) raises HttpError -> Tuple[Int, Int]:
    """Single-pass SIMD line-end finder using `find_cr_or_lf`.

    Returns `(line_len, eol_len)` or `(-1, 0)` when more bytes are needed.
    Enforces `strict_crlf` (rejecting bare `\\n` and bare `\\r`) and `max_len`.
    """
    var n = len(span)
    if n == 0:
        return (-1, 0)
    var idx = find_cr_or_lf(span)
    if idx >= 0:
        if span[idx] == UInt8(13):
            if idx + 1 >= n:
                if idx > max_len:
                    raise HttpError.simple(
                        too_large_code,
                        "incomplete HTTP line exceeds configured limit",
                    )
                if is_eof:
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "bare CR without following LF rejected",
                    )
                return (-1, 0)
            if span[idx + 1] != UInt8(10):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "bare CR without following LF rejected",
                )
            if idx > max_len:
                raise HttpError.simple(
                    too_large_code, "HTTP line exceeds configured limit"
                )
            return (idx, 2)
        # Landed on '\n' with no preceding '\r'
        if strict_crlf:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "bare LF line ending rejected (strict_crlf)",
            )
        if idx > max_len:
            raise HttpError.simple(
                too_large_code, "HTTP line exceeds configured limit"
            )
        return (idx, 1)

    if n > max_len:
        raise HttpError.simple(
            too_large_code, "incomplete HTTP line exceeds configured limit"
        )
    if is_eof:
        raise HttpError.simple(
            HttpErrorCode.INCOMPLETE, "unexpected EOF while reading HTTP line"
        )
    return (-1, 0)


def _parse_host_port_u16(
    span: Span[UInt8, _], start: Int, end: Int
) raises HttpError -> UInt16:
    if start >= end or end - start > 5:
        raise HttpError.simple(
            HttpErrorCode.PROTOCOL_ERROR, "invalid port in Host header"
        )
    var val = 0
    for i in range(start, end):
        var b = span[i]
        if not _is_digit(b):
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "non-digit port in Host header"
            )
        val = val * 10 + Int(b - UInt8(ord("0")))
    if val <= 0 or val > 65535:
        raise HttpError.simple(
            HttpErrorCode.PROTOCOL_ERROR, "Host header port out of range"
        )
    return UInt16(val)


def _validate_host_header(
    val_span: Span[UInt8, _],
) raises HttpError -> Tuple[Int, Optional[UInt16]]:
    """Validates RFC 9110 §7.2 `Host = uri-host [ \":\" port ]`.

    Returns `(host_end_idx, optional_port)` so callers can cross-check against
    absolute-form request URIs without extra scans.
    """
    var n = len(val_span)
    if n == 0:
        raise HttpError.simple(
            HttpErrorCode.PROTOCOL_ERROR, "empty Host header"
        )
    if val_span[0] == UInt8(ord("[")):
        var close_idx = -1
        for i in range(1, n):
            var b = val_span[i]
            if b == UInt8(ord("]")):
                close_idx = i
                break
            if (
                b <= 0x20
                or b >= 0x7F
                or b == UInt8(ord("@"))
                or b == UInt8(ord("/"))
                or b == UInt8(ord("?"))
                or b == UInt8(ord("#"))
                or b == UInt8(ord("["))
            ):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "illegal character in IPv6 Host header",
                )
        if close_idx <= 1:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "malformed IPv6 Host header"
            )
        if close_idx + 1 == n:
            return (close_idx + 1, None)
        if val_span[close_idx + 1] != UInt8(ord(":")):
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "unexpected character after IPv6 Host",
            )
        var p = _parse_host_port_u16(val_span, close_idx + 2, n)
        return (close_idx + 1, Optional(p))

    var colon_idx = -1
    for i in range(n):
        var b = val_span[i]
        if b == UInt8(ord(":")):
            if colon_idx >= 0:
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "multiple colons in Host header",
                )
            colon_idx = i
        elif (
            b <= 0x20
            or b >= 0x7F
            or b == UInt8(ord("@"))
            or b == UInt8(ord("/"))
            or b == UInt8(ord("?"))
            or b == UInt8(ord("#"))
            or b == UInt8(ord("\\"))
            or b == UInt8(ord("["))
            or b == UInt8(ord("]"))
            or b == UInt8(ord(","))
            or b == UInt8(ord(";"))
            or b == UInt8(ord("<"))
            or b == UInt8(ord(">"))
            or b == UInt8(ord('"'))
            or (b >= 0x7B and b <= 0x7D)
            or b == UInt8(ord("^"))
            or b == UInt8(ord("`"))
        ):
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "illegal character in Host header",
            )
    if colon_idx == 0:
        raise HttpError.simple(
            HttpErrorCode.PROTOCOL_ERROR, "empty hostname in Host header"
        )
    if colon_idx > 0:
        var p = _parse_host_port_u16(val_span, colon_idx + 1, n)
        return (colon_idx, Optional(p))
    return (n, None)


def _is_forbidden_trailer_id(id: HeaderId) -> Bool:
    return (
        id == HeaderId.TRANSFER_ENCODING
        or id == HeaderId.CONTENT_LENGTH
        or id == HeaderId.HOST
        or id == HeaderId.TRAILER
        or id == HeaderId.AUTHORIZATION
        or id == HeaderId.TE
    )


# ===-----------------------------------------------------------------------===#
# H1Parser (Incremental Sans-I/O State Machine)
# ===-----------------------------------------------------------------------===#

comptime _STATE_START_LINE: UInt8 = 0
comptime _STATE_HEADERS: UInt8 = 1
comptime _STATE_BODY_NONE: UInt8 = 2
comptime _STATE_BODY_FIXED: UInt8 = 3
comptime _STATE_BODY_CHUNK_SIZE: UInt8 = 4
comptime _STATE_BODY_CHUNK_DATA: UInt8 = 5
comptime _STATE_BODY_CHUNK_CRLF: UInt8 = 6
comptime _STATE_TRAILERS: UInt8 = 7
comptime _STATE_BODY_CLOSE_DELIMITED: UInt8 = 8
comptime _STATE_DONE: UInt8 = 9


struct H1Parser(Defaultable, Deinitable, Movable):
    """Incremental Sans-I/O HTTP/1.1 request & response parser.

    Reuses internal state via `.reset(...)` with zero heap allocations.
    """

    var limits: H1Limits
    var _state: UInt8
    var _is_request: Bool
    var _response_for_head: Bool
    var _response_for_connect: Bool
    var _head: H1Head
    var _header_bytes: Int
    var _header_count: Int
    var _has_cl: Bool
    var _cl_val: Int
    var _has_te: Bool
    var _te_chunked: Bool
    var _te_error: Optional[HttpError]
    var _host_count: Int
    var _has_conn_close: Bool
    var _has_conn_keep_alive: Bool
    var _has_conn_upgrade: Bool
    var _has_upgrade_hdr: Bool
    var _body_remaining: Int
    var _trailer_count: Int
    var _pending_trailers: HeaderMap
    var _has_pending_trailers: Bool

    def __init__(out self):
        self.limits = H1Limits()
        self._state = _STATE_START_LINE
        self._is_request = True
        self._response_for_head = False
        self._response_for_connect = False
        self._head = H1Head()
        self._header_bytes = 0
        self._header_count = 0
        self._has_cl = False
        self._cl_val = 0
        self._has_te = False
        self._te_chunked = False
        self._te_error = None
        self._host_count = 0
        self._has_conn_close = False
        self._has_conn_keep_alive = False
        self._has_conn_upgrade = False
        self._has_upgrade_hdr = False
        self._body_remaining = 0
        self._trailer_count = 0
        self._pending_trailers = HeaderMap()
        self._has_pending_trailers = False

    def __init__(out self, limits: H1Limits, is_request: Bool = True):
        self = Self()
        self.limits = limits
        self._is_request = is_request

    @inline(.always)
    def reset_for_request(mut self):
        """Resets parser state to parse the next HTTP/1.1 request."""
        self._reset(
            is_request=True,
            response_for_head=False,
            response_for_connect=False,
        )

    @inline(.always)
    def reset_for_response(
        mut self,
        request_was_head: Bool = False,
        request_was_connect: Bool = False,
    ):
        """Resets parser state to parse the next HTTP/1.1 response."""
        self._reset(
            is_request=False,
            response_for_head=request_was_head,
            response_for_connect=request_was_connect,
        )

    @inline(.always)
    def _reset(
        mut self,
        *,
        is_request: Bool,
        response_for_head: Bool,
        response_for_connect: Bool,
    ):
        self._state = _STATE_START_LINE
        self._is_request = is_request
        self._response_for_head = response_for_head
        self._response_for_connect = response_for_connect
        self._head = H1Head()
        self._head.is_request = is_request
        self._header_bytes = 0
        self._header_count = 0
        self._has_cl = False
        self._cl_val = 0
        self._has_te = False
        self._te_chunked = False
        self._te_error = None
        self._host_count = 0
        self._has_conn_close = False
        self._has_conn_keep_alive = False
        self._has_conn_upgrade = False
        self._has_upgrade_hdr = False
        self._body_remaining = 0
        self._trailer_count = 0
        if self._has_pending_trailers:
            self._pending_trailers.clear()
            self._has_pending_trailers = False

    @inline(.always)
    def is_head_done(self) -> Bool:
        return self._state >= _STATE_BODY_NONE

    @inline(.always)
    def is_done(self) -> Bool:
        return self._state == _STATE_DONE

    @inline(.always)
    def finish_fixed_body_fast(mut self):
        """Marks a buffered fixed-length body already split out of the read slab as complete.
        """
        self._body_remaining = 0
        self._state = _STATE_DONE

    @inline(.always)
    def body_remaining(self) -> Optional[Int]:
        if self._state == _STATE_BODY_FIXED:
            return Optional(self._body_remaining)
        if self._state == _STATE_BODY_NONE or self._state == _STATE_DONE:
            return Optional(0)
        return None

    def _parse_start_line(
        mut self, mut buf: BytesMut, is_eof: Bool
    ) raises HttpError -> Bool:
        var sp = buf.as_span()
        var line_info = _find_line_end(
            sp,
            self.limits.strict_crlf,
            self.limits.max_request_line_bytes,
            HttpErrorCode.URI_TOO_LONG if self._is_request else HttpErrorCode.HEADER_TOO_LARGE,
            is_eof,
        )
        var line_len = line_info[0]
        var eol_len = line_info[1]
        if line_len < 0:
            return False

        var line = sp.unsafe_subspan(offset=0, length=line_len)
        if line_len == 0:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "empty HTTP start line"
            )

        if self._is_request:
            var sp1 = find_byte(line, UInt8(0x20))
            if sp1 <= 0:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_METHOD, "missing SP after method"
                )
            var sp2 = -1
            for i in range(sp1 + 1, line_len):
                if line[i] == UInt8(0x20):
                    sp2 = i
                    break
            if sp2 < 0 or sp2 == sp1 + 1:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "missing request-target or version",
                )
            var ver_span = line.unsafe_subspan(
                offset=sp2 + 1, length=line_len - sp2 - 1
            )
            var version = _parse_http_version(ver_span)

            var m_tag = Method._match_standard_tag(
                line.unsafe_subspan(offset=0, length=sp1)
            )
            var method: Method
            if m_tag != 0:
                buf.advance(sp1 + 1)
                method = Method(_tag=m_tag)
            else:
                var method_bytes = buf.split_to(sp1).freeze()
                buf.advance(1)
                method = Method.from_bytes(method_bytes^)
            var target_len = sp2 - sp1 - 1
            var target_bytes = buf.split_to(target_len).freeze()
            buf.advance(line_len - sp2 + eol_len)

            self._head.method = method^
            self._head.uri = Uri.parse(target_bytes^, allow_fragment=False)
            self._head.version = version
        else:
            # HTTP/1.x DDD[ reason]
            if line_len < 12:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_STATUS, "truncated HTTP status line"
                )
            var ver_span = line.unsafe_subspan(offset=0, length=8)
            var version = _parse_http_version(ver_span)
            if line[8] != UInt8(0x20):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_STATUS,
                    "expected SP after HTTP version",
                )
            var d0 = line[9]
            var d1 = line[10]
            var d2 = line[11]
            if not (_is_digit(d0) and _is_digit(d1) and _is_digit(d2)):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_STATUS,
                    "non-digit HTTP status code",
                )
            var code = (
                UInt16(d0 - UInt8(ord("0"))) * 100
                + UInt16(d1 - UInt8(ord("0"))) * 10
                + UInt16(d2 - UInt8(ord("0")))
            )
            var status = StatusCode.from_u16(code)
            if line_len > 12:
                if line[12] != UInt8(0x20):
                    raise HttpError.simple(
                        HttpErrorCode.INVALID_STATUS,
                        "expected SP after status code",
                    )
                if line_len > 13:
                    var reason = line.unsafe_subspan(
                        offset=13, length=line_len - 13
                    )
                    if not validate_header_value_simd(reason):
                        raise HttpError.simple(
                            HttpErrorCode.INVALID_STATUS,
                            "invalid control byte in reason phrase",
                        )
            buf.advance(line_len + eol_len)
            self._head.version = version
            self._head.status = status

        self._state = _STATE_HEADERS
        return True

    def _process_special_header(
        mut self, id: HeaderId, val_span: Span[UInt8, _]
    ) raises HttpError:
        if id == HeaderId.CONTENT_LENGTH:
            var parsed_cl = _parse_content_length_value(val_span)
            if self._has_cl and self._cl_val != parsed_cl:
                raise HttpError.simple(
                    HttpErrorCode.CONFLICTING_CONTENT_LENGTH,
                    "conflicting Content-Length headers",
                )
            self._has_cl = True
            self._cl_val = parsed_cl
            return

        if id == HeaderId.TRANSFER_ENCODING:
            self._has_te = True
            var n = len(val_span)
            if n == 0:
                if not self._te_error:
                    self._te_error = Optional(
                        HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "empty Transfer-Encoding header",
                        )
                    )
                return
            var pos = 0
            while pos <= n:
                var comma = -1
                for i in range(pos, n):
                    if val_span[i] == UInt8(ord(",")):
                        comma = i
                        break
                var seg_end = comma if comma >= 0 else n
                var bounds = _trim_ows_bounds(val_span, pos, seg_end)
                var s = bounds[0]
                var e = bounds[1]
                if s >= e:
                    if not self._te_error:
                        self._te_error = Optional(
                            HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "empty coding in Transfer-Encoding",
                            )
                        )
                    return
                var tok = val_span.unsafe_subspan(offset=s, length=e - s)
                for k in range(len(tok)):
                    if not _is_tchar_scalar(tok[k]):
                        if not self._te_error:
                            self._te_error = Optional(
                                HttpError.simple(
                                    HttpErrorCode.PROTOCOL_ERROR,
                                    "malformed token in Transfer-Encoding",
                                )
                            )
                        return
                if ascii_eq_ignore_case_simd(
                    tok, StringSpan("chunked").as_bytes()
                ):
                    if self._te_chunked:
                        # Duplicate chunked is forbidden
                        self._te_error = Optional(
                            HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "duplicate chunked Transfer-Encoding",
                            )
                        )
                        return
                    self._te_chunked = True
                else:
                    # Reject gzip, deflate, compress, x-gzip, identity, unknown
                    self._te_error = Optional(
                        HttpError.simple(
                            HttpErrorCode.UNSUPPORTED_TRANSFER_ENCODING,
                            "unsupported Transfer-Encoding coding",
                        )
                    )
                    return
                if comma < 0:
                    break
                pos = comma + 1
            return

        if id == HeaderId.HOST:
            self._host_count += 1
            if self._is_request:
                var hp = _validate_host_header(val_span)
                if self._head.uri.is_absolute():
                    var host_part = val_span.unsafe_subspan(
                        offset=0, length=hp[0]
                    )
                    var uri_host = self._head.uri.host_span()
                    if not ascii_eq_ignore_case_simd(host_part, uri_host):
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "Host header disagrees with absolute-form URI host",
                        )
                    var uri_port = self._head.uri.effective_port()
                    if case .some(hport) = hp[1]:
                        if case .some(uport) = uri_port:
                            if hport != uport:
                                raise HttpError.simple(
                                    HttpErrorCode.PROTOCOL_ERROR,
                                    (
                                        "Host header port disagrees with"
                                        " absolute-form URI port"
                                    ),
                                )
                    elif case .some(explicit_uport) = self._head.uri.port():
                        if case .some(default_uport) = (
                            Optional(
                                UInt16(443)
                            ) if self._head.uri.is_https() else (
                                Optional(
                                    UInt16(80)
                                ) if self._head.uri.is_http() else Optional[
                                    UInt16
                                ](
                                    None
                                )
                            )
                        ):
                            if explicit_uport != default_uport:
                                raise HttpError.simple(
                                    HttpErrorCode.PROTOCOL_ERROR,
                                    (
                                        "Host header omits non-default"
                                        " absolute-form URI port"
                                    ),
                                )
            return

        if id == HeaderId.CONNECTION:
            var n = len(val_span)
            var pos = 0
            while pos <= n:
                var comma = -1
                for i in range(pos, n):
                    if val_span[i] == UInt8(ord(",")):
                        comma = i
                        break
                var seg_end = comma if comma >= 0 else n
                var bounds = _trim_ows_bounds(val_span, pos, seg_end)
                var s = bounds[0]
                var e = bounds[1]
                if s < e:
                    var tok = val_span.unsafe_subspan(offset=s, length=e - s)
                    if ascii_eq_ignore_case_simd(
                        tok, StringSpan("close").as_bytes()
                    ):
                        self._has_conn_close = True
                    elif ascii_eq_ignore_case_simd(
                        tok, StringSpan("keep-alive").as_bytes()
                    ):
                        self._has_conn_keep_alive = True
                    elif ascii_eq_ignore_case_simd(
                        tok, StringSpan("upgrade").as_bytes()
                    ):
                        self._has_conn_upgrade = True
                if comma < 0:
                    break
                pos = comma + 1
            return

        if id == HeaderId.UPGRADE:
            if len(val_span) > 0:
                self._has_upgrade_hdr = True
            return

        if id == HeaderId.EXPECT and self._is_request:
            if ascii_eq_ignore_case_simd(
                val_span, StringSpan("100-continue").as_bytes()
            ):
                self._head.expect_100_continue = True
            else:
                raise HttpError.simple(
                    HttpErrorCode.EXPECTATION_FAILED,
                    "unsupported Expect header value",
                )

    def _finalize_headers(mut self) raises HttpError:
        # RFC 9112 §6.3 smuggling guard: reject CL + TE simultaneously
        if self._has_cl and self._has_te:
            raise HttpError.simple(
                HttpErrorCode.SMUGGLING_CL_TE,
                "both Content-Length and Transfer-Encoding present",
            )
        # RFC 9112 §6.1: Transfer-Encoding is forbidden in HTTP/1.0
        if self._has_te and self._head.version == Version.HTTP_1_0:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "Transfer-Encoding is not allowed in HTTP/1.0",
            )
        if case .some(ref te_err) = self._te_error:
            raise te_err.copy()

        if self._is_request:
            if (
                self._head.version == Version.HTTP_1_1
                and self.limits.require_host_in_h11
            ):
                if self._host_count == 0:
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "HTTP/1.1 request missing Host header",
                    )
                if self._host_count > 1:
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "HTTP/1.1 request has duplicate Host headers",
                    )

        # Keep-alive & Upgrade
        if self._head.version == Version.HTTP_1_1:
            self._head.keep_alive = not self._has_conn_close
        else:
            self._head.keep_alive = (
                self._has_conn_keep_alive and not self._has_conn_close
            )
        self._head.is_upgrade = self._has_conn_upgrade or self._has_upgrade_hdr

        # Body framing (RFC 9112 §6.3)
        if not self._is_request:
            if (
                self._response_for_head
                or self._head.status.must_omit_body()
                or (
                    self._response_for_connect
                    and self._head.status.is_success()
                )
            ):
                self._head.has_body = False
                self._head.is_chunked = False
                self._head.close_delimited = False
                self._head.content_length = Optional(
                    self._cl_val
                ) if self._has_cl else None
                self._state = _STATE_BODY_NONE
                return

        if self._te_chunked:
            self._head.is_chunked = True
            self._head.has_body = True
            self._head.close_delimited = False
            self._head.content_length = None
            self._state = _STATE_BODY_CHUNK_SIZE
        elif self._has_cl:
            self._head.is_chunked = False
            self._head.content_length = Optional(self._cl_val)
            self._head.close_delimited = False
            if self._cl_val == 0:
                self._head.has_body = False
                self._state = _STATE_BODY_NONE
            else:
                self._head.has_body = True
                self._body_remaining = self._cl_val
                self._state = _STATE_BODY_FIXED
        elif self._is_request:
            self._head.has_body = False
            self._head.is_chunked = False
            self._head.close_delimited = False
            self._head.content_length = None
            self._state = _STATE_BODY_NONE
        else:
            # Response without CL or TE: close-delimited until EOF
            self._head.has_body = True
            self._head.is_chunked = False
            self._head.close_delimited = True
            self._head.keep_alive = False
            self._head.content_length = None
            self._state = _STATE_BODY_CLOSE_DELIMITED

    def _parse_head_batch(
        mut self,
        mut buf: BytesMut,
        head_len: Int,
        mut out_headers: HeaderMap,
    ) raises HttpError:
        """Fast-path complete-head parse using `BytesMut.split_to_batch` (1 atomic RMW).

        Reserves a batched slice budget on the slab block once, validates every
        line/header identically to the incremental path, and carves URI/method/
        header `Bytes` slices with zero per-slice atomic refcount increments.
        """
        comptime _DEFAULT_BATCH_SLICES: Int = 32
        var batch = buf.split_to_batch(head_len, _DEFAULT_BATCH_SLICES)
        var base = batch.unsafe_ptr()

        # 1. Start-line
        var rem0 = Span[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=base, length=head_len
        )
        var start_info = _find_line_end(
            rem0,
            True,
            self.limits.max_request_line_bytes,
            HttpErrorCode.URI_TOO_LONG if self._is_request else HttpErrorCode.HEADER_TOO_LARGE,
            True,
        )
        var start_len = start_info[0]
        var start_eol = start_info[1]
        if start_len <= 0:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "empty HTTP start line"
            )
        var start_line = rem0.unsafe_subspan(offset=0, length=start_len)
        if self._is_request:
            var sp1 = find_byte(start_line, UInt8(0x20))
            if sp1 <= 0:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_METHOD, "missing SP after method"
                )
            var sp2 = -1
            for i in range(sp1 + 1, start_len):
                if start_line[i] == UInt8(0x20):
                    sp2 = i
                    break
            if sp2 < 0 or sp2 == sp1 + 1:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "missing request-target or version",
                )
            var ver_span = start_line.unsafe_subspan(
                offset=sp2 + 1, length=start_len - sp2 - 1
            )
            var version = _parse_http_version(ver_span)
            var m_tag = Method._match_standard_tag(
                start_line.unsafe_subspan(offset=0, length=sp1)
            )
            var method: Method
            if m_tag != 0:
                method = Method(_tag=m_tag)
            else:
                method = Method.from_bytes(batch.slice(0, sp1))
            var target_bytes = batch.slice(sp1 + 1, sp2)
            self._head.method = method^
            self._head.uri = Uri.parse(target_bytes^, allow_fragment=False)
            self._head.version = version
        else:
            if start_len < 12:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_STATUS, "truncated HTTP status line"
                )
            var ver_span = start_line.unsafe_subspan(offset=0, length=8)
            var version = _parse_http_version(ver_span)
            if start_line[8] != UInt8(0x20):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_STATUS,
                    "expected SP after HTTP version",
                )
            var d0 = start_line[9]
            var d1 = start_line[10]
            var d2 = start_line[11]
            if not (_is_digit(d0) and _is_digit(d1) and _is_digit(d2)):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_STATUS,
                    "non-digit HTTP status code",
                )
            var code = (
                UInt16(d0 - UInt8(ord("0"))) * 100
                + UInt16(d1 - UInt8(ord("0"))) * 10
                + UInt16(d2 - UInt8(ord("0")))
            )
            var status = StatusCode.from_u16(code)
            if start_len > 12:
                if start_line[12] != UInt8(0x20):
                    raise HttpError.simple(
                        HttpErrorCode.INVALID_STATUS,
                        "expected SP after status code",
                    )
                if start_len > 13:
                    var reason = start_line.unsafe_subspan(
                        offset=13, length=start_len - 13
                    )
                    if not validate_header_value_simd(reason):
                        raise HttpError.simple(
                            HttpErrorCode.INVALID_STATUS,
                            "invalid control byte in reason phrase",
                        )
            self._head.version = version
            self._head.status = status

        var pos = start_len + start_eol
        self._state = _STATE_HEADERS

        # 2. Headers
        while pos < head_len:
            var rem = Span[UInt8, ImmUnsafeUntrackedOrigin](
                unsafe_ptr=base.unsafe_offset(pos), length=head_len - pos
            )
            var rem_hdr_budget = (
                self.limits.max_header_bytes - self._header_bytes
            )
            if rem_hdr_budget < 0:
                rem_hdr_budget = 0
            var line_info = _find_line_end(
                rem,
                True,
                rem_hdr_budget,
                HttpErrorCode.HEADER_TOO_LARGE,
                True,
            )
            var line_len = line_info[0]
            var eol_len = line_info[1]
            self._header_bytes += line_len + eol_len
            if self._header_bytes > self.limits.max_header_bytes:
                raise HttpError.simple(
                    HttpErrorCode.HEADER_TOO_LARGE,
                    "total header bytes exceed limit",
                )
            if line_len == 0:
                self._finalize_headers()
                _ = batch^
                return

            if self._header_count + 1 > self.limits.max_header_count:
                raise HttpError.simple(
                    HttpErrorCode.TOO_MANY_HEADERS,
                    "header count exceeds limit",
                )

            var line = rem.unsafe_subspan(offset=0, length=line_len)
            if _is_ows(line[0]):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_NAME,
                    "obsolete header line folding (obs-fold) rejected",
                )

            var name_scan = scan_header_name_end(line)
            var colon_idx = name_scan[0]
            var name_ok = name_scan[1]
            if colon_idx <= 0 or not name_ok:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_NAME,
                    "invalid header name or space before colon",
                )

            var bounds = _trim_ows_bounds(line, colon_idx + 1, line_len)
            var val_start = bounds[0]
            var val_end = bounds[1]
            var val_span = line.unsafe_subspan(
                offset=val_start, length=val_end - val_start
            )
            if not validate_header_value_simd(val_span):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "invalid control character in header value",
                )

            var name_span = line.unsafe_subspan(offset=0, length=colon_idx)
            var id = HeaderId.from_span(name_span)
            self._process_special_header(id, val_span)
            self._header_count += 1

            if id != HeaderId.CUSTOM:
                var val_bytes = batch.slice(pos + val_start, pos + val_end)
                out_headers.append_validated(id, Bytes(), val_bytes^)
            else:
                var name_bytes = batch.slice(pos, pos + colon_idx)
                var val_bytes = batch.slice(pos + val_start, pos + val_end)
                out_headers.append_validated(
                    HeaderId.CUSTOM, name_bytes^, val_bytes^
                )
            pos += line_len + eol_len

        _ = batch^
        raise HttpError.simple(
            HttpErrorCode.INCOMPLETE, "unexpected end of HTTP header block"
        )

    def _parse_head_into_self(
        mut self,
        mut buf: BytesMut,
        mut out_headers: HeaderMap,
        is_eof: Bool = False,
    ) raises HttpError -> Bool:
        if self._state >= _STATE_BODY_NONE:
            return True

        if self._state == _STATE_START_LINE:
            if len(buf) == 0:
                return False
            if self.limits.strict_crlf and len(buf) >= 4:
                var head_end = find_crlf_crlf(buf.as_span())
                if head_end >= 0:
                    self._parse_head_batch(buf, head_end + 4, out_headers)
                    return True
            if not self._parse_start_line(buf, is_eof):
                return False

        while self._state == _STATE_HEADERS:
            var sp = buf.as_span()
            var rem_hdr_budget = (
                self.limits.max_header_bytes - self._header_bytes
            )
            if rem_hdr_budget < 0:
                rem_hdr_budget = 0
            var line_info = _find_line_end(
                sp,
                self.limits.strict_crlf,
                rem_hdr_budget,
                HttpErrorCode.HEADER_TOO_LARGE,
                is_eof,
            )
            var line_len = line_info[0]
            var eol_len = line_info[1]
            if line_len < 0:
                return False

            self._header_bytes += line_len + eol_len
            if self._header_bytes > self.limits.max_header_bytes:
                raise HttpError.simple(
                    HttpErrorCode.HEADER_TOO_LARGE,
                    "total header bytes exceed limit",
                )

            if line_len == 0:
                buf.advance(eol_len)
                self._finalize_headers()
                return True

            if self._header_count + 1 > self.limits.max_header_count:
                raise HttpError.simple(
                    HttpErrorCode.TOO_MANY_HEADERS,
                    "header count exceeds limit",
                )

            var line = sp.unsafe_subspan(offset=0, length=line_len)
            if _is_ows(line[0]):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_NAME,
                    "obsolete header line folding (obs-fold) rejected",
                )

            var name_scan = scan_header_name_end(line)
            var colon_idx = name_scan[0]
            var name_ok = name_scan[1]
            if colon_idx <= 0 or not name_ok:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_NAME,
                    "invalid header name or space before colon",
                )

            var bounds = _trim_ows_bounds(line, colon_idx + 1, line_len)
            var val_start = bounds[0]
            var val_end = bounds[1]
            var val_span = line.unsafe_subspan(
                offset=val_start, length=val_end - val_start
            )
            if not validate_header_value_simd(val_span):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_HEADER_VALUE,
                    "invalid control character in header value",
                )

            var name_span = line.unsafe_subspan(offset=0, length=colon_idx)
            var id = HeaderId.from_span(name_span)
            self._process_special_header(id, val_span)
            self._header_count += 1

            if id != HeaderId.CUSTOM:
                buf.advance(val_start)
                var val_bytes = buf.split_to(val_end - val_start).freeze()
                buf.advance(line_len - val_end + eol_len)
                out_headers.append_validated(id, Bytes(), val_bytes^)
            else:
                var name_bytes = buf.split_to(colon_idx).freeze()
                buf.advance(val_start - colon_idx)
                var val_bytes = buf.split_to(val_end - val_start).freeze()
                buf.advance(line_len - val_end + eol_len)
                out_headers.append_validated(
                    HeaderId.CUSTOM, name_bytes^, val_bytes^
                )

        return False

    @inline(.always)
    def parse_head(
        mut self,
        mut buf: BytesMut,
        mut out_headers: HeaderMap,
        is_eof: Bool = False,
    ) raises HttpError -> Optional[H1Head]:
        """Incrementally parses start-line + headers from `buf` into `out_headers`.

        Returns `None` when more bytes are needed (`buf` retains unconsumed
        partial data). On clean EOF before any bytes of a new message arrive,
        returns `None` (caller checks `is_eof and len(buf) == 0`).
        """
        if self._parse_head_into_self(buf, out_headers, is_eof=is_eof):
            return Optional(self._head.copy())
        return None

    @inline(.always)
    def parse_head(
        mut self,
        mut slab: ConnReadSlab,
        mut out_headers: HeaderMap,
        is_eof: Bool = False,
    ) raises HttpError -> Optional[H1Head]:
        return self.parse_head(slab.buf, out_headers, is_eof=is_eof)

    def _parse_chunk_size_line(
        mut self, mut buf: BytesMut, is_eof: Bool
    ) raises HttpError -> Bool:
        var sp = buf.as_span()
        var max_chunk_line = 32 + self.limits.max_chunk_ext_bytes
        var line_info = _find_line_end(
            sp,
            self.limits.strict_crlf,
            max_chunk_line,
            HttpErrorCode.PROTOCOL_ERROR,
            is_eof,
        )
        var line_len = line_info[0]
        var eol_len = line_info[1]
        if line_len < 0:
            return False

        var line = sp.unsafe_subspan(offset=0, length=line_len)
        if line_len == 0:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "empty chunk-size line"
            )

        var semi = find_byte(line, UInt8(ord(";")))
        var size_end = semi if semi >= 0 else line_len
        if semi >= 0:
            var ext_len = line_len - semi
            if ext_len > self.limits.max_chunk_ext_bytes:
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "chunk extension exceeds limit",
                )
            var ext_span = line.unsafe_subspan(
                offset=semi + 1, length=line_len - semi - 1
            )
            if not validate_header_value_simd(ext_span):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "invalid byte in chunk extension",
                )
            # Trim BWS before ';'
            while size_end > 0 and _is_ows(line[size_end - 1]):
                size_end -= 1

        if size_end == 0:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "missing hex digits in chunk size"
            )

        var chunk_size: UInt64 = 0
        var max_sz = UInt64(self.limits.max_chunk_size)
        for i in range(size_end):
            var d = _hex_digit_val(line[i])
            if d < 0:
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "invalid hex digit in chunk size",
                )
            if chunk_size > (max_sz - UInt64(d)) // UInt64(16):
                raise HttpError.simple(
                    HttpErrorCode.BODY_TOO_LARGE,
                    "chunk size exceeds max_chunk_size",
                )
            chunk_size = chunk_size * UInt64(16) + UInt64(d)

        buf.advance(line_len + eol_len)
        if chunk_size == 0:
            self._state = _STATE_TRAILERS
        else:
            self._body_remaining = Int(chunk_size)
            self._state = _STATE_BODY_CHUNK_DATA
        return True

    def step_body(
        mut self,
        mut buf: BytesMut,
        is_eof: Bool,
        mut out_event: Optional[BodyEvent],
    ) raises HttpError -> Int32:
        """Advances incremental body decoding by one step without extra allocations.

        Returns `H1_STEP_EVENT` (populating `out_event`), `H1_STEP_NEED_MORE`, or
        `H1_STEP_EOF`.
        """
        out_event = None
        while True:
            if self._state == _STATE_BODY_NONE or self._state == _STATE_DONE:
                self._state = _STATE_DONE
                return H1_STEP_EOF

            if self._state == _STATE_BODY_FIXED:
                if self._body_remaining == 0:
                    self._state = _STATE_DONE
                    return H1_STEP_EOF
                var avail = len(buf)
                if avail == 0:
                    if is_eof:
                        raise HttpError.simple(
                            HttpErrorCode.CONNECTION_CLOSED,
                            "unexpected EOF in fixed-length body",
                        )
                    return H1_STEP_NEED_MORE
                var take = (
                    avail if avail
                    < self._body_remaining else self._body_remaining
                )
                var chunk = buf.split_to(take).freeze()
                self._body_remaining -= take
                if self._body_remaining == 0:
                    self._state = _STATE_DONE
                out_event = Optional(BodyEvent.data(chunk^))
                return H1_STEP_EVENT

            if self._state == _STATE_BODY_CLOSE_DELIMITED:
                if len(buf) > 0:
                    var chunk = buf.split().freeze()
                    out_event = Optional(BodyEvent.data(chunk^))
                    return H1_STEP_EVENT
                if is_eof:
                    self._state = _STATE_DONE
                    return H1_STEP_EOF
                return H1_STEP_NEED_MORE

            if self._state == _STATE_BODY_CHUNK_SIZE:
                if not self._parse_chunk_size_line(buf, is_eof):
                    return H1_STEP_NEED_MORE
                continue

            if self._state == _STATE_BODY_CHUNK_DATA:
                var avail = len(buf)
                if avail == 0:
                    if is_eof:
                        raise HttpError.simple(
                            HttpErrorCode.CONNECTION_CLOSED,
                            "unexpected EOF in chunk payload",
                        )
                    return H1_STEP_NEED_MORE
                var take = (
                    avail if avail
                    < self._body_remaining else self._body_remaining
                )
                var chunk = buf.split_to(take).freeze()
                self._body_remaining -= take
                if self._body_remaining == 0:
                    self._state = _STATE_BODY_CHUNK_CRLF
                out_event = Optional(BodyEvent.data(chunk^))
                return H1_STEP_EVENT

            if self._state == _STATE_BODY_CHUNK_CRLF:
                var avail = len(buf)
                if self.limits.strict_crlf:
                    if avail < 2:
                        if is_eof:
                            raise HttpError.simple(
                                HttpErrorCode.CONNECTION_CLOSED,
                                "unexpected EOF expecting chunk CRLF",
                            )
                        return H1_STEP_NEED_MORE
                    if buf[0] != UInt8(13) or buf[1] != UInt8(10):
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "missing CRLF after chunk payload",
                        )
                    buf.advance(2)
                else:
                    if avail < 1:
                        if is_eof:
                            raise HttpError.simple(
                                HttpErrorCode.CONNECTION_CLOSED,
                                "unexpected EOF expecting chunk LF",
                            )
                        return H1_STEP_NEED_MORE
                    if buf[0] == UInt8(13):
                        if avail < 2:
                            if is_eof:
                                raise HttpError.simple(
                                    HttpErrorCode.CONNECTION_CLOSED,
                                    "unexpected EOF expecting chunk LF",
                                )
                            return H1_STEP_NEED_MORE
                        if buf[1] != UInt8(10):
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "bare CR after chunk payload",
                            )
                        buf.advance(2)
                    elif buf[0] == UInt8(10):
                        buf.advance(1)
                    else:
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "missing newline after chunk payload",
                        )
                self._state = _STATE_BODY_CHUNK_SIZE
                continue

            if self._state == _STATE_TRAILERS:
                while True:
                    var sp = buf.as_span()
                    var rem_hdr_budget = (
                        self.limits.max_header_bytes - self._header_bytes
                    )
                    if rem_hdr_budget < 0:
                        rem_hdr_budget = 0
                    var line_info = _find_line_end(
                        sp,
                        self.limits.strict_crlf,
                        rem_hdr_budget,
                        HttpErrorCode.HEADER_TOO_LARGE,
                        is_eof,
                    )
                    var line_len = line_info[0]
                    var eol_len = line_info[1]
                    if line_len < 0:
                        return H1_STEP_NEED_MORE

                    self._header_bytes += line_len + eol_len
                    if self._header_bytes > self.limits.max_header_bytes:
                        raise HttpError.simple(
                            HttpErrorCode.HEADER_TOO_LARGE,
                            "trailer bytes exceed limit",
                        )

                    if line_len == 0:
                        buf.advance(eol_len)
                        self._state = _STATE_DONE
                        if self._has_pending_trailers:
                            var tr = self._pending_trailers^
                            self._pending_trailers = HeaderMap()
                            self._has_pending_trailers = False
                            out_event = Optional(BodyEvent.trailers(tr^))
                            return H1_STEP_EVENT
                        return H1_STEP_EOF

                    if self._trailer_count + 1 > self.limits.max_header_count:
                        raise HttpError.simple(
                            HttpErrorCode.TOO_MANY_HEADERS,
                            "trailer header count exceeds limit",
                        )

                    var line = sp.unsafe_subspan(offset=0, length=line_len)
                    if _is_ows(line[0]):
                        raise HttpError.simple(
                            HttpErrorCode.INVALID_HEADER_NAME,
                            "obs-fold in trailers rejected",
                        )
                    var name_scan = scan_header_name_end(line)
                    var colon_idx = name_scan[0]
                    var name_ok = name_scan[1]
                    if colon_idx <= 0 or not name_ok:
                        raise HttpError.simple(
                            HttpErrorCode.INVALID_HEADER_NAME,
                            "invalid trailer header name",
                        )
                    var bounds = _trim_ows_bounds(line, colon_idx + 1, line_len)
                    var val_start = bounds[0]
                    var val_end = bounds[1]
                    var val_span = line.unsafe_subspan(
                        offset=val_start, length=val_end - val_start
                    )
                    if not validate_header_value_simd(val_span):
                        raise HttpError.simple(
                            HttpErrorCode.INVALID_HEADER_VALUE,
                            "invalid control character in trailer value",
                        )
                    var name_span = line.unsafe_subspan(
                        offset=0, length=colon_idx
                    )
                    var id = HeaderId.from_span(name_span)
                    if _is_forbidden_trailer_id(id):
                        raise HttpError.simple(
                            HttpErrorCode.PROTOCOL_ERROR,
                            "forbidden field in HTTP/1.1 trailers",
                        )
                    self._has_pending_trailers = True
                    if id != HeaderId.CUSTOM:
                        buf.advance(val_start)
                        var vb = buf.split_to(val_end - val_start).freeze()
                        buf.advance(line_len - val_end + eol_len)
                        self._pending_trailers.append_validated(
                            id, Bytes(), vb^
                        )
                    else:
                        var nb = buf.split_to(colon_idx).freeze()
                        buf.advance(val_start - colon_idx)
                        var vb = buf.split_to(val_end - val_start).freeze()
                        buf.advance(line_len - val_end + eol_len)
                        self._pending_trailers.append_validated(
                            HeaderId.CUSTOM, nb^, vb^
                        )
                    self._trailer_count += 1

    @inline(.always)
    def step_body(
        mut self,
        mut slab: ConnReadSlab,
        is_eof: Bool,
        mut out_event: Optional[BodyEvent],
    ) raises HttpError -> Int32:
        return self.step_body(slab.buf, is_eof, out_event)


# ===-----------------------------------------------------------------------===#
# H1Encoder (Zero-Alloc Serializer into BytesMut + BufChain / ConnWriteBuf)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _write_uint(mut dst: BytesMut, val: Int):
    if val == 0:
        dst.push(UInt8(ord("0")))
        return
    var digits = Array[UInt8, 24](fill=UInt8(0))
    var v = val
    var idx = 0
    while v > 0:
        digits[idx] = UInt8(ord("0")) + UInt8(v % 10)
        v //= 10
        idx += 1
    dst.reserve(idx)
    while idx > 0:
        idx -= 1
        dst.push(digits[idx])


@inline(.always)
def _write_hex(mut dst: BytesMut, val: Int):
    if val == 0:
        dst.push(UInt8(ord("0")))
        return
    comptime HEX = "0123456789abcdef"
    var hb = HEX.as_bytes()
    var digits = Array[UInt8, 20](fill=UInt8(0))
    var v = UInt(val)
    var idx = 0
    while v > 0:
        digits[idx] = hb[Int(v & 0xF)]
        v >>= 4
        idx += 1
    dst.reserve(idx)
    while idx > 0:
        idx -= 1
        dst.push(digits[idx])


@inline(.always)
def _write_status_u16(mut dst: BytesMut, code: UInt16):
    dst.reserve(3)
    dst.push(UInt8(ord("0")) + UInt8(code // 100))
    dst.push(UInt8(ord("0")) + UInt8((code // 10) % 10))
    dst.push(UInt8(ord("0")) + UInt8(code % 10))


struct H1Encoder:
    """Zero-allocation HTTP/1.1 wire serializer targeting `BytesMut` + `BufChain`.
    """

    @staticmethod
    def encode_headers_into(mut scratch: BytesMut, headers: HeaderMap):
        var n = len(headers)
        for i in range(n):
            ref entry = headers[i]
            scratch.extend(entry.name_span())
            scratch.extend(": ")
            scratch.extend(entry.value_span())
            scratch.extend("\r\n")

    @staticmethod
    def encode_request_head(
        mut scratch: BytesMut,
        req: Request,
        auto_framing: Bool = True,
    ):
        scratch.reserve(256)
        scratch.extend(req.method.as_span())
        scratch.push(UInt8(0x20))
        if req.method.is_connect():
            scratch.extend(req.uri.raw_span())
        elif req.uri.is_origin() or req.uri.is_asterisk():
            scratch.extend(req.uri.raw_span())
        else:
            # Origin-form path[?query] unless proxy absolute-form desired
            scratch.extend(req.uri.path_and_query())
        scratch.push(UInt8(0x20))
        scratch.extend(req.version.as_static_string())
        scratch.extend("\r\n")

        if not req.headers.contains(HeaderId.HOST):
            var auth = req.uri.authority()
            if len(auth) > 0:
                scratch.extend("host: ")
                scratch.extend(auth)
                scratch.extend("\r\n")

        Self.encode_headers_into(scratch, req.headers)

        if auto_framing:
            var has_cl = req.headers.contains(HeaderId.CONTENT_LENGTH)
            var has_te = req.headers.contains(HeaderId.TRANSFER_ENCODING)
            if not has_cl and not has_te:
                if case .some(known) = req.body.known_len():
                    if known > 0 or req.method.may_have_body():
                        scratch.extend("content-length: ")
                        _write_uint(scratch, known)
                        scratch.extend("\r\n")
                elif req.body.is_stream():
                    scratch.extend("transfer-encoding: chunked\r\n")

        scratch.extend("\r\n")

    @staticmethod
    @inline(.always)
    def encode_response_head(
        mut scratch: BytesMut,
        resp: Response,
        is_head_request: Bool = False,
        force_close: Bool = False,
        auto_framing: Bool = True,
    ):
        Self._encode_response_head_impl(
            scratch,
            resp,
            is_head_request,
            Span[UInt8, ImmStaticOrigin](),
            force_close,
            auto_framing,
        )

    @staticmethod
    @inline(.always)
    def encode_response_head(
        mut scratch: BytesMut,
        resp: Response,
        *,
        date_value: Optional[Span[UInt8, _]],
        is_head_request: Bool = False,
        force_close: Bool = False,
        auto_framing: Bool = True,
    ):
        if case .some(dv) = date_value:
            Self._encode_response_head_impl(
                scratch, resp, is_head_request, dv, force_close, auto_framing
            )
        else:
            Self._encode_response_head_impl(
                scratch,
                resp,
                is_head_request,
                Span[UInt8, ImmStaticOrigin](),
                force_close,
                auto_framing,
            )

    @staticmethod
    def _encode_response_head_impl(
        mut scratch: BytesMut,
        resp: Response,
        is_head_request: Bool,
        date_value: Span[UInt8, _],
        force_close: Bool,
        auto_framing: Bool,
    ):
        scratch.reserve(256)
        scratch.extend(resp.version.as_static_string())
        scratch.push(UInt8(0x20))
        _write_status_u16(scratch, resp.status.as_u16())
        scratch.push(UInt8(0x20))
        var phrase = resp.status.reason_phrase()
        if phrase.byte_length() > 0:
            scratch.extend(phrase)
        scratch.extend("\r\n")

        # Single-pass header encoding + presence tracking (zero extra HeaderMap scans)
        var has_date = False
        var has_conn = False
        var has_cl = False
        var has_te = False
        var n_hdrs = len(resp.headers)
        for i in range(n_hdrs):
            ref entry = resp.headers[i]
            var eid = entry.id
            if eid == HeaderId.DATE:
                has_date = True
            elif eid == HeaderId.CONNECTION:
                has_conn = True
            elif eid == HeaderId.CONTENT_LENGTH:
                has_cl = True
            elif eid == HeaderId.TRANSFER_ENCODING:
                has_te = True
            scratch.extend(entry.name_span())
            scratch.extend(": ")
            scratch.extend(entry.value.as_span())
            scratch.extend("\r\n")

        if len(date_value) > 0 and not has_date:
            scratch.extend("date: ")
            scratch.extend(date_value)
            scratch.extend("\r\n")

        if force_close and not has_conn:
            scratch.extend("connection: close\r\n")

        if auto_framing and not resp.status.must_omit_body():
            if not has_cl and not has_te:
                if case .some(known) = resp.body.known_len():
                    scratch.extend("content-length: ")
                    _write_uint(scratch, known)
                    scratch.extend("\r\n")
                elif (
                    resp.body.is_stream()
                    and not is_head_request
                    and resp.version != Version.HTTP_1_0
                ):
                    scratch.extend("transfer-encoding: chunked\r\n")

        scratch.extend("\r\n")

    @staticmethod
    def encode_request(mut wbuf: ConnWriteBuf, req: Request):
        Self.encode_request_head(wbuf.scratch, req, auto_framing=True)
        wbuf.finish_scratch_into_chain()
        var b_opt = req.body.as_bytes()
        if b_opt:
            var b = b_opt.unsafe_take()
            if len(b) > 0:
                wbuf.push_bytes(b^)

    @staticmethod
    @inline(.always)
    def encode_response(
        mut wbuf: ConnWriteBuf,
        resp: Response,
        is_head_request: Bool = False,
        force_close: Bool = False,
    ):
        Self.encode_response_head(
            wbuf.scratch,
            resp,
            is_head_request=is_head_request,
            force_close=force_close,
            auto_framing=True,
        )
        wbuf.finish_scratch_into_chain()
        if not is_head_request and not resp.status.must_omit_body():
            var b_opt = resp.body.as_bytes()
            if b_opt:
                var b = b_opt.unsafe_take()
                if len(b) > 0:
                    wbuf.push_bytes(b^)

    @staticmethod
    def encode_response(
        mut wbuf: ConnWriteBuf,
        resp: Response,
        *,
        date_value: Optional[Span[UInt8, _]],
        is_head_request: Bool = False,
        force_close: Bool = False,
    ):
        Self.encode_response_head(
            wbuf.scratch,
            resp,
            date_value=date_value,
            is_head_request=is_head_request,
            force_close=force_close,
            auto_framing=True,
        )
        wbuf.finish_scratch_into_chain()
        if not is_head_request and not resp.status.must_omit_body():
            var b_opt = resp.body.as_bytes()
            if b_opt:
                var b = b_opt.unsafe_take()
                if len(b) > 0:
                    wbuf.push_bytes(b^)

    @staticmethod
    def encode_chunk(mut wbuf: ConnWriteBuf, var data: Bytes):
        if len(data) == 0:
            return
        wbuf.prepare_scratch(24)
        _write_hex(wbuf.scratch, len(data))
        wbuf.scratch.extend("\r\n")
        wbuf.finish_scratch_into_chain()
        wbuf.push_bytes(data^)
        wbuf.prepare_scratch(2)
        wbuf.scratch.extend("\r\n")
        wbuf.finish_scratch_into_chain()

    @staticmethod
    def encode_chunk_span(mut wbuf: ConnWriteBuf, data: Span[UInt8, _]):
        if len(data) == 0:
            return
        wbuf.prepare_scratch(24 + len(data) + 2)
        _write_hex(wbuf.scratch, len(data))
        wbuf.scratch.extend("\r\n")
        wbuf.scratch.extend(data)
        wbuf.scratch.extend("\r\n")
        wbuf.finish_scratch_into_chain()

    @staticmethod
    def encode_chunk_end(
        mut wbuf: ConnWriteBuf, trailers: Optional[HeaderMap] = None
    ):
        wbuf.prepare_scratch(64)
        wbuf.scratch.extend("0\r\n")
        if case .some(ref tr) = trailers:
            Self.encode_headers_into(wbuf.scratch, tr)
        wbuf.scratch.extend("\r\n")
        wbuf.finish_scratch_into_chain()

    @staticmethod
    def encode_100_continue(mut wbuf: ConnWriteBuf):
        wbuf.push_bytes(Bytes.from_static("HTTP/1.1 100 Continue\r\n\r\n"))
