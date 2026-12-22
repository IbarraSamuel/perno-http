"""Zero-copy `Bytes`-backed HTTP `Uri` parser, validator, and RFC 3986 resolver."""

from std.collections import Span

from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_http.error import HttpError, HttpErrorCode


comptime _FORM_ORIGIN: UInt8 = 0
comptime _FORM_ABSOLUTE: UInt8 = 1
comptime _FORM_AUTHORITY: UInt8 = 2
comptime _FORM_ASTERISK: UInt8 = 3


@fieldwise_init
struct _ByteRange(
    Defaultable, Equatable, Send, TrivialRegisterPassable, Writable
):
    var start: Int32
    var length: Int32

    @inline(.always)
    def __init__(out self):
        self.start = 0
        self.length = 0

    @inline(.always)
    def is_empty(self) -> Bool:
        return self.length == 0

    @inline(.always)
    def slice_from(self, raw: Bytes) -> Bytes:
        if self.length <= 0:
            return Bytes()
        var s = Int(self.start)
        return raw.slice(s, s + Int(self.length))

    @inline(.always)
    def span_from[
        origin: Origin
    ](self, ref[origin] raw: Bytes) -> Span[UInt8, ImmOrigin(origin)]:
        if self.length <= 0:
            return Span[UInt8, ImmOrigin(origin)]()
        var s = Int(self.start)
        var n = Int(self.length)
        return (
            raw.as_span()
            .unsafe_subspan(offset=s, length=n)
            .unsafe_origin_cast[ImmOrigin(origin)]()
        )


@inline(.always)
def _is_hex(b: UInt8) -> Bool:
    return (
        (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
        or (b >= UInt8(ord("a")) and b <= UInt8(ord("f")))
        or (b >= UInt8(ord("A")) and b <= UInt8(ord("F")))
    )


@inline(.always)
def _is_alpha(b: UInt8) -> Bool:
    return (b >= UInt8(ord("a")) and b <= UInt8(ord("z"))) or (
        b >= UInt8(ord("A")) and b <= UInt8(ord("Z"))
    )


@inline(.always)
def _is_scheme_char(b: UInt8) -> Bool:
    return (
        _is_alpha(b)
        or (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
        or b == UInt8(ord("+"))
        or b == UInt8(ord("-"))
        or b == UInt8(ord("."))
    )


@inline(.always)
def _ascii_lower(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


@inline(.always)
def _is_forbidden_uri_byte(b: UInt8) -> Bool:
    """Rejects CTLs, SP, non-ASCII, and RFC 3986 unsafe bytes `< > \" { } | \\ ^ ``.
    """
    if b <= 0x20 or b >= 0x7F:
        return True
    if b >= 0x7B and b <= 0x7D:  # '{', '|', '}'
        return True
    return (
        b == UInt8(ord("<"))
        or b == UInt8(ord(">"))
        or b == UInt8(ord('"'))
        or b == UInt8(ord("\\"))
        or b == UInt8(ord("^"))
        or b == UInt8(ord("`"))
    )


def _validate_uri_bytes(
    span: Span[UInt8, _], allow_fragment: Bool
) raises HttpError -> Int:
    """Validates URI bytes against CTLs, spaces, forbidden chars, `#` fragments, and bad `%` escapes.

    Returns the effective length (truncated at `#` when `allow_fragment=True`).
    """
    var n = len(span)
    if n == 0:
        raise HttpError.simple(HttpErrorCode.INVALID_URI, "empty URI")
    var eff_len = n
    var i = 0
    while i < n:
        var b = span[i]
        if _is_forbidden_uri_byte(b):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "illegal byte in URI"
            )
        if b == UInt8(ord("#")):
            if not allow_fragment:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "fragment '#' not allowed in HTTP wire target",
                )
            eff_len = i
            break
        if b == UInt8(ord("%")):
            if (
                i + 2 >= n
                or not _is_hex(span[i + 1])
                or not _is_hex(span[i + 2])
            ):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI, "invalid percent-encoding in URI"
                )
            i += 3
            continue
        i += 1
    if eff_len == 0:
        raise HttpError.simple(HttpErrorCode.INVALID_URI, "empty URI")
    return eff_len


def _validate_origin_uri_single_pass(
    span: Span[UInt8, _], allow_fragment: Bool
) raises HttpError -> Tuple[Int, Int]:
    """Single-pass validation + `?` discovery for origin-form URIs (`/path?query`).

    Returns `(eff_len, q_idx)` where `q_idx == -1` if no `?` was present.
    """
    var n = len(span)
    var eff_len = n
    var q_idx = -1
    var i = 1  # span[0] is already known to be '/'
    while i < n:
        var b = span[i]
        if _is_forbidden_uri_byte(b):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "illegal byte in URI"
            )
        if b == UInt8(ord("?")):
            if q_idx < 0:
                q_idx = i
            i += 1
            continue
        if b == UInt8(ord("#")):
            if not allow_fragment:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "fragment '#' not allowed in HTTP wire target",
                )
            eff_len = i
            break
        if b == UInt8(ord("%")):
            if (
                i + 2 >= n
                or not _is_hex(span[i + 1])
                or not _is_hex(span[i + 2])
            ):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI, "invalid percent-encoding in URI"
                )
            i += 3
            continue
        i += 1
    return (eff_len, q_idx)


def _parse_port_digits(
    span: Span[UInt8, _], start: Int, end: Int
) raises HttpError -> UInt16:
    if start >= end:
        raise HttpError.simple(HttpErrorCode.INVALID_URI, "empty URI port")
    if end - start > 5:
        raise HttpError.simple(HttpErrorCode.INVALID_URI, "URI port overflow")
    var val: Int = 0
    for i in range(start, end):
        var b = span[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "non-digit in URI port"
            )
        val = val * 10 + Int(b - UInt8(ord("0")))
    if val <= 0 or val > 65535:
        raise HttpError.simple(
            HttpErrorCode.INVALID_URI, "URI port out of range 1..=65535"
        )
    return UInt16(val)


def _parse_host_port(
    span: Span[UInt8, _], start: Int, end: Int
) raises HttpError -> Tuple[_ByteRange, _ByteRange, Optional[UInt16]]:
    if start >= end:
        raise HttpError.simple(HttpErrorCode.INVALID_URI, "empty URI host")
    if span[start] == UInt8(ord("[")):
        var close_idx = -1
        for i in range(start + 1, end):
            if span[i] == UInt8(ord("]")):
                close_idx = i
                break
        if close_idx <= start + 1:
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "malformed IPv6 host in URI"
            )
        var host_range = _ByteRange(Int32(start), Int32(close_idx - start + 1))
        if close_idx + 1 == end:
            return (host_range, _ByteRange(), None)
        if span[close_idx + 1] != UInt8(ord(":")):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI,
                "unexpected character after IPv6 host",
            )
        var p = _parse_port_digits(span, close_idx + 2, end)
        var port_range = _ByteRange(
            Int32(close_idx + 2), Int32(end - (close_idx + 2))
        )
        return (host_range, port_range, Optional(p))

    var colon_idx = -1
    for i in range(start, end):
        var b = span[i]
        if b == UInt8(ord(":")):
            if colon_idx >= 0:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI, "multiple colons in URI host"
                )
            colon_idx = i
        elif b == UInt8(ord("[")) or b == UInt8(ord("]")):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "unexpected bracket in URI host"
            )
    if colon_idx < 0:
        return (
            _ByteRange(Int32(start), Int32(end - start)),
            _ByteRange(),
            None,
        )
    if colon_idx == start:
        raise HttpError.simple(HttpErrorCode.INVALID_URI, "empty URI host")
    var p = _parse_port_digits(span, colon_idx + 1, end)
    return (
        _ByteRange(Int32(start), Int32(colon_idx - start)),
        _ByteRange(Int32(colon_idx + 1), Int32(end - (colon_idx + 1))),
        Optional(p),
    )


def _pop_last_segment(mut out: BytesMut):
    var n = len(out)
    var i = n - 1
    while i >= 0:
        if out[i] == UInt8(ord("/")):
            out.truncate(i)
            return
        i -= 1
    out.clear()


@inline(.always)
def _dot_peek(
    path: Span[UInt8, _], has_vslash: Bool, pos: Int, idx: Int
) -> UInt8:
    if has_vslash:
        if idx == 0:
            return UInt8(ord("/"))
        return path[pos + idx - 1]
    return path[pos + idx]


def _remove_dot_segments(path: Span[UInt8, _], mut out: BytesMut):
    """Normalizes `.` and `..` path segments per RFC 3986 Section 5.2.4."""
    var n = len(path)
    var pos = 0
    var has_vslash = False

    while True:
        var r = (1 if has_vslash else 0) + (n - pos)
        if r <= 0:
            break
        var c0 = _dot_peek(path, has_vslash, pos, 0)
        # Rule A: "../" or "./"
        if (
            r >= 3
            and c0 == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 2) == UInt8(ord("/"))
        ):
            if has_vslash:
                has_vslash = False
                pos += 2
            else:
                pos += 3
            continue
        if (
            r >= 2
            and c0 == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("/"))
        ):
            if has_vslash:
                has_vslash = False
                pos += 1
            else:
                pos += 2
            continue

        # Rule B: "/./" or "/."
        if (
            r >= 3
            and c0 == UInt8(ord("/"))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 2) == UInt8(ord("/"))
        ):
            if has_vslash:
                pos += 2
            else:
                pos += 3
            has_vslash = True
            continue
        if (
            r == 2
            and c0 == UInt8(ord("/"))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("."))
        ):
            if has_vslash:
                pos += 1
            else:
                pos += 2
            has_vslash = True
            continue

        # Rule C: "/../" or "/.."
        if (
            r >= 4
            and c0 == UInt8(ord("/"))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 2) == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 3) == UInt8(ord("/"))
        ):
            if has_vslash:
                pos += 3
            else:
                pos += 4
            has_vslash = True
            _pop_last_segment(out)
            continue
        if (
            r == 3
            and c0 == UInt8(ord("/"))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 2) == UInt8(ord("."))
        ):
            if has_vslash:
                pos += 2
            else:
                pos += 3
            has_vslash = True
            _pop_last_segment(out)
            continue

        # Rule D: "." or ".."
        if r == 1 and c0 == UInt8(ord(".")):
            if has_vslash:
                has_vslash = False
            else:
                pos += 1
            continue
        if (
            r == 2
            and c0 == UInt8(ord("."))
            and _dot_peek(path, has_vslash, pos, 1) == UInt8(ord("."))
        ):
            if has_vslash:
                has_vslash = False
                pos += 1
            else:
                pos += 2
            continue

        # Rule E: move first path segment (including initial '/' if any) to out
        var k = 0
        if c0 == UInt8(ord("/")):
            out.push(UInt8(ord("/")))
            k = 1
        while k < r and _dot_peek(path, has_vslash, pos, k) != UInt8(ord("/")):
            out.push(_dot_peek(path, has_vslash, pos, k))
            k += 1
        if has_vslash:
            if k >= 1:
                has_vslash = False
                pos += k - 1
        else:
            pos += k


def _normalize_uri_path_in_place(var parsed: Uri) raises HttpError -> Uri:
    """Applies RFC 3986 Section 5.2.4 `remove_dot_segments` if the URI path contains `.`.
    """
    var raw_p = parsed.raw_path()
    var p_sp = raw_p.as_span()
    var has_dot = False
    for i in range(len(p_sp)):
        if p_sp[i] == UInt8(ord(".")):
            has_dot = True
            break
    if not has_dot:
        return parsed^
    var norm_path = BytesMut(capacity=len(p_sp))
    _remove_dot_segments(p_sp, norm_path)
    var scheme_sp = parsed.scheme_span()
    var auth = parsed.authority()
    var q_opt = parsed.query()
    var q_len = (1 + len(q_opt.value())) if q_opt else 0
    var prefix_len = (len(scheme_sp) + 3 + len(auth)) if (
        len(scheme_sp) > 0 and len(auth) > 0
    ) else 0
    var bm = BytesMut(capacity=prefix_len + len(norm_path) + q_len + 1)
    if prefix_len > 0:
        bm.extend(scheme_sp)
        bm.extend("://")
        bm.extend(auth)
    if len(norm_path) > 0:
        bm.extend(norm_path.as_span())
    elif prefix_len > 0 or q_len > 0:
        bm.push(UInt8(ord("/")))
    if case .some(ref q) = q_opt:
        bm.push(UInt8(ord("?")))
        bm.extend(q)
    return Uri.parse(bm^.freeze(), allow_fragment=False)


struct Uri(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    Movable,
    Send,
    Writable,
):
    """Zero-copy `Bytes`-backed HTTP URI supporting origin, absolute, authority, and asterisk forms.
    """

    var _raw: Bytes
    var _form: UInt8
    var _scheme: _ByteRange
    var _userinfo: _ByteRange
    var _host: _ByteRange
    var _port_range: _ByteRange
    var _port: Optional[UInt16]
    var _path: _ByteRange
    var _query: _ByteRange

    @inline(.always)
    def __init__(out self):
        self._raw = Bytes.from_static("/")
        self._form = _FORM_ORIGIN
        self._scheme = _ByteRange()
        self._userinfo = _ByteRange()
        self._host = _ByteRange()
        self._port_range = _ByteRange()
        self._port = None
        self._path = _ByteRange(0, 1)
        self._query = _ByteRange()

    @doc_hidden
    def __init__(
        out self,
        var _raw: Bytes,
        _form: UInt8,
        _scheme: _ByteRange,
        _userinfo: _ByteRange,
        _host: _ByteRange,
        _port_range: _ByteRange,
        _port: Optional[UInt16],
        _path: _ByteRange,
        _query: _ByteRange,
    ):
        self._raw = _raw^
        self._form = _form
        self._scheme = _scheme
        self._userinfo = _userinfo
        self._host = _host
        self._port_range = _port_range
        self._port = _port
        self._path = _path
        self._query = _query

    @staticmethod
    def parse(
        var raw: Bytes, allow_fragment: Bool = False
    ) raises HttpError -> Self:
        """Parses an HTTP URI from owned `Bytes` with zero extra allocations."""
        var raw_sp = raw.as_span()
        var raw_n = len(raw_sp)
        if raw_n == 0:
            raise HttpError.simple(HttpErrorCode.INVALID_URI, "empty URI")

        # Fast path: single-pass origin-form "/path?query" (most HTTP server traffic)
        if raw_sp[0] == UInt8(ord("/")):
            var res = _validate_origin_uri_single_pass(raw_sp, allow_fragment)
            var eff_len = res[0]
            var q_idx = res[1]
            var sliced = raw^
            if eff_len < raw_n:
                sliced.truncate(eff_len)
            var path_range: _ByteRange
            var query_range: _ByteRange
            if q_idx >= 0:
                path_range = _ByteRange(0, Int32(q_idx))
                query_range = _ByteRange(
                    Int32(q_idx + 1), Int32(eff_len - q_idx - 1)
                )
            else:
                path_range = _ByteRange(0, Int32(eff_len))
                query_range = _ByteRange()
            return Self(
                _raw=sliced^,
                _form=_FORM_ORIGIN,
                _scheme=_ByteRange(),
                _userinfo=_ByteRange(),
                _host=_ByteRange(),
                _port_range=_ByteRange(),
                _port=None,
                _path=path_range,
                _query=query_range,
            )

        var eff_len = _validate_uri_bytes(raw_sp, allow_fragment)
        var sliced = raw^
        if eff_len < len(sliced):
            sliced.truncate(eff_len)
        var sp = sliced.as_span()
        var n = len(sp)

        # Asterisk-form: "*"
        if n == 1 and sp[0] == UInt8(ord("*")):
            return Self(
                _raw=sliced^,
                _form=_FORM_ASTERISK,
                _scheme=_ByteRange(),
                _userinfo=_ByteRange(),
                _host=_ByteRange(),
                _port_range=_ByteRange(),
                _port=None,
                _path=_ByteRange(0, 1),
                _query=_ByteRange(),
            )

        # Check for "://" before any "/" or "?"
        var scheme_sep = -1
        for i in range(n):
            var b = sp[i]
            if b == UInt8(ord("/")) or b == UInt8(ord("?")):
                break
            if (
                b == UInt8(ord(":"))
                and i + 2 < n
                and sp[i + 1] == UInt8(ord("/"))
                and sp[i + 2] == UInt8(ord("/"))
            ):
                scheme_sep = i
                break

        if scheme_sep > 0:
            if not _is_alpha(sp[0]):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI, "invalid URI scheme start"
                )
            for i in range(1, scheme_sep):
                if not _is_scheme_char(sp[i]):
                    raise HttpError.simple(
                        HttpErrorCode.INVALID_URI, "invalid URI scheme char"
                    )
            var scheme_range = _ByteRange(0, Int32(scheme_sep))
            var auth_start = scheme_sep + 3
            var auth_end = n
            for i in range(auth_start, n):
                if sp[i] == UInt8(ord("/")) or sp[i] == UInt8(ord("?")):
                    auth_end = i
                    break
            if auth_end <= auth_start:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI, "missing authority in URI"
                )
            var at_idx = -1
            for i in range(auth_start, auth_end):
                if sp[i] == UInt8(ord("@")):
                    at_idx = i
            var userinfo_range = _ByteRange()
            var hp_start = auth_start
            if at_idx >= 0:
                userinfo_range = _ByteRange(
                    Int32(auth_start), Int32(at_idx - auth_start)
                )
                hp_start = at_idx + 1

            var host_port = _parse_host_port(sp, hp_start, auth_end)
            var host_range = host_port[0]
            var port_range = host_port[1]
            var port_val = host_port[2]

            var path_range = _ByteRange()
            var query_range = _ByteRange()
            if auth_end < n:
                if sp[auth_end] == UInt8(ord("?")):
                    query_range = _ByteRange(
                        Int32(auth_end + 1), Int32(n - auth_end - 1)
                    )
                else:
                    var q_idx = -1
                    for i in range(auth_end, n):
                        if sp[i] == UInt8(ord("?")):
                            q_idx = i
                            break
                    if q_idx >= 0:
                        path_range = _ByteRange(
                            Int32(auth_end), Int32(q_idx - auth_end)
                        )
                        query_range = _ByteRange(
                            Int32(q_idx + 1), Int32(n - q_idx - 1)
                        )
                    else:
                        path_range = _ByteRange(
                            Int32(auth_end), Int32(n - auth_end)
                        )

            return Self(
                _raw=sliced^,
                _form=_FORM_ABSOLUTE,
                _scheme=scheme_range,
                _userinfo=userinfo_range,
                _host=host_range,
                _port_range=port_range,
                _port=port_val,
                _path=path_range,
                _query=query_range,
            )

        # Authority-form (CONNECT host:port)
        for i in range(n):
            var b = sp[i]
            if (
                b == UInt8(ord("/"))
                or b == UInt8(ord("?"))
                or b == UInt8(ord("@"))
            ):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI, "invalid authority-form URI"
                )
        var auth_hp = _parse_host_port(sp, 0, n)
        if not Bool(auth_hp[2]):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "authority-form URI requires :port"
            )
        return Self(
            _raw=sliced^,
            _form=_FORM_AUTHORITY,
            _scheme=_ByteRange(),
            _userinfo=_ByteRange(),
            _host=auth_hp[0],
            _port_range=auth_hp[1],
            _port=auth_hp[2],
            _path=_ByteRange(),
            _query=_ByteRange(),
        )

    @staticmethod
    @inline(.always)
    def from_static(
        s: StaticString, allow_fragment: Bool = False
    ) raises HttpError -> Self:
        return Self.parse(Bytes.from_static(s), allow_fragment=allow_fragment)

    @staticmethod
    @inline(.always)
    def from_span(
        span: Span[UInt8, _], allow_fragment: Bool = False
    ) raises HttpError -> Self:
        return Self.parse(Bytes.copy_from(span), allow_fragment=allow_fragment)

    @inline(.always)
    def raw(self) -> Bytes:
        return self._raw.copy()

    @inline(.always)
    def raw_span(self) -> Span[UInt8, origin_of(self)]:
        return self._raw.as_span().unsafe_origin_cast[origin_of(self)]()

    @inline(.always)
    def is_origin(self) -> Bool:
        return self._form == _FORM_ORIGIN

    @inline(.always)
    def is_absolute(self) -> Bool:
        return self._form == _FORM_ABSOLUTE

    @inline(.always)
    def is_authority(self) -> Bool:
        return self._form == _FORM_AUTHORITY

    @inline(.always)
    def is_asterisk(self) -> Bool:
        return self._form == _FORM_ASTERISK

    @inline(.always)
    def scheme(self) -> Bytes:
        return self._scheme.slice_from(self._raw)

    @inline(.always)
    def scheme_span(self) -> Span[UInt8, origin_of(self)]:
        return self._scheme.span_from(self._raw).unsafe_origin_cast[
            origin_of(self)
        ]()

    @inline(.always)
    def is_https(self) -> Bool:
        var s = self.scheme_span()
        if len(s) != 5:
            return False
        return (
            _ascii_lower(s[0]) == UInt8(ord("h"))
            and _ascii_lower(s[1]) == UInt8(ord("t"))
            and _ascii_lower(s[2]) == UInt8(ord("t"))
            and _ascii_lower(s[3]) == UInt8(ord("p"))
            and _ascii_lower(s[4]) == UInt8(ord("s"))
        )

    @inline(.always)
    def is_http(self) -> Bool:
        var s = self.scheme_span()
        if len(s) != 4:
            return False
        return (
            _ascii_lower(s[0]) == UInt8(ord("h"))
            and _ascii_lower(s[1]) == UInt8(ord("t"))
            and _ascii_lower(s[2]) == UInt8(ord("t"))
            and _ascii_lower(s[3]) == UInt8(ord("p"))
        )

    @inline(.always)
    def userinfo(self) -> Bytes:
        return self._userinfo.slice_from(self._raw)

    @inline(.always)
    def host(self) -> Bytes:
        return self._host.slice_from(self._raw)

    @inline(.always)
    def host_span(self) -> Span[UInt8, origin_of(self)]:
        return self._host.span_from(self._raw).unsafe_origin_cast[
            origin_of(self)
        ]()

    def normalized_host(self) -> String:
        """Returns ASCII-lowercased host with IPv6 brackets stripped."""
        var h = self.host_span()
        var n = len(h)
        if n == 0:
            return String()
        var start = 0
        var end = n
        if n >= 2 and h[0] == UInt8(ord("[")) and h[n - 1] == UInt8(ord("]")):
            start = 1
            end = n - 1
        var out = String(capacity_bytes=end - start)
        for i in range(start, end):
            out.append(Codepoint(_ascii_lower(h[i])))
        return out^

    @inline(.always)
    def port(self) -> Optional[UInt16]:
        return self._port

    @inline(.always)
    def effective_port(self) -> Optional[UInt16]:
        if case .some(p) = self._port:
            return Optional(p)
        if self.is_https():
            return Optional(UInt16(443))
        if self.is_http():
            return Optional(UInt16(80))
        return None

    @inline(.always)
    def authority(self) -> Bytes:
        if self._host.is_empty():
            return Bytes()
        if self._port_range.is_empty():
            return self._host.slice_from(self._raw)
        var start = Int(self._host.start)
        var end = Int(self._port_range.start) + Int(self._port_range.length)
        return self._raw.slice(start, end)

    @inline(.always)
    def path(self) -> Bytes:
        """Returns the path (`/` when empty on an absolute URI)."""
        if self._path.is_empty():
            if self._form == _FORM_ABSOLUTE:
                return Bytes.from_static("/")
            return Bytes()
        return self._path.slice_from(self._raw)

    @inline(.always)
    def path_span(self) -> Span[UInt8, origin_of(self)]:
        """Zero-copy borrowed path span (`/` when empty on an absolute URI)."""
        if self._path.is_empty():
            if self._form == _FORM_ABSOLUTE:
                return (
                    StaticString("/")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            return Span[UInt8, origin_of(self)]()
        return self._path.span_from(self._raw).unsafe_origin_cast[
            origin_of(self)
        ]()

    @inline(.always)
    def raw_path(self) -> Bytes:
        return self._path.slice_from(self._raw)

    @inline(.always)
    def query(self) -> Optional[Bytes]:
        if self._query.is_empty():
            return None
        return Optional(self._query.slice_from(self._raw))

    @inline(.always)
    def query_span(self) -> Optional[Span[UInt8, origin_of(self)]]:
        """Zero-copy borrowed query span (without leading `?`), or `None`."""
        if self._query.is_empty():
            return None
        return Optional(
            self._query.span_from(self._raw).unsafe_origin_cast[
                origin_of(self)
            ]()
        )

    @inline(.always)
    def query_pairs(self) -> QueryPairIter[origin_of(self)]:
        """Returns a zero-allocation iterator over raw `(key, value)` query byte spans.
        """
        if case .some(q) = self.query_span():
            return QueryPairIter[origin_of(self)](q)
        return QueryPairIter[origin_of(self)](Span[UInt8, origin_of(self)]())

    def path_and_query(self) -> Bytes:
        """Returns origin-form `path[?query]` (or `*` / `authority` for asterisk/authority forms).
        """
        if self._form == _FORM_ASTERISK or self._form == _FORM_AUTHORITY:
            return self._raw.copy()
        if self._form == _FORM_ORIGIN:
            return self._raw.copy()
        if self._path.is_empty() and self._query.is_empty():
            return Bytes.from_static("/")
        if not self._path.is_empty() and self._query.is_empty():
            return self._path.slice_from(self._raw)
        if not self._path.is_empty() and not self._query.is_empty():
            var start = Int(self._path.start)
            var end = Int(self._query.start) + Int(self._query.length)
            return self._raw.slice(start, end)
        # Empty path with non-empty query on absolute URI: "/?" + query
        var q = self._query.span_from(self._raw)
        var bm = BytesMut(capacity=2 + len(q))
        bm.push(UInt8(ord("/")))
        bm.push(UInt8(ord("?")))
        bm.extend(q)
        return bm^.freeze()

    def resolve(self, location: Span[UInt8, _]) raises HttpError -> Self:
        """Resolves a redirect `Location` reference against `self` per RFC 3986.
        """
        var eff_len = _validate_uri_bytes(location, allow_fragment=True)
        var loc = location.unsafe_subspan(offset=0, length=eff_len)
        # 1. Check if absolute URI (has "scheme://")
        for i in range(eff_len):
            var b = loc[i]
            if b == UInt8(ord("/")) or b == UInt8(ord("?")):
                break
            if (
                b == UInt8(ord(":"))
                and i + 2 < eff_len
                and loc[i + 1] == UInt8(ord("/"))
                and loc[i + 2] == UInt8(ord("/"))
            ):
                return _normalize_uri_path_in_place(
                    Self.parse(Bytes.copy_from(loc), allow_fragment=False)
                )

        # 2. Protocol-relative "//host/path"
        if (
            eff_len >= 2
            and loc[0] == UInt8(ord("/"))
            and loc[1] == UInt8(ord("/"))
        ):
            var scheme_sp = self.scheme_span()
            if len(scheme_sp) == 0:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "cannot resolve protocol-relative URI without base scheme",
                )
            var bm = BytesMut(capacity=len(scheme_sp) + 1 + eff_len)
            bm.extend(scheme_sp)
            bm.push(UInt8(ord(":")))
            bm.extend(loc)
            return _normalize_uri_path_in_place(
                Self.parse(bm^.freeze(), allow_fragment=False)
            )

        var base_scheme = self.scheme_span()
        var base_auth = self.authority()
        var has_base_auth = len(base_scheme) > 0 and len(base_auth) > 0

        # Split loc into path and optional ?query
        var q_idx = -1
        for i in range(eff_len):
            if loc[i] == UInt8(ord("?")):
                q_idx = i
                break
        var loc_path = (
            loc.unsafe_subspan(offset=0, length=q_idx) if q_idx >= 0 else loc
        )
        var loc_query = (
            loc.unsafe_subspan(offset=q_idx, length=eff_len - q_idx) if q_idx
            >= 0 else Span[UInt8, origin_of(loc)]()
        )

        # 3. Absolute-path "/..."
        if loc[0] == UInt8(ord("/")):
            var norm_path = BytesMut(capacity=len(loc_path))
            _remove_dot_segments(loc_path, norm_path)
            var prefix_len = (
                len(base_scheme) + 3 + len(base_auth)
            ) if has_base_auth else 0
            var bm = BytesMut(
                capacity=prefix_len + len(norm_path) + len(loc_query) + 1
            )
            if has_base_auth:
                bm.extend(base_scheme)
                bm.extend("://")
                bm.extend(base_auth)
            if len(norm_path) > 0:
                bm.extend(norm_path.as_span())
            else:
                bm.push(UInt8(ord("/")))
            bm.extend(loc_query)
            return Self.parse(bm^.freeze(), allow_fragment=False)

        # 4. Query-only "?..."
        if loc[0] == UInt8(ord("?")):
            var p = self.path()
            if has_base_auth:
                var bm = BytesMut(
                    capacity=len(base_scheme)
                    + 3
                    + len(base_auth)
                    + len(p)
                    + eff_len
                )
                bm.extend(base_scheme)
                bm.extend("://")
                bm.extend(base_auth)
                bm.extend(p)
                bm.extend(loc)
                return Self.parse(bm^.freeze(), allow_fragment=False)
            var bm = BytesMut(capacity=len(p) + eff_len)
            bm.extend(p)
            bm.extend(loc)
            return Self.parse(bm^.freeze(), allow_fragment=False)

        # 5. Relative path "sub/page" -> merge with base path directory + remove_dot_segments
        var base_path = self.path()
        var bp_sp = base_path.as_span()
        var last_slash = -1
        for i in range(len(bp_sp)):
            if bp_sp[i] == UInt8(ord("/")):
                last_slash = i
        var dir_len = last_slash + 1 if last_slash >= 0 else 0
        var merged = BytesMut(
            capacity=(dir_len if dir_len > 0 else 1) + len(loc_path)
        )
        if dir_len > 0:
            merged.extend(bp_sp.unsafe_subspan(offset=0, length=dir_len))
        else:
            merged.push(UInt8(ord("/")))
        merged.extend(loc_path)

        var norm_path = BytesMut(capacity=len(merged))
        _remove_dot_segments(merged.as_span(), norm_path)

        var prefix_len = (
            len(base_scheme) + 3 + len(base_auth)
        ) if has_base_auth else 0
        var bm = BytesMut(
            capacity=prefix_len + len(norm_path) + len(loc_query) + 1
        )
        if has_base_auth:
            bm.extend(base_scheme)
            bm.extend("://")
            bm.extend(base_auth)
        if len(norm_path) > 0:
            bm.extend(norm_path.as_span())
        else:
            bm.push(UInt8(ord("/")))
        bm.extend(loc_query)
        return Self.parse(bm^.freeze(), allow_fragment=False)

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self._form == other._form and self._raw == other._raw

    def write_to(self, mut writer: Some[Writer]):
        writer.write(StringSpan(unsafe_from_utf8=self._raw.as_span()))


# ===-----------------------------------------------------------------------===#
# Percent-Decoding & Query-Pair Iteration (RFC 3986 / application/x-www-form-urlencoded)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _hex_nibble(b: UInt8) -> Int:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("f")):
        return Int(b - UInt8(ord("a"))) + 10
    if b >= UInt8(ord("A")) and b <= UInt8(ord("F")):
        return Int(b - UInt8(ord("A"))) + 10
    return -1


def percent_decode_into(
    src: Span[UInt8, _],
    mut dst: BytesMut,
    plus_as_space: Bool = False,
) raises HttpError:
    """Decodes percent-encoded bytes (`%XX`, optionally `+` -> ` `) into `dst`.
    """
    var n = len(src)
    dst.reserve(n)
    var i = 0
    while i < n:
        var b = src[i]
        if b == UInt8(ord("%")):
            if i + 2 >= n:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "truncated percent-encoding escape",
                )
            var hi = _hex_nibble(src[i + 1])
            var lo = _hex_nibble(src[i + 2])
            if hi < 0 or lo < 0:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_URI,
                    "invalid hex digit in percent-encoding",
                )
            dst.push(UInt8((hi << 4) | lo))
            i += 3
        elif plus_as_space and b == UInt8(ord("+")):
            dst.push(UInt8(0x20))
            i += 1
        else:
            dst.push(b)
            i += 1


def percent_decode_span(
    src: Span[UInt8, _],
    plus_as_space: Bool = False,
) raises HttpError -> Bytes:
    """Decodes a percent-encoded byte span into owned `Bytes`."""
    if len(src) == 0:
        return Bytes()
    var bm = BytesMut(capacity=len(src))
    percent_decode_into(src, bm, plus_as_space=plus_as_space)
    return bm^.freeze()


@fieldwise_init
struct QueryPair(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Decoded `(key, value)` query parameter pair."""

    var key: Bytes
    var value: Bytes

    def __init__(out self, *, copy: Self):
        self.key = copy.key.copy()
        self.value = copy.value.copy()

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            StringSpan(unsafe_from_utf8=self.key.as_span()),
            "=",
            StringSpan(unsafe_from_utf8=self.value.as_span()),
        )


struct QueryPairIter[origin: ImmOrigin](Copyable, Movable):
    """Zero-allocation iterator over raw `(key_span, val_span)` pairs in a query string.
    """

    var _query: Span[UInt8, Self.origin]
    var _pos: Int

    @inline(.always)
    def __init__(out self, query: Span[UInt8, Self.origin]):
        self._query = query
        self._pos = 0

    @inline(.always)
    def next(
        mut self,
    ) -> Optional[Tuple[Span[UInt8, Self.origin], Span[UInt8, Self.origin]]]:
        var n = len(self._query)
        while self._pos < n and self._query[self._pos] == UInt8(ord("&")):
            self._pos += 1
        if self._pos >= n:
            return None
        var start = self._pos
        var amp = start
        var eq = -1
        while amp < n and self._query[amp] != UInt8(ord("&")):
            if eq < 0 and self._query[amp] == UInt8(ord("=")):
                eq = amp
            amp += 1
        self._pos = amp + 1 if amp < n else n
        if eq >= 0:
            var k = self._query.unsafe_subspan(offset=start, length=eq - start)
            var v = self._query.unsafe_subspan(
                offset=eq + 1, length=amp - eq - 1
            )
            return Optional((k, v))
        var k = self._query.unsafe_subspan(offset=start, length=amp - start)
        return Optional((k, Span[UInt8, Self.origin]()))


def parse_query_pairs(
    query: Span[UInt8, _], plus_as_space: Bool = True
) raises HttpError -> List[QueryPair]:
    """Parses and percent-decodes `&`-delimited query parameters."""
    var out = List[QueryPair]()
    var q_imm = Span[UInt8, ImmUnsafeUntrackedOrigin](
        unsafe_ptr=query.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin](),
        length=len(query),
    )
    var it = QueryPairIter[ImmUnsafeUntrackedOrigin](q_imm)
    while True:
        var pair_opt = it.next()
        if not pair_opt:
            break
        var pair = pair_opt.value()
        var k = percent_decode_span(pair[0], plus_as_space=plus_as_space)
        var v = percent_decode_span(pair[1], plus_as_space=plus_as_space)
        out.append(QueryPair(k^, v^))
    return out^
