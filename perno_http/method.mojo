"""HTTP request method (`Method`) with standard enum tags and custom fallback."""

from std.collections import Span
from std.hash import Hasher

from perno.bytes import Bytes
from perno.core.traits import Send
from perno_http.error import HttpError, HttpErrorCode


@inline(.always)
def _is_tchar(b: UInt8) -> Bool:
    """Returns `True` if `b` is a valid HTTP `tchar` per RFC 9110 Section 5.6.2.
    """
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


@inline(.always)
def _span_eq_static(span: Span[UInt8, _], s: StaticString) -> Bool:
    var b = s.as_bytes()
    var n = len(span)
    if n != len(b):
        return False
    for i in range(n):
        if span[i] != b[i]:
            return False
    return True


comptime _TAG_GET: UInt8 = 0
comptime _TAG_HEAD: UInt8 = 1
comptime _TAG_POST: UInt8 = 2
comptime _TAG_PUT: UInt8 = 3
comptime _TAG_DELETE: UInt8 = 4
comptime _TAG_CONNECT: UInt8 = 5
comptime _TAG_OPTIONS: UInt8 = 6
comptime _TAG_TRACE: UInt8 = 7
comptime _TAG_PATCH: UInt8 = 8
comptime _TAG_CUSTOM: UInt8 = 9


struct Method(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    Hashable,
    ImplicitlyCopyable,
    Movable,
    Send,
    Writable,
):
    """HTTP request method with zero-allocation standard tags and validated custom token fallback.
    """

    var _tag: UInt8
    var _custom: Bytes

    comptime GET = Self(_tag=_TAG_GET)
    comptime HEAD = Self(_tag=_TAG_HEAD)
    comptime POST = Self(_tag=_TAG_POST)
    comptime PUT = Self(_tag=_TAG_PUT)
    comptime DELETE = Self(_tag=_TAG_DELETE)
    comptime CONNECT = Self(_tag=_TAG_CONNECT)
    comptime OPTIONS = Self(_tag=_TAG_OPTIONS)
    comptime TRACE = Self(_tag=_TAG_TRACE)
    comptime PATCH = Self(_tag=_TAG_PATCH)

    @inline(.always)
    def __init__(out self):
        self._tag = _TAG_GET
        self._custom = Bytes()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._tag = copy._tag
        self._custom = copy._custom.copy()

    @doc_hidden
    @inline(.always)
    def __init__(out self, *, _tag: UInt8):
        self._tag = _tag
        self._custom = Bytes()

    @doc_hidden
    @inline(.always)
    def __init__(out self, *, _tag: UInt8, var _custom: Bytes):
        self._tag = _tag
        self._custom = _custom^

    @staticmethod
    def _match_standard_tag(span: Span[UInt8, _]) -> UInt8:
        var n = len(span)
        if n == 3:
            if _span_eq_static(span, "GET"):
                return _TAG_GET
            if _span_eq_static(span, "PUT"):
                return _TAG_PUT
        elif n == 4:
            if _span_eq_static(span, "POST"):
                return _TAG_POST
            if _span_eq_static(span, "HEAD"):
                return _TAG_HEAD
        elif n == 5:
            if _span_eq_static(span, "PATCH"):
                return _TAG_PATCH
            if _span_eq_static(span, "TRACE"):
                return _TAG_TRACE
        elif n == 6:
            if _span_eq_static(span, "DELETE"):
                return _TAG_DELETE
        elif n == 7:
            if _span_eq_static(span, "OPTIONS"):
                return _TAG_OPTIONS
            if _span_eq_static(span, "CONNECT"):
                return _TAG_CONNECT
        return _TAG_CUSTOM

    @staticmethod
    def from_bytes(var b: Bytes) raises HttpError -> Self:
        """Parses an HTTP method from owned `Bytes` with zero extra copies."""
        var sp = b.as_span()
        var n = len(sp)
        if n == 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_METHOD, "empty HTTP method"
            )
        var tag = Self._match_standard_tag(sp)
        if tag != _TAG_CUSTOM:
            return Self(_tag=tag)
        for i in range(n):
            if not _is_tchar(sp[i]):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_METHOD, "invalid token byte in method"
                )
        return Self(_tag=_TAG_CUSTOM, _custom=b^)

    @staticmethod
    def from_span(span: Span[UInt8, _]) raises HttpError -> Self:
        """Parses an HTTP method from a byte span (zero-alloc for standard methods).
        """
        var n = len(span)
        if n == 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_METHOD, "empty HTTP method"
            )
        var tag = Self._match_standard_tag(span)
        if tag != _TAG_CUSTOM:
            return Self(_tag=tag)
        for i in range(n):
            if not _is_tchar(span[i]):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_METHOD, "invalid token byte in method"
                )
        return Self(_tag=_TAG_CUSTOM, _custom=Bytes.copy_from(span))

    @staticmethod
    def from_static(s: StaticString) raises HttpError -> Self:
        """Parses an HTTP method from a `StaticString` with zero heap allocations.
        """
        var sp = s.as_bytes()
        var n = len(sp)
        if n == 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_METHOD, "empty HTTP method"
            )
        var tag = Self._match_standard_tag(sp)
        if tag != _TAG_CUSTOM:
            return Self(_tag=tag)
        for i in range(n):
            if not _is_tchar(sp[i]):
                raise HttpError.simple(
                    HttpErrorCode.INVALID_METHOD, "invalid token byte in method"
                )
        return Self(_tag=_TAG_CUSTOM, _custom=Bytes.from_static(s))

    @inline(.always)
    def as_bytes(self) -> Bytes:
        """Returns an owned `Bytes` view (zero-alloc static view for standard methods).
        """
        match self._tag:
            case == _TAG_GET:
                return Bytes.from_static("GET")
            case == _TAG_HEAD:
                return Bytes.from_static("HEAD")
            case == _TAG_POST:
                return Bytes.from_static("POST")
            case == _TAG_PUT:
                return Bytes.from_static("PUT")
            case == _TAG_DELETE:
                return Bytes.from_static("DELETE")
            case == _TAG_CONNECT:
                return Bytes.from_static("CONNECT")
            case == _TAG_OPTIONS:
                return Bytes.from_static("OPTIONS")
            case == _TAG_TRACE:
                return Bytes.from_static("TRACE")
            case == _TAG_PATCH:
                return Bytes.from_static("PATCH")
            case _:
                return self._custom.copy()

    @inline(.always)
    def as_span(self) -> Span[UInt8, origin_of(self)]:
        match self._tag:
            case == _TAG_GET:
                return (
                    StaticString("GET")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_HEAD:
                return (
                    StaticString("HEAD")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_POST:
                return (
                    StaticString("POST")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_PUT:
                return (
                    StaticString("PUT")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_DELETE:
                return (
                    StaticString("DELETE")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_CONNECT:
                return (
                    StaticString("CONNECT")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_OPTIONS:
                return (
                    StaticString("OPTIONS")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_TRACE:
                return (
                    StaticString("TRACE")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case == _TAG_PATCH:
                return (
                    StaticString("PATCH")
                    .as_bytes()
                    .unsafe_origin_cast[origin_of(self)]()
                )
            case _:
                return self._custom.as_span().unsafe_origin_cast[
                    origin_of(self)
                ]()

    @inline(.always)
    def is_safe(self) -> Bool:
        """Returns `True` for RFC 9110 safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
        """
        return (
            self._tag == _TAG_GET
            or self._tag == _TAG_HEAD
            or self._tag == _TAG_OPTIONS
            or self._tag == _TAG_TRACE
        )

    @inline(.always)
    def is_idempotent(self) -> Bool:
        """Returns `True` for RFC 9110 idempotent methods."""
        return (
            self._tag == _TAG_GET
            or self._tag == _TAG_HEAD
            or self._tag == _TAG_PUT
            or self._tag == _TAG_DELETE
            or self._tag == _TAG_OPTIONS
            or self._tag == _TAG_TRACE
        )

    @inline(.always)
    def may_have_body(self) -> Bool:
        """Returns `True` when the method generally permits a request body."""
        return (
            self._tag != _TAG_GET
            and self._tag != _TAG_HEAD
            and self._tag != _TAG_TRACE
        )

    @inline(.always)
    def is_get(self) -> Bool:
        return self._tag == _TAG_GET

    @inline(.always)
    def is_head(self) -> Bool:
        return self._tag == _TAG_HEAD

    @inline(.always)
    def is_post(self) -> Bool:
        return self._tag == _TAG_POST

    @inline(.always)
    def is_connect(self) -> Bool:
        return self._tag == _TAG_CONNECT

    @inline(.always)
    def is_options(self) -> Bool:
        return self._tag == _TAG_OPTIONS

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        if self._tag != other._tag:
            return False
        if self._tag != _TAG_CUSTOM:
            return True
        return self._custom == other._custom

    def __hash__[H: Hasher](self, mut hasher: H):
        hasher.update(self.as_span())

    def write_to(self, mut writer: Some[Writer]):
        writer.write(StringSpan(unsafe_from_utf8=self.as_span()))
