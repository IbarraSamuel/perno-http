"""Small-vector `HeaderMap` (`MaybeUninit` inline slots), `HeaderEntry`, and interned `HeaderId` tags."""

from std.collections import Array, Span
from std.memory import MaybeUninit, MutPointer, Pointer
from std.sys import size_of

from perno.bytes import Bytes
from perno.spi import Send
from perno_http._compat import forget_deinit
from perno_http.error import HttpError, HttpErrorCode
from perno_http.spi.simd_scan import (
    ascii_eq_ignore_case_simd,
    validate_header_name_simd,
    validate_header_value_simd,
)


@inline(.always)
def _is_header_tchar(b: UInt8) -> Bool:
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
def _is_header_vchar(b: UInt8) -> Bool:
    """RFC 9110 Section 5.5 field-value byte: HTAB (0x09), SP..~ (0x20..0x7E), or obs-text (0x80..0xFF).
    """
    return b == 0x09 or (b >= 0x20 and b <= 0x7E) or b >= 0x80


@inline(.always)
def _ascii_lower(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


@inline(.always)
def _eq_ascii_ignore_case(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    return ascii_eq_ignore_case_simd(a, b)


def _eq_ascii_lower_static(span: Span[UInt8, _], lower: StaticString) -> Bool:
    var lb = lower.as_bytes()
    var n = len(span)
    if n != len(lb):
        return False
    for i in range(n):
        if _ascii_lower(span[i]) != lb[i]:
            return False
    return True


def validate_header_name(name: Span[UInt8, _]) raises HttpError:
    """Validates HTTP header field name per RFC 9110 (`1*tchar`) via SIMD."""
    if len(name) == 0:
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_NAME, "empty header name"
        )
    if not validate_header_name_simd(name):
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_NAME,
            "invalid character in header name",
        )


def validate_header_value(value: Span[UInt8, _]) raises HttpError:
    """Validates HTTP header field value via SIMD (rejects NUL, CR, LF, and CTLs).
    """
    if not validate_header_value_simd(value):
        raise HttpError.simple(
            HttpErrorCode.INVALID_HEADER_VALUE,
            "invalid control character in header value",
        )


# ===-----------------------------------------------------------------------===#
# HeaderId (75 Common Interned Lowercase Header Tags)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct HeaderId(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """Compact 1-byte interned tag for common HTTP/1.1 & HTTP/2 lowercase headers.
    """

    var code: UInt8

    comptime CUSTOM = Self(0)
    comptime ACCEPT = Self(1)
    comptime ACCEPT_CHARSET = Self(2)
    comptime ACCEPT_ENCODING = Self(3)
    comptime ACCEPT_LANGUAGE = Self(4)
    comptime ACCEPT_RANGES = Self(5)
    comptime ACCESS_CONTROL_ALLOW_CREDENTIALS = Self(6)
    comptime ACCESS_CONTROL_ALLOW_HEADERS = Self(7)
    comptime ACCESS_CONTROL_ALLOW_METHODS = Self(8)
    comptime ACCESS_CONTROL_ALLOW_ORIGIN = Self(9)
    comptime ACCESS_CONTROL_EXPOSE_HEADERS = Self(10)
    comptime ACCESS_CONTROL_MAX_AGE = Self(11)
    comptime AGE = Self(12)
    comptime ALLOW = Self(13)
    comptime AUTHORIZATION = Self(14)
    comptime CACHE_CONTROL = Self(15)
    comptime CONNECTION = Self(16)
    comptime CONTENT_DISPOSITION = Self(17)
    comptime CONTENT_ENCODING = Self(18)
    comptime CONTENT_LANGUAGE = Self(19)
    comptime CONTENT_LENGTH = Self(20)
    comptime CONTENT_LOCATION = Self(21)
    comptime CONTENT_RANGE = Self(22)
    comptime CONTENT_TYPE = Self(23)
    comptime COOKIE = Self(24)
    comptime DATE = Self(25)
    comptime ETAG = Self(26)
    comptime EXPECT = Self(27)
    comptime EXPIRES = Self(28)
    comptime FORWARDED = Self(29)
    comptime FROM = Self(30)
    comptime HOST = Self(31)
    comptime IF_MATCH = Self(32)
    comptime IF_MODIFIED_SINCE = Self(33)
    comptime IF_NONE_MATCH = Self(34)
    comptime IF_RANGE = Self(35)
    comptime IF_UNMODIFIED_SINCE = Self(36)
    comptime KEEP_ALIVE = Self(37)
    comptime LAST_MODIFIED = Self(38)
    comptime LOCATION = Self(39)
    comptime ORIGIN = Self(40)
    comptime PRAGMA = Self(41)
    comptime PROXY_AUTHENTICATE = Self(42)
    comptime PROXY_AUTHORIZATION = Self(43)
    comptime PROXY_CONNECTION = Self(44)
    comptime RANGE = Self(45)
    comptime REFERER = Self(46)
    comptime RETRY_AFTER = Self(47)
    comptime SEC_WEBSOCKET_ACCEPT = Self(48)
    comptime SEC_WEBSOCKET_KEY = Self(49)
    comptime SEC_WEBSOCKET_VERSION = Self(50)
    comptime SERVER = Self(51)
    comptime SET_COOKIE = Self(52)
    comptime TE = Self(53)
    comptime TRAILER = Self(54)
    comptime TRANSFER_ENCODING = Self(55)
    comptime UPGRADE = Self(56)
    comptime USER_AGENT = Self(57)
    comptime VARY = Self(58)
    comptime VIA = Self(59)
    comptime WWW_AUTHENTICATE = Self(60)
    comptime X_FORWARDED_FOR = Self(61)
    comptime X_FORWARDED_HOST = Self(62)
    comptime X_FORWARDED_PROTO = Self(63)
    comptime X_REQUEST_ID = Self(64)
    comptime X_CONTENT_TYPE_OPTIONS = Self(65)
    comptime X_FRAME_OPTIONS = Self(66)
    comptime REFERRER_POLICY = Self(67)
    comptime STRICT_TRANSPORT_SECURITY = Self(68)
    comptime SEC_WEBSOCKET_PROTOCOL = Self(69)
    comptime ACCESS_CONTROL_REQUEST_METHOD = Self(70)
    comptime ACCESS_CONTROL_REQUEST_HEADERS = Self(71)
    comptime X_ACCEL_BUFFERING = Self(72)
    comptime SEC_FETCH_SITE = Self(73)
    comptime X_CSRF_TOKEN = Self(74)
    comptime SEC_WEBSOCKET_EXTENSIONS = Self(75)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def is_custom(self) -> Bool:
        return self.code == 0

    @inline(.always)
    def as_static_string(self) -> StaticString:
        match self.code:
            case 1:
                return "accept"
            case 2:
                return "accept-charset"
            case 3:
                return "accept-encoding"
            case 4:
                return "accept-language"
            case 5:
                return "accept-ranges"
            case 6:
                return "access-control-allow-credentials"
            case 7:
                return "access-control-allow-headers"
            case 8:
                return "access-control-allow-methods"
            case 9:
                return "access-control-allow-origin"
            case 10:
                return "access-control-expose-headers"
            case 11:
                return "access-control-max-age"
            case 12:
                return "age"
            case 13:
                return "allow"
            case 14:
                return "authorization"
            case 15:
                return "cache-control"
            case 16:
                return "connection"
            case 17:
                return "content-disposition"
            case 18:
                return "content-encoding"
            case 19:
                return "content-language"
            case 20:
                return "content-length"
            case 21:
                return "content-location"
            case 22:
                return "content-range"
            case 23:
                return "content-type"
            case 24:
                return "cookie"
            case 25:
                return "date"
            case 26:
                return "etag"
            case 27:
                return "expect"
            case 28:
                return "expires"
            case 29:
                return "forwarded"
            case 30:
                return "from"
            case 31:
                return "host"
            case 32:
                return "if-match"
            case 33:
                return "if-modified-since"
            case 34:
                return "if-none-match"
            case 35:
                return "if-range"
            case 36:
                return "if-unmodified-since"
            case 37:
                return "keep-alive"
            case 38:
                return "last-modified"
            case 39:
                return "location"
            case 40:
                return "origin"
            case 41:
                return "pragma"
            case 42:
                return "proxy-authenticate"
            case 43:
                return "proxy-authorization"
            case 44:
                return "proxy-connection"
            case 45:
                return "range"
            case 46:
                return "referer"
            case 47:
                return "retry-after"
            case 48:
                return "sec-websocket-accept"
            case 49:
                return "sec-websocket-key"
            case 50:
                return "sec-websocket-version"
            case 51:
                return "server"
            case 52:
                return "set-cookie"
            case 53:
                return "te"
            case 54:
                return "trailer"
            case 55:
                return "transfer-encoding"
            case 56:
                return "upgrade"
            case 57:
                return "user-agent"
            case 58:
                return "vary"
            case 59:
                return "via"
            case 60:
                return "www-authenticate"
            case 61:
                return "x-forwarded-for"
            case 62:
                return "x-forwarded-host"
            case 63:
                return "x-forwarded-proto"
            case 64:
                return "x-request-id"
            case 65:
                return "x-content-type-options"
            case 66:
                return "x-frame-options"
            case 67:
                return "referrer-policy"
            case 68:
                return "strict-transport-security"
            case 69:
                return "sec-websocket-protocol"
            case 70:
                return "access-control-request-method"
            case 71:
                return "access-control-request-headers"
            case 72:
                return "x-accel-buffering"
            case 73:
                return "sec-fetch-site"
            case 74:
                return "x-csrf-token"
            case 75:
                return "sec-websocket-extensions"
            case _:
                return ""

    @inline(.always)
    def as_static_bytes(self) -> Bytes:
        return Bytes.from_static(self.as_static_string())

    @staticmethod
    def from_span(name: Span[UInt8, _]) -> Self:
        """Maps a header name to its `HeaderId` tag (ASCII case-insensitive), or `CUSTOM`.
        """
        var n = len(name)
        if n < 2 or n > 32:
            return Self.CUSTOM
        var c0 = _ascii_lower(name[0])
        match n:
            case 2:
                if _eq_ascii_lower_static(name, "te"):
                    return Self.TE
            case 3:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "age"
                ):
                    return Self.AGE
                if c0 == UInt8(ord("v")) and _eq_ascii_lower_static(
                    name, "via"
                ):
                    return Self.VIA
            case 4:
                if c0 == UInt8(ord("h")) and _eq_ascii_lower_static(
                    name, "host"
                ):
                    return Self.HOST
                if c0 == UInt8(ord("d")) and _eq_ascii_lower_static(
                    name, "date"
                ):
                    return Self.DATE
                if c0 == UInt8(ord("e")) and _eq_ascii_lower_static(
                    name, "etag"
                ):
                    return Self.ETAG
                if c0 == UInt8(ord("v")) and _eq_ascii_lower_static(
                    name, "vary"
                ):
                    return Self.VARY
                if c0 == UInt8(ord("f")) and _eq_ascii_lower_static(
                    name, "from"
                ):
                    return Self.FROM
            case 5:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "allow"
                ):
                    return Self.ALLOW
                if c0 == UInt8(ord("r")) and _eq_ascii_lower_static(
                    name, "range"
                ):
                    return Self.RANGE
            case 6:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "accept"
                ):
                    return Self.ACCEPT
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "cookie"
                ):
                    return Self.COOKIE
                if c0 == UInt8(ord("e")) and _eq_ascii_lower_static(
                    name, "expect"
                ):
                    return Self.EXPECT
                if c0 == UInt8(ord("o")) and _eq_ascii_lower_static(
                    name, "origin"
                ):
                    return Self.ORIGIN
                if c0 == UInt8(ord("p")) and _eq_ascii_lower_static(
                    name, "pragma"
                ):
                    return Self.PRAGMA
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "server"
                ):
                    return Self.SERVER
            case 7:
                if c0 == UInt8(ord("e")) and _eq_ascii_lower_static(
                    name, "expires"
                ):
                    return Self.EXPIRES
                if c0 == UInt8(ord("r")) and _eq_ascii_lower_static(
                    name, "referer"
                ):
                    return Self.REFERER
                if c0 == UInt8(ord("t")) and _eq_ascii_lower_static(
                    name, "trailer"
                ):
                    return Self.TRAILER
                if c0 == UInt8(ord("u")) and _eq_ascii_lower_static(
                    name, "upgrade"
                ):
                    return Self.UPGRADE
            case 8:
                if c0 == UInt8(ord("i")) and _eq_ascii_lower_static(
                    name, "if-match"
                ):
                    return Self.IF_MATCH
                if c0 == UInt8(ord("i")) and _eq_ascii_lower_static(
                    name, "if-range"
                ):
                    return Self.IF_RANGE
                if c0 == UInt8(ord("l")) and _eq_ascii_lower_static(
                    name, "location"
                ):
                    return Self.LOCATION
            case 9:
                if c0 == UInt8(ord("f")) and _eq_ascii_lower_static(
                    name, "forwarded"
                ):
                    return Self.FORWARDED
            case 10:
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "connection"
                ):
                    return Self.CONNECTION
                if c0 == UInt8(ord("k")) and _eq_ascii_lower_static(
                    name, "keep-alive"
                ):
                    return Self.KEEP_ALIVE
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "set-cookie"
                ):
                    return Self.SET_COOKIE
                if c0 == UInt8(ord("u")) and _eq_ascii_lower_static(
                    name, "user-agent"
                ):
                    return Self.USER_AGENT
            case 11:
                if c0 == UInt8(ord("r")) and _eq_ascii_lower_static(
                    name, "retry-after"
                ):
                    return Self.RETRY_AFTER
            case 12:
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-type"
                ):
                    return Self.CONTENT_TYPE
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-request-id"
                ):
                    return Self.X_REQUEST_ID
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-csrf-token"
                ):
                    return Self.X_CSRF_TOKEN
            case 13:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "accept-ranges"
                ):
                    return Self.ACCEPT_RANGES
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "authorization"
                ):
                    return Self.AUTHORIZATION
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "cache-control"
                ):
                    return Self.CACHE_CONTROL
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-range"
                ):
                    return Self.CONTENT_RANGE
                if c0 == UInt8(ord("i")) and _eq_ascii_lower_static(
                    name, "if-none-match"
                ):
                    return Self.IF_NONE_MATCH
                if c0 == UInt8(ord("l")) and _eq_ascii_lower_static(
                    name, "last-modified"
                ):
                    return Self.LAST_MODIFIED
            case 14:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "accept-charset"
                ):
                    return Self.ACCEPT_CHARSET
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-length"
                ):
                    return Self.CONTENT_LENGTH
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "sec-fetch-site"
                ):
                    return Self.SEC_FETCH_SITE
            case 15:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "accept-encoding"
                ):
                    return Self.ACCEPT_ENCODING
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "accept-language"
                ):
                    return Self.ACCEPT_LANGUAGE
                if c0 == UInt8(ord("r")) and _eq_ascii_lower_static(
                    name, "referrer-policy"
                ):
                    return Self.REFERRER_POLICY
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-forwarded-for"
                ):
                    return Self.X_FORWARDED_FOR
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-frame-options"
                ):
                    return Self.X_FRAME_OPTIONS
            case 16:
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-encoding"
                ):
                    return Self.CONTENT_ENCODING
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-language"
                ):
                    return Self.CONTENT_LANGUAGE
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-location"
                ):
                    return Self.CONTENT_LOCATION
                if c0 == UInt8(ord("p")) and _eq_ascii_lower_static(
                    name, "proxy-connection"
                ):
                    return Self.PROXY_CONNECTION
                if c0 == UInt8(ord("w")) and _eq_ascii_lower_static(
                    name, "www-authenticate"
                ):
                    return Self.WWW_AUTHENTICATE
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-forwarded-host"
                ):
                    return Self.X_FORWARDED_HOST
            case 17:
                if c0 == UInt8(ord("i")) and _eq_ascii_lower_static(
                    name, "if-modified-since"
                ):
                    return Self.IF_MODIFIED_SINCE
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "sec-websocket-key"
                ):
                    return Self.SEC_WEBSOCKET_KEY
                if c0 == UInt8(ord("t")) and _eq_ascii_lower_static(
                    name, "transfer-encoding"
                ):
                    return Self.TRANSFER_ENCODING
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-forwarded-proto"
                ):
                    return Self.X_FORWARDED_PROTO
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-accel-buffering"
                ):
                    return Self.X_ACCEL_BUFFERING
            case 18:
                if c0 == UInt8(ord("p")) and _eq_ascii_lower_static(
                    name, "proxy-authenticate"
                ):
                    return Self.PROXY_AUTHENTICATE
            case 19:
                if c0 == UInt8(ord("c")) and _eq_ascii_lower_static(
                    name, "content-disposition"
                ):
                    return Self.CONTENT_DISPOSITION
                if c0 == UInt8(ord("i")) and _eq_ascii_lower_static(
                    name, "if-unmodified-since"
                ):
                    return Self.IF_UNMODIFIED_SINCE
                if c0 == UInt8(ord("p")) and _eq_ascii_lower_static(
                    name, "proxy-authorization"
                ):
                    return Self.PROXY_AUTHORIZATION
            case 20:
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "sec-websocket-accept"
                ):
                    return Self.SEC_WEBSOCKET_ACCEPT
            case 21:
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "sec-websocket-version"
                ):
                    return Self.SEC_WEBSOCKET_VERSION
            case 22:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-max-age"
                ):
                    return Self.ACCESS_CONTROL_MAX_AGE
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "sec-websocket-protocol"
                ):
                    return Self.SEC_WEBSOCKET_PROTOCOL
                if c0 == UInt8(ord("x")) and _eq_ascii_lower_static(
                    name, "x-content-type-options"
                ):
                    return Self.X_CONTENT_TYPE_OPTIONS
            case 24:
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "sec-websocket-extensions"
                ):
                    return Self.SEC_WEBSOCKET_EXTENSIONS
            case 25:
                if c0 == UInt8(ord("s")) and _eq_ascii_lower_static(
                    name, "strict-transport-security"
                ):
                    return Self.STRICT_TRANSPORT_SECURITY
            case 27:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-allow-origin"
                ):
                    return Self.ACCESS_CONTROL_ALLOW_ORIGIN
            case 28:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-allow-headers"
                ):
                    return Self.ACCESS_CONTROL_ALLOW_HEADERS
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-allow-methods"
                ):
                    return Self.ACCESS_CONTROL_ALLOW_METHODS
            case 29:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-expose-headers"
                ):
                    return Self.ACCESS_CONTROL_EXPOSE_HEADERS
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-request-method"
                ):
                    return Self.ACCESS_CONTROL_REQUEST_METHOD
            case 30:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-request-headers"
                ):
                    return Self.ACCESS_CONTROL_REQUEST_HEADERS
            case 32:
                if c0 == UInt8(ord("a")) and _eq_ascii_lower_static(
                    name, "access-control-allow-credentials"
                ):
                    return Self.ACCESS_CONTROL_ALLOW_CREDENTIALS
            case _:
                pass
        return Self.CUSTOM

    def write_to(self, mut writer: Some[Writer]):
        if self.code == 0:
            writer.write("custom")
        else:
            writer.write(self.as_static_string())


# ===-----------------------------------------------------------------------===#
# HeaderEntry
# ===-----------------------------------------------------------------------===#


struct HeaderEntry(
    Copyable, Defaultable, Deinitable, Equatable, Movable, Send, Writable
):
    """Single HTTP header field `(id, name, value)`.

    When `id != HeaderId.CUSTOM`, `name` is left empty (`Bytes()`) and derived
    from `id.as_static_bytes()` to eliminate slab refcounts on standard names.
    """

    var id: HeaderId
    var name: Bytes
    var value: Bytes

    @inline(.always)
    def __init__(out self):
        self.id = HeaderId.CUSTOM
        self.name = Bytes()
        self.value = Bytes()

    @inline(.always)
    def __init__(out self, id: HeaderId, var name: Bytes, var value: Bytes):
        self.id = id
        if id != HeaderId.CUSTOM:
            self.name = Bytes()
        else:
            self.name = name^
        self.value = value^

    @inline(.always)
    def name_bytes(self) -> Bytes:
        if self.id != HeaderId.CUSTOM:
            return self.id.as_static_bytes()
        return self.name.copy()

    @inline(.always)
    def name_span(self) -> Span[UInt8, origin_of(self)]:
        if self.id != HeaderId.CUSTOM:
            return (
                self.id.as_static_string()
                .as_bytes()
                .unsafe_origin_cast[origin_of(self)]()
            )
        return self.name.as_span().unsafe_origin_cast[origin_of(self)]()

    @inline(.always)
    def value_span(self) -> Span[UInt8, origin_of(self)]:
        return self.value.as_span().unsafe_origin_cast[origin_of(self)]()

    @inline(.always)
    def matches_id(self, id: HeaderId) -> Bool:
        return self.id == id and id != HeaderId.CUSTOM

    @inline(.always)
    def matches_name(self, name: Span[UInt8, _]) -> Bool:
        return _eq_ascii_ignore_case(self.name_span(), name)

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        if self.id != other.id:
            return False
        if self.id == HeaderId.CUSTOM:
            if not _eq_ascii_ignore_case(
                self.name.as_span(), other.name.as_span()
            ):
                return False
        return self.value == other.value

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            StringSpan(unsafe_from_utf8=self.name_span()),
            ": ",
            StringSpan(unsafe_from_utf8=self.value.as_span()),
        )


# ===-----------------------------------------------------------------------===#
# HeaderMap (12 Uninitialized Inline Slots + Overflow List)
# ===-----------------------------------------------------------------------===#


struct HeaderMap(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    Movable,
    Send,
    Sized,
    Writable,
):
    """Order-preserving multi-value HTTP header map with 12 `MaybeUninit` inline slots.

    Allocates zero heap memory for messages with `<= 12` headers, avoids zero-filling
    unused inline slots on construction, copies/moves only `0.._inline_len` live entries,
    and preserves duplicate headers (e.g. `Set-Cookie`) without comma-folding.
    """

    comptime INLINE_CAP: Int = 12

    var _inline: MaybeUninit[Array[HeaderEntry, Self.INLINE_CAP]]
    var _inline_len: Int
    var _overflow: List[HeaderEntry]

    @inline(.always)
    def __init__(out self):
        comptime assert (
            size_of[Array[HeaderEntry, Self.INLINE_CAP]]()
            == Self.INLINE_CAP * size_of[HeaderEntry]()
        )
        self._inline = MaybeUninit[Array[HeaderEntry, Self.INLINE_CAP]]()
        self._inline_len = 0
        self._overflow = List[HeaderEntry]()

    def __init__(out self, *, copy: Self):
        self._inline = MaybeUninit[Array[HeaderEntry, Self.INLINE_CAP]]()
        self._inline_len = copy._inline_len
        if len(copy._overflow) > 0:
            self._overflow = copy._overflow.copy()
        else:
            self._overflow = List[HeaderEntry]()
        var dst = self._inline_base_ptr()
        var src = copy._inline_base_ptr()
        for i in range(copy._inline_len):
            dst.unsafe_offset(i).unsafe_write(src.unsafe_offset(i)[].copy())

    def __init__(out self, *, deinit move: Self):
        self._inline = MaybeUninit[Array[HeaderEntry, Self.INLINE_CAP]]()
        self._inline_len = move._inline_len
        var src = (
            move._inline.unsafe_ptr()
            .unsafe_bitcast[HeaderEntry]()
            .unsafe_mut_cast[True]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        self._overflow = move._overflow^
        var dst = self._inline_base_ptr()
        for i in range(self._inline_len):
            dst.unsafe_offset(i).unsafe_write(
                src.unsafe_offset(i).unsafe_take_pointee()
            )
        forget_deinit(move._inline^)

    def __deinit__(deinit self):
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            base.unsafe_offset(i).unsafe_deinit_pointee()
        forget_deinit(self._inline^)

    @inline(.always)
    def _inline_base_ptr(
        ref self,
    ) -> MutPointer[HeaderEntry, MutUnsafeUntrackedOrigin]:
        return (
            self._inline.unsafe_ptr()
            .unsafe_bitcast[HeaderEntry]()
            .unsafe_mut_cast[True]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )

    @inline(.always)
    def __len__(self) -> Int:
        return self._inline_len + len(self._overflow)

    @inline(.always)
    def is_empty(self) -> Bool:
        return self._inline_len == 0

    def clear(mut self):
        """Clears all entries while retaining overflow capacity and releasing slab refcounts.
        """
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            base.unsafe_offset(i).unsafe_deinit_pointee()
        self._inline_len = 0
        self._overflow.clear()

    def copy_from(mut self, other: Self):
        """Copies all entries from `other`, reusing existing overflow capacity.
        """
        self.clear()
        self._inline_len = other._inline_len
        var dst = self._inline_base_ptr()
        var src = other._inline_base_ptr()
        for i in range(other._inline_len):
            dst.unsafe_offset(i).unsafe_write(src.unsafe_offset(i)[].copy())
        for i in range(len(other._overflow)):
            self._overflow.append(other._overflow[i].copy())

    @inline(.always)
    def entry_at(self, idx: Int) -> HeaderEntry:
        debug_assert(0 <= idx < len(self), "HeaderMap index out of bounds")
        if idx < self._inline_len:
            return self._inline_base_ptr().unsafe_offset(idx)[].copy()
        return self._overflow[idx - self._inline_len].copy()

    @inline(.always)
    def _entry_ref(ref self, idx: Int) -> ref[self] HeaderEntry:
        if idx < self._inline_len:
            return (
                self._inline_base_ptr()
                .unsafe_offset(idx)
                .unsafe_mut_cast[origin_of(self).mut]()
                .unsafe_origin_cast[origin_of(self)]()[]
            )
        return Pointer(
            to=self._overflow[idx - self._inline_len]
        ).unsafe_origin_cast[origin_of(self)]()[]

    @inline(.always)
    def __getitem__(ref self, idx: Int) -> ref[self] HeaderEntry:
        debug_assert(0 <= idx < len(self), "HeaderMap index out of bounds")
        return self._entry_ref(idx)

    @inline(.always)
    def append_validated(
        mut self, id: HeaderId, var name: Bytes, var value: Bytes
    ):
        """Appends a pre-validated `(id, name, value)` entry (hot path for Sans-I/O parsers).
        """
        var entry = HeaderEntry(id, name^, value^)
        if self._inline_len < Self.INLINE_CAP:
            self._inline_base_ptr().unsafe_offset(
                self._inline_len
            ).unsafe_write(entry^)
            self._inline_len += 1
        else:
            self._overflow.append(entry^)

    def append(mut self, var name: Bytes, var value: Bytes) raises HttpError:
        """Validates and appends a header without overwriting existing entries.
        """
        validate_header_name(name.as_span())
        validate_header_value(value.as_span())
        var id = HeaderId.from_span(name.as_span())
        if id != HeaderId.CUSTOM:
            self.append_validated(id, Bytes(), value^)
        else:
            self.append_validated(HeaderId.CUSTOM, name^, value^)

    def append(mut self, name: StringSpan, value: StringSpan) raises HttpError:
        var n_sp = name.as_bytes()
        var v_sp = value.as_bytes()
        validate_header_name(n_sp)
        validate_header_value(v_sp)
        var id = HeaderId.from_span(n_sp)
        if id != HeaderId.CUSTOM:
            self.append_validated(id, Bytes(), Bytes.copy_from(v_sp))
        else:
            self.append_validated(
                HeaderId.CUSTOM, Bytes.copy_from(n_sp), Bytes.copy_from(v_sp)
            )

    def append(
        mut self, name: StaticString, value: StaticString
    ) raises HttpError:
        var n_sp = name.as_bytes()
        var v_sp = value.as_bytes()
        validate_header_name(n_sp)
        validate_header_value(v_sp)
        var id = HeaderId.from_span(n_sp)
        if id != HeaderId.CUSTOM:
            self.append_validated(id, Bytes(), Bytes.from_static(value))
        else:
            self.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static(name),
                Bytes.from_static(value),
            )

    def append(mut self, id: HeaderId, var value: Bytes) raises HttpError:
        if id == HeaderId.CUSTOM:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_NAME,
                "cannot append HeaderId.CUSTOM without name",
            )
        validate_header_value(value.as_span())
        self.append_validated(id, Bytes(), value^)

    def append(mut self, id: HeaderId, value: StaticString) raises HttpError:
        if id == HeaderId.CUSTOM:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_NAME,
                "cannot append HeaderId.CUSTOM without name",
            )
        validate_header_value(value.as_bytes())
        self.append_validated(id, Bytes(), Bytes.from_static(value))

    def append(mut self, id: HeaderId, value: StringSpan) raises HttpError:
        if id == HeaderId.CUSTOM:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_NAME,
                "cannot append HeaderId.CUSTOM without name",
            )
        validate_header_value(value.as_bytes())
        self.append_validated(id, Bytes(), Bytes.copy_from(value.as_bytes()))

    def remove(mut self, id: HeaderId) -> Int:
        """Removes all entries matching `id`; returns number of removed entries.
        """
        if id == HeaderId.CUSTOM:
            return 0
        var base = self._inline_base_ptr()
        var removed = 0
        var write_inline = 0
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].id == id:
                base.unsafe_offset(i).unsafe_deinit_pointee()
                removed += 1
            else:
                if write_inline != i:
                    base.unsafe_offset(write_inline).unsafe_write(
                        base.unsafe_offset(i).unsafe_take_pointee()
                    )
                write_inline += 1

        var over_len = len(self._overflow)
        if over_len > 0:
            var over_base = self._overflow.unsafe_ptr().unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var write_over = 0
            for i in range(over_len):
                if over_base.unsafe_offset(i)[].id == id:
                    removed += 1
                else:
                    if write_inline < Self.INLINE_CAP:
                        base.unsafe_offset(write_inline).unsafe_write(
                            over_base.unsafe_offset(i).unsafe_take_pointee()
                        )
                        over_base.unsafe_offset(i).unsafe_write(HeaderEntry())
                        write_inline += 1
                    else:
                        if write_over != i:
                            var tmp = over_base.unsafe_offset(
                                i
                            ).unsafe_take_pointee()
                            over_base.unsafe_offset(i).unsafe_write(
                                HeaderEntry()
                            )
                            over_base.unsafe_offset(write_over)[] = tmp^
                        write_over += 1
            if write_over < over_len:
                self._overflow.shrink(write_over)
        self._inline_len = write_inline
        return removed

    def remove(mut self, name: Span[UInt8, _]) -> Int:
        var id = HeaderId.from_span(name)
        if id != HeaderId.CUSTOM:
            return self.remove(id)
        var base = self._inline_base_ptr()
        var removed = 0
        var write_inline = 0
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].matches_name(name):
                base.unsafe_offset(i).unsafe_deinit_pointee()
                removed += 1
            else:
                if write_inline != i:
                    base.unsafe_offset(write_inline).unsafe_write(
                        base.unsafe_offset(i).unsafe_take_pointee()
                    )
                write_inline += 1

        var over_len = len(self._overflow)
        if over_len > 0:
            var over_base = self._overflow.unsafe_ptr().unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var write_over = 0
            for i in range(over_len):
                if over_base.unsafe_offset(i)[].matches_name(name):
                    removed += 1
                else:
                    if write_inline < Self.INLINE_CAP:
                        base.unsafe_offset(write_inline).unsafe_write(
                            over_base.unsafe_offset(i).unsafe_take_pointee()
                        )
                        over_base.unsafe_offset(i).unsafe_write(HeaderEntry())
                        write_inline += 1
                    else:
                        if write_over != i:
                            var tmp = over_base.unsafe_offset(
                                i
                            ).unsafe_take_pointee()
                            over_base.unsafe_offset(i).unsafe_write(
                                HeaderEntry()
                            )
                            over_base.unsafe_offset(write_over)[] = tmp^
                        write_over += 1
            if write_over < over_len:
                self._overflow.shrink(write_over)
        self._inline_len = write_inline
        return removed

    @inline(.always)
    def remove(mut self, name: StringSpan) -> Int:
        return self.remove(name.as_bytes())

    def insert(mut self, var name: Bytes, var value: Bytes) raises HttpError:
        """Replaces all existing entries matching `name` with the new entry."""
        validate_header_name(name.as_span())
        validate_header_value(value.as_span())
        var id = HeaderId.from_span(name.as_span())
        if id != HeaderId.CUSTOM:
            _ = self.remove(id)
            self.append_validated(id, Bytes(), value^)
        else:
            _ = self.remove(name.as_span())
            self.append_validated(HeaderId.CUSTOM, name^, value^)

    def insert(mut self, name: StringSpan, value: StringSpan) raises HttpError:
        var n_sp = name.as_bytes()
        var v_sp = value.as_bytes()
        validate_header_name(n_sp)
        validate_header_value(v_sp)
        var id = HeaderId.from_span(n_sp)
        if id != HeaderId.CUSTOM:
            _ = self.remove(id)
            self.append_validated(id, Bytes(), Bytes.copy_from(v_sp))
        else:
            _ = self.remove(n_sp)
            self.append_validated(
                HeaderId.CUSTOM, Bytes.copy_from(n_sp), Bytes.copy_from(v_sp)
            )

    def insert(
        mut self, name: StaticString, value: StaticString
    ) raises HttpError:
        var n_sp = name.as_bytes()
        var v_sp = value.as_bytes()
        validate_header_name(n_sp)
        validate_header_value(v_sp)
        var id = HeaderId.from_span(n_sp)
        if id != HeaderId.CUSTOM:
            _ = self.remove(id)
            self.append_validated(id, Bytes(), Bytes.from_static(value))
        else:
            _ = self.remove(n_sp)
            self.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static(name),
                Bytes.from_static(value),
            )

    def insert(mut self, id: HeaderId, var value: Bytes) raises HttpError:
        if id == HeaderId.CUSTOM:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_NAME,
                "cannot insert HeaderId.CUSTOM without name",
            )
        validate_header_value(value.as_span())
        _ = self.remove(id)
        self.append_validated(id, Bytes(), value^)

    def insert(mut self, id: HeaderId, value: StaticString) raises HttpError:
        if id == HeaderId.CUSTOM:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_NAME,
                "cannot insert HeaderId.CUSTOM without name",
            )
        validate_header_value(value.as_bytes())
        _ = self.remove(id)
        self.append_validated(id, Bytes(), Bytes.from_static(value))

    def insert(mut self, id: HeaderId, value: StringSpan) raises HttpError:
        if id == HeaderId.CUSTOM:
            raise HttpError.simple(
                HttpErrorCode.INVALID_HEADER_NAME,
                "cannot insert HeaderId.CUSTOM without name",
            )
        validate_header_value(value.as_bytes())
        _ = self.remove(id)
        self.append_validated(id, Bytes(), Bytes.copy_from(value.as_bytes()))

    @inline(.always)
    def get(self, id: HeaderId) -> Optional[Bytes]:
        if id == HeaderId.CUSTOM:
            return None
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].id == id:
                return Optional(base.unsafe_offset(i)[].value.copy())
        for i in range(len(self._overflow)):
            if self._overflow[i].id == id:
                return Optional(self._overflow[i].value.copy())
        return None

    @inline(.always)
    def get(self, name: Span[UInt8, _]) -> Optional[Bytes]:
        var id = HeaderId.from_span(name)
        if id != HeaderId.CUSTOM:
            return self.get(id)
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].matches_name(name):
                return Optional(base.unsafe_offset(i)[].value.copy())
        for i in range(len(self._overflow)):
            if self._overflow[i].matches_name(name):
                return Optional(self._overflow[i].value.copy())
        return None

    @inline(.always)
    def get(self, name: StringSpan) -> Optional[Bytes]:
        return self.get(name.as_bytes())

    def get_span(
        ref self, id: HeaderId
    ) -> Optional[Span[UInt8, ImmOrigin(origin_of(self))]]:
        if id == HeaderId.CUSTOM:
            return None
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].id == id:
                return Optional(
                    base.unsafe_offset(i)[]
                    .value.as_span()
                    .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
                )
        for i in range(len(self._overflow)):
            if self._overflow[i].id == id:
                return Optional(
                    self._overflow[i]
                    .value.as_span()
                    .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
                )
        return None

    def get_span(
        ref self, name: Span[UInt8, _]
    ) -> Optional[Span[UInt8, ImmOrigin(origin_of(self))]]:
        var id = HeaderId.from_span(name)
        if id != HeaderId.CUSTOM:
            return self.get_span(id)
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].matches_name(name):
                return Optional(
                    base.unsafe_offset(i)[]
                    .value.as_span()
                    .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
                )
        for i in range(len(self._overflow)):
            if self._overflow[i].matches_name(name):
                return Optional(
                    self._overflow[i]
                    .value.as_span()
                    .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
                )
        return None

    @inline(.always)
    def get_span(
        ref self, name: StringSpan
    ) -> Optional[Span[UInt8, ImmOrigin(origin_of(self))]]:
        return self.get_span(name.as_bytes())

    @inline(.always)
    def contains(self, id: HeaderId) -> Bool:
        return Bool(self.get_span(id))

    @inline(.always)
    def contains(self, name: StringSpan) -> Bool:
        return Bool(self.get_span(name))

    def get_all_into(self, id: HeaderId, mut out: List[Bytes]):
        """Appends all values matching `id` into `out` without comma-folding."""
        if id == HeaderId.CUSTOM:
            return
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].id == id:
                out.append(base.unsafe_offset(i)[].value.copy())
        for i in range(len(self._overflow)):
            if self._overflow[i].id == id:
                out.append(self._overflow[i].value.copy())

    def get_all_into(self, name: Span[UInt8, _], mut out: List[Bytes]):
        var id = HeaderId.from_span(name)
        if id != HeaderId.CUSTOM:
            self.get_all_into(id, out)
            return
        var base = self._inline_base_ptr()
        for i in range(self._inline_len):
            if base.unsafe_offset(i)[].matches_name(name):
                out.append(base.unsafe_offset(i)[].value.copy())
        for i in range(len(self._overflow)):
            if self._overflow[i].matches_name(name):
                out.append(self._overflow[i].value.copy())

    @inline(.always)
    def get_all_into(self, name: StringSpan, mut out: List[Bytes]):
        self.get_all_into(name.as_bytes(), out)

    def __eq__(self, other: Self) -> Bool:
        var n = len(self)
        if n != len(other):
            return False
        for i in range(n):
            if self[i] != other[i]:
                return False
        return True

    def write_to(self, mut writer: Some[Writer]):
        writer.write("HeaderMap(")
        var n = len(self)
        for i in range(n):
            if i > 0:
                writer.write(", ")
            writer.write(self[i])
        writer.write(")")
