"""Validated HTTP `StatusCode` (`100..=599`, `TrivialRegisterPassable`) & IANA reason phrases."""

from perno.core.traits import Send
from perno_http.error import HttpError, HttpErrorCode


@fieldwise_init
struct StatusCode(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """HTTP response status code (`100..=599`, 2 bytes)."""

    var code: UInt16

    # 1xx Informational
    comptime CONTINUE = Self(100)
    comptime SWITCHING_PROTOCOLS = Self(101)
    comptime PROCESSING = Self(102)
    comptime EARLY_HINTS = Self(103)

    # 2xx Success
    comptime OK = Self(200)
    comptime CREATED = Self(201)
    comptime ACCEPTED = Self(202)
    comptime NON_AUTHORITATIVE_INFORMATION = Self(203)
    comptime NO_CONTENT = Self(204)
    comptime RESET_CONTENT = Self(205)
    comptime PARTIAL_CONTENT = Self(206)
    comptime MULTI_STATUS = Self(207)

    # 3xx Redirection
    comptime MULTIPLE_CHOICES = Self(300)
    comptime MOVED_PERMANENTLY = Self(301)
    comptime FOUND = Self(302)
    comptime SEE_OTHER = Self(303)
    comptime NOT_MODIFIED = Self(304)
    comptime TEMPORARY_REDIRECT = Self(307)
    comptime PERMANENT_REDIRECT = Self(308)

    # 4xx Client Error
    comptime BAD_REQUEST = Self(400)
    comptime UNAUTHORIZED = Self(401)
    comptime PAYMENT_REQUIRED = Self(402)
    comptime FORBIDDEN = Self(403)
    comptime NOT_FOUND = Self(404)
    comptime METHOD_NOT_ALLOWED = Self(405)
    comptime NOT_ACCEPTABLE = Self(406)
    comptime PROXY_AUTHENTICATION_REQUIRED = Self(407)
    comptime REQUEST_TIMEOUT = Self(408)
    comptime CONFLICT = Self(409)
    comptime GONE = Self(410)
    comptime LENGTH_REQUIRED = Self(411)
    comptime PRECONDITION_FAILED = Self(412)
    comptime PAYLOAD_TOO_LARGE = Self(413)
    comptime URI_TOO_LONG = Self(414)
    comptime UNSUPPORTED_MEDIA_TYPE = Self(415)
    comptime RANGE_NOT_SATISFIABLE = Self(416)
    comptime EXPECTATION_FAILED = Self(417)
    comptime IM_A_TEAPOT = Self(418)
    comptime MISDIRECTED_REQUEST = Self(421)
    comptime UNPROCESSABLE_CONTENT = Self(422)
    comptime UPGRADE_REQUIRED = Self(426)
    comptime PRECONDITION_REQUIRED = Self(428)
    comptime TOO_MANY_REQUESTS = Self(429)
    comptime REQUEST_HEADER_FIELDS_TOO_LARGE = Self(431)
    comptime UNAVAILABLE_FOR_LEGAL_REASONS = Self(451)

    # 5xx Server Error
    comptime INTERNAL_SERVER_ERROR = Self(500)
    comptime NOT_IMPLEMENTED = Self(501)
    comptime BAD_GATEWAY = Self(502)
    comptime SERVICE_UNAVAILABLE = Self(503)
    comptime GATEWAY_TIMEOUT = Self(504)
    comptime HTTP_VERSION_NOT_SUPPORTED = Self(505)
    comptime INSUFFICIENT_STORAGE = Self(507)
    comptime LOOP_DETECTED = Self(508)
    comptime NETWORK_AUTHENTICATION_REQUIRED = Self(511)

    @inline(.always)
    def __init__(out self):
        self.code = 200

    @staticmethod
    @inline(.always)
    def from_u16(code: UInt16) raises HttpError -> Self:
        if code < 100 or code > 599:
            raise HttpError.simple(
                HttpErrorCode.INVALID_STATUS,
                "status code must be in range 100..=599",
            )
        return Self(code)

    @staticmethod
    @inline(.always)
    def from_int(code: Int) raises HttpError -> Self:
        if code < 100 or code > 599:
            raise HttpError.simple(
                HttpErrorCode.INVALID_STATUS,
                "status code must be in range 100..=599",
            )
        return Self(UInt16(code))

    @inline(.always)
    def as_u16(self) -> UInt16:
        return self.code

    @inline(.always)
    def as_int(self) -> Int:
        return Int(self.code)

    @inline(.always)
    def is_informational(self) -> Bool:
        return self.code >= 100 and self.code < 200

    @inline(.always)
    def is_success(self) -> Bool:
        return self.code >= 200 and self.code < 300

    @inline(.always)
    def is_redirection(self) -> Bool:
        return self.code >= 300 and self.code < 400

    @inline(.always)
    def is_client_error(self) -> Bool:
        return self.code >= 400 and self.code < 500

    @inline(.always)
    def is_server_error(self) -> Bool:
        return self.code >= 500 and self.code < 600

    @inline(.always)
    def must_omit_body(self) -> Bool:
        """Returns `True` per RFC 9112 Section 6.3 when response must carry no body.
        """
        return self.is_informational() or self.code == 204 or self.code == 304

    @inline(.always)
    def reason_phrase(self) -> StaticString:
        match self.code:
            case 100:
                return "Continue"
            case 101:
                return "Switching Protocols"
            case 102:
                return "Processing"
            case 103:
                return "Early Hints"
            case 200:
                return "OK"
            case 201:
                return "Created"
            case 202:
                return "Accepted"
            case 203:
                return "Non-Authoritative Information"
            case 204:
                return "No Content"
            case 205:
                return "Reset Content"
            case 206:
                return "Partial Content"
            case 207:
                return "Multi-Status"
            case 300:
                return "Multiple Choices"
            case 301:
                return "Moved Permanently"
            case 302:
                return "Found"
            case 303:
                return "See Other"
            case 304:
                return "Not Modified"
            case 307:
                return "Temporary Redirect"
            case 308:
                return "Permanent Redirect"
            case 400:
                return "Bad Request"
            case 401:
                return "Unauthorized"
            case 402:
                return "Payment Required"
            case 403:
                return "Forbidden"
            case 404:
                return "Not Found"
            case 405:
                return "Method Not Allowed"
            case 406:
                return "Not Acceptable"
            case 407:
                return "Proxy Authentication Required"
            case 408:
                return "Request Timeout"
            case 409:
                return "Conflict"
            case 410:
                return "Gone"
            case 411:
                return "Length Required"
            case 412:
                return "Precondition Failed"
            case 413:
                return "Content Too Large"
            case 414:
                return "URI Too Long"
            case 415:
                return "Unsupported Media Type"
            case 416:
                return "Range Not Satisfiable"
            case 417:
                return "Expectation Failed"
            case 418:
                return "I'm a teapot"
            case 421:
                return "Misdirected Request"
            case 422:
                return "Unprocessable Content"
            case 426:
                return "Upgrade Required"
            case 428:
                return "Precondition Required"
            case 429:
                return "Too Many Requests"
            case 431:
                return "Request Header Fields Too Large"
            case 451:
                return "Unavailable For Legal Reasons"
            case 500:
                return "Internal Server Error"
            case 501:
                return "Not Implemented"
            case 502:
                return "Bad Gateway"
            case 503:
                return "Service Unavailable"
            case 504:
                return "Gateway Timeout"
            case 505:
                return "HTTP Version Not Supported"
            case 507:
                return "Insufficient Storage"
            case 508:
                return "Loop Detected"
            case 511:
                return "Network Authentication Required"
            case _:
                return ""

    def write_to(self, mut writer: Some[Writer]):
        var phrase = self.reason_phrase()
        if phrase.byte_length() > 0:
            writer.write(self.code, " ", phrase)
        else:
            writer.write(self.code)
