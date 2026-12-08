"""Compact HTTP/1.1 & HTTP/2 error types (`HttpError`, `HttpErrorCode`, `H2ErrorCode`)."""

from perno.core.error import IoError
from perno.core.traits import Send
from perno_tls.error import TlsError


# ===-----------------------------------------------------------------------===#
# H2ErrorCode (RFC 9113 Section 7)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct H2ErrorCode(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """RFC 9113 Section 7 32-bit HTTP/2 error codes."""

    var code: UInt32

    comptime NO_ERROR = Self(0x0)
    comptime PROTOCOL_ERROR = Self(0x1)
    comptime INTERNAL_ERROR = Self(0x2)
    comptime FLOW_CONTROL_ERROR = Self(0x3)
    comptime SETTINGS_TIMEOUT = Self(0x4)
    comptime STREAM_CLOSED = Self(0x5)
    comptime FRAME_SIZE_ERROR = Self(0x6)
    comptime REFUSED_STREAM = Self(0x7)
    comptime CANCEL = Self(0x8)
    comptime COMPRESSION_ERROR = Self(0x9)
    comptime CONNECT_ERROR = Self(0xA)
    comptime ENHANCE_YOUR_CALM = Self(0xB)
    comptime INADEQUATE_SECURITY = Self(0xC)
    comptime HTTP_1_1_REQUIRED = Self(0xD)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def name(self) -> StaticString:
        match self.code:
            case 0x0:
                return "NO_ERROR"
            case 0x1:
                return "PROTOCOL_ERROR"
            case 0x2:
                return "INTERNAL_ERROR"
            case 0x3:
                return "FLOW_CONTROL_ERROR"
            case 0x4:
                return "SETTINGS_TIMEOUT"
            case 0x5:
                return "STREAM_CLOSED"
            case 0x6:
                return "FRAME_SIZE_ERROR"
            case 0x7:
                return "REFUSED_STREAM"
            case 0x8:
                return "CANCEL"
            case 0x9:
                return "COMPRESSION_ERROR"
            case 0xA:
                return "CONNECT_ERROR"
            case 0xB:
                return "ENHANCE_YOUR_CALM"
            case 0xC:
                return "INADEQUATE_SECURITY"
            case 0xD:
                return "HTTP_1_1_REQUIRED"
            case _:
                return "UNKNOWN_H2_ERROR"

    def write_to(self, mut writer: Some[Writer]):
        writer.write("H2ErrorCode(", self.name(), ", 0x")
        writer.write(hex(self.code, prefix=""))
        writer.write(")")


# ===-----------------------------------------------------------------------===#
# HttpErrorCode
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct HttpErrorCode(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """Compact numeric HTTP protocol, framing, transport, and client error codes.
    """

    var code: Int32

    comptime OK = Self(0)
    comptime INVALID_METHOD = Self(1)
    comptime INVALID_URI = Self(2)
    comptime INVALID_VERSION = Self(3)
    comptime INVALID_STATUS = Self(4)
    comptime INVALID_HEADER_NAME = Self(5)
    comptime INVALID_HEADER_VALUE = Self(6)
    comptime INVALID_CONTENT_LENGTH = Self(7)
    comptime CONFLICTING_CONTENT_LENGTH = Self(8)
    comptime SMUGGLING_CL_TE = Self(9)
    comptime UNSUPPORTED_TRANSFER_ENCODING = Self(10)
    comptime HEADER_TOO_LARGE = Self(11)
    comptime TOO_MANY_HEADERS = Self(12)
    comptime URI_TOO_LONG = Self(13)
    comptime INCOMPLETE = Self(14)
    comptime BODY_TOO_LARGE = Self(15)
    comptime EXPECTATION_FAILED = Self(16)
    comptime PROTOCOL_ERROR = Self(17)
    comptime FLOW_CONTROL_ERROR = Self(18)
    comptime FRAME_SIZE_ERROR = Self(19)
    comptime COMPRESSION_ERROR = Self(20)
    comptime ENHANCE_YOUR_CALM = Self(21)
    comptime STREAM_CLOSED = Self(22)
    comptime REFUSED_STREAM = Self(23)
    comptime CANCEL = Self(24)
    comptime TIMEOUT = Self(25)
    comptime STOPPED = Self(26)
    comptime IO = Self(27)
    comptime TLS = Self(28)
    comptime TOO_MANY_REDIRECTS = Self(29)
    comptime NON_REPLAYABLE_REDIRECT_BODY = Self(30)
    comptime POOL_EXHAUSTED = Self(31)
    comptime CONNECTION_CLOSED = Self(32)
    comptime INVALID_CONFIG = Self(33)
    comptime INTERNAL_ERROR = Self(34)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def name(self) -> StaticString:
        match self.code:
            case 0:
                return "OK"
            case 1:
                return "INVALID_METHOD"
            case 2:
                return "INVALID_URI"
            case 3:
                return "INVALID_VERSION"
            case 4:
                return "INVALID_STATUS"
            case 5:
                return "INVALID_HEADER_NAME"
            case 6:
                return "INVALID_HEADER_VALUE"
            case 7:
                return "INVALID_CONTENT_LENGTH"
            case 8:
                return "CONFLICTING_CONTENT_LENGTH"
            case 9:
                return "SMUGGLING_CL_TE"
            case 10:
                return "UNSUPPORTED_TRANSFER_ENCODING"
            case 11:
                return "HEADER_TOO_LARGE"
            case 12:
                return "TOO_MANY_HEADERS"
            case 13:
                return "URI_TOO_LONG"
            case 14:
                return "INCOMPLETE"
            case 15:
                return "BODY_TOO_LARGE"
            case 16:
                return "EXPECTATION_FAILED"
            case 17:
                return "PROTOCOL_ERROR"
            case 18:
                return "FLOW_CONTROL_ERROR"
            case 19:
                return "FRAME_SIZE_ERROR"
            case 20:
                return "COMPRESSION_ERROR"
            case 21:
                return "ENHANCE_YOUR_CALM"
            case 22:
                return "STREAM_CLOSED"
            case 23:
                return "REFUSED_STREAM"
            case 24:
                return "CANCEL"
            case 25:
                return "TIMEOUT"
            case 26:
                return "STOPPED"
            case 27:
                return "IO"
            case 28:
                return "TLS"
            case 29:
                return "TOO_MANY_REDIRECTS"
            case 30:
                return "NON_REPLAYABLE_REDIRECT_BODY"
            case 31:
                return "POOL_EXHAUSTED"
            case 32:
                return "CONNECTION_CLOSED"
            case 33:
                return "INVALID_CONFIG"
            case 34:
                return "INTERNAL_ERROR"
            case _:
                return "UNKNOWN"

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name())


# ===-----------------------------------------------------------------------===#
# HttpError
# ===-----------------------------------------------------------------------===#


struct HttpError(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Structured HTTP error carrying compact codes and optional transport causes.
    """

    var code: HttpErrorCode
    var io_error: Optional[IoError]
    var tls_error: Optional[TlsError]
    var h2_error: Optional[H2ErrorCode]
    var message: StaticString
    var detail: String

    @inline(.always)
    def __init__(
        out self,
        code: HttpErrorCode,
        message: StaticString = "",
        io_error: Optional[IoError] = None,
        tls_error: Optional[TlsError] = None,
        h2_error: Optional[H2ErrorCode] = None,
        var detail: String = String(),
    ):
        self.code = code
        self.io_error = io_error
        self.tls_error = tls_error
        self.h2_error = h2_error
        self.message = message
        self.detail = detail^

    @staticmethod
    @inline(.always)
    def simple(code: HttpErrorCode, message: StaticString = "") -> Self:
        return Self(code=code, message=message)

    @staticmethod
    @inline(.always)
    def from_io_error(err: IoError, message: StaticString = "") -> Self:
        var code = HttpErrorCode.IO
        if err == IoError.TIMED_OUT:
            code = HttpErrorCode.TIMEOUT
        elif err == IoError.STOPPED:
            code = HttpErrorCode.STOPPED
        elif err == IoError.CANCELED:
            code = HttpErrorCode.CANCEL
        elif (
            err == IoError.EOF
            or err == IoError.CONNRESET
            or err == IoError.PIPE
        ):
            code = HttpErrorCode.CONNECTION_CLOSED
        return Self(code=code, message=message, io_error=Optional(err))

    @staticmethod
    @inline(.always)
    def from_tls_error(err: TlsError, message: StaticString = "") -> Self:
        var code = HttpErrorCode.TLS
        if err.is_io_error():
            if case .some(ioe) = err.as_io_error():
                return Self.from_io_error(ioe, message)
        return Self(code=code, message=message, tls_error=Optional(err))

    @staticmethod
    @inline(.always)
    def from_h2_error(err: H2ErrorCode, message: StaticString = "") -> Self:
        var code: HttpErrorCode
        match err.code:
            case == H2ErrorCode.FLOW_CONTROL_ERROR.code:
                code = HttpErrorCode.FLOW_CONTROL_ERROR
            case == H2ErrorCode.FRAME_SIZE_ERROR.code:
                code = HttpErrorCode.FRAME_SIZE_ERROR
            case == H2ErrorCode.COMPRESSION_ERROR.code:
                code = HttpErrorCode.COMPRESSION_ERROR
            case == H2ErrorCode.ENHANCE_YOUR_CALM.code:
                code = HttpErrorCode.ENHANCE_YOUR_CALM
            case == H2ErrorCode.STREAM_CLOSED.code:
                code = HttpErrorCode.STREAM_CLOSED
            case == H2ErrorCode.REFUSED_STREAM.code:
                code = HttpErrorCode.REFUSED_STREAM
            case == H2ErrorCode.CANCEL.code:
                code = HttpErrorCode.CANCEL
            case == H2ErrorCode.SETTINGS_TIMEOUT.code:
                code = HttpErrorCode.TIMEOUT
            case == H2ErrorCode.INTERNAL_ERROR.code:
                code = HttpErrorCode.INTERNAL_ERROR
            case _:
                code = HttpErrorCode.PROTOCOL_ERROR
        return Self(code=code, message=message, h2_error=Optional(err))

    @inline(.always)
    def is_incomplete(self) -> Bool:
        return self.code == HttpErrorCode.INCOMPLETE

    @inline(.always)
    def is_timeout(self) -> Bool:
        return self.code == HttpErrorCode.TIMEOUT

    @inline(.always)
    def is_stopped(self) -> Bool:
        return self.code == HttpErrorCode.STOPPED

    @inline(.always)
    def is_transient(self) -> Bool:
        if case .some(ioe) = self.io_error:
            return ioe.is_transient()
        if case .some(tlse) = self.tls_error:
            return tlse.is_transient()
        return self.code == HttpErrorCode.TIMEOUT

    @inline(.always)
    def to_h2_error(self) -> H2ErrorCode:
        if case .some(h2e) = self.h2_error:
            return h2e
        match self.code.code:
            case == HttpErrorCode.FLOW_CONTROL_ERROR.code:
                return H2ErrorCode.FLOW_CONTROL_ERROR
            case == HttpErrorCode.FRAME_SIZE_ERROR.code:
                return H2ErrorCode.FRAME_SIZE_ERROR
            case == HttpErrorCode.COMPRESSION_ERROR.code:
                return H2ErrorCode.COMPRESSION_ERROR
            case == HttpErrorCode.ENHANCE_YOUR_CALM.code:
                return H2ErrorCode.ENHANCE_YOUR_CALM
            case == HttpErrorCode.STREAM_CLOSED.code:
                return H2ErrorCode.STREAM_CLOSED
            case == HttpErrorCode.REFUSED_STREAM.code:
                return H2ErrorCode.REFUSED_STREAM
            case == HttpErrorCode.CANCEL.code:
                return H2ErrorCode.CANCEL
            case == HttpErrorCode.INTERNAL_ERROR.code:
                return H2ErrorCode.INTERNAL_ERROR
            case _:
                return H2ErrorCode.PROTOCOL_ERROR

    @inline(.always)
    def http_status_u16(self) -> UInt16:
        """Maps parse/validation errors to canonical HTTP/1.1 status codes."""
        match self.code.code:
            case == HttpErrorCode.URI_TOO_LONG.code:
                return 414
            case (
                == HttpErrorCode.HEADER_TOO_LARGE.code |
                == HttpErrorCode.TOO_MANY_HEADERS.code
            ):
                return 431
            case == HttpErrorCode.BODY_TOO_LARGE.code:
                return 413
            case == HttpErrorCode.EXPECTATION_FAILED.code:
                return 417
            case == HttpErrorCode.UNSUPPORTED_TRANSFER_ENCODING.code:
                return 501
            case (
                == HttpErrorCode.INVALID_METHOD.code |
                == HttpErrorCode.INVALID_URI.code |
                == HttpErrorCode.INVALID_HEADER_NAME.code |
                == HttpErrorCode.INVALID_HEADER_VALUE.code |
                == HttpErrorCode.INVALID_CONTENT_LENGTH.code |
                == HttpErrorCode.CONFLICTING_CONTENT_LENGTH.code |
                == HttpErrorCode.SMUGGLING_CL_TE.code |
                == HttpErrorCode.PROTOCOL_ERROR.code
            ):
                return 400
            case == HttpErrorCode.INVALID_VERSION.code:
                return 505
            case _:
                return 500

    def __eq__(self, other: Self) -> Bool:
        if self.code != other.code:
            return False
        if self.io_error != other.io_error:
            return False
        if self.tls_error != other.tls_error:
            return False
        if self.h2_error != other.h2_error:
            return False
        return True

    def write_to(self, mut writer: Some[Writer]):
        writer.write("HttpError(", self.code)
        if self.message.byte_length() > 0:
            writer.write(": ", self.message)
        if case .some(ioe) = self.io_error:
            writer.write(" [", ioe, "]")
        if case .some(tlse) = self.tls_error:
            writer.write(" [", tlse, "]")
        if case .some(h2e) = self.h2_error:
            writer.write(" [", h2e, "]")
        if self.detail.byte_length() > 0:
            writer.write(" (", self.detail, ")")
        writer.write(")")
