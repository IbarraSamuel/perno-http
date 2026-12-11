"""Error and RFC 6455 close-code types for `perno_ws`."""

from perno import IoError
from perno.spi import Send
from perno_compress import CompressError, CompressErrorCode
from perno_http import HttpError, HttpErrorCode


struct WsErrorCode(
    Copyable, Defaultable, Equatable, Send, TrivialRegisterPassable, Writable
):
    """Structured error classification for `perno_ws` operations."""

    var code: UInt16

    comptime OK = Self(0)
    comptime HANDSHAKE_FAILED = Self(1)
    comptime PROTOCOL_ERROR = Self(2)
    comptime INVALID_UTF8 = Self(3)
    comptime MESSAGE_TOO_BIG = Self(4)
    comptime COMPRESSION_ERROR = Self(5)
    comptime CLOSED = Self(6)
    comptime TIMEOUT = Self(7)
    comptime CANCELED = Self(8)
    comptime IO = Self(9)
    comptime HTTP = Self(10)
    comptime INVALID_URI = Self(11)
    comptime INVALID_CONFIG = Self(12)
    comptime INTERNAL = Self(13)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def __init__(out self, code: UInt16):
        self.code = code

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.code == other.code

    def as_static_string(self) -> StaticString:
        if self.code == 0:
            return "OK"
        if self.code == 1:
            return "HANDSHAKE_FAILED"
        if self.code == 2:
            return "PROTOCOL_ERROR"
        if self.code == 3:
            return "INVALID_UTF8"
        if self.code == 4:
            return "MESSAGE_TOO_BIG"
        if self.code == 5:
            return "COMPRESSION_ERROR"
        if self.code == 6:
            return "CLOSED"
        if self.code == 7:
            return "TIMEOUT"
        if self.code == 8:
            return "CANCELED"
        if self.code == 9:
            return "IO"
        if self.code == 10:
            return "HTTP"
        if self.code == 11:
            return "INVALID_URI"
        if self.code == 12:
            return "INVALID_CONFIG"
        return "INTERNAL"

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_static_string())


struct WsError(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Structured WebSocket error (`Send + Copyable`)."""

    var code: WsErrorCode
    var close_code: Optional[UInt16]
    var io_error: Optional[IoError]
    var http_status: Optional[UInt16]
    var message: StaticString

    @inline(.always)
    def __init__(
        out self,
        code: WsErrorCode,
        message: StaticString = "",
        close_code: Optional[UInt16] = None,
        io_error: Optional[IoError] = None,
        http_status: Optional[UInt16] = None,
    ):
        self.code = code
        self.close_code = close_code
        self.io_error = io_error
        self.http_status = http_status
        self.message = message

    @staticmethod
    @inline(.always)
    def simple(
        code: WsErrorCode,
        message: StaticString = "",
        close_code: Optional[UInt16] = None,
    ) -> Self:
        return Self(code=code, message=message, close_code=close_code)

    @staticmethod
    def from_io_error(
        err: IoError, message: StaticString = "websocket io error"
    ) -> Self:
        if err == IoError.TIMED_OUT:
            return Self(
                code=WsErrorCode.TIMEOUT,
                message=message,
                io_error=Optional(err),
            )
        if err == IoError.STOPPED or err == IoError.CANCELED:
            return Self(
                code=WsErrorCode.CANCELED,
                message=message,
                io_error=Optional(err),
            )
        return Self(
            code=WsErrorCode.IO,
            message=message,
            io_error=Optional(err),
        )

    @staticmethod
    def from_http_error(
        err: HttpError, message: StaticString = "websocket http error"
    ) -> Self:
        if err.code == HttpErrorCode.TIMEOUT:
            return Self(
                code=WsErrorCode.TIMEOUT,
                message=err.message if err.message.byte_length()
                > 0 else message,
                io_error=err.io_error,
            )
        if (
            err.code == HttpErrorCode.STOPPED
            or err.code == HttpErrorCode.CANCEL
        ):
            return Self(
                code=WsErrorCode.CANCELED,
                message=err.message if err.message.byte_length()
                > 0 else message,
                io_error=err.io_error,
            )
        if err.code == HttpErrorCode.INVALID_URI:
            return Self(
                code=WsErrorCode.INVALID_URI,
                message=err.message if err.message.byte_length()
                > 0 else message,
                io_error=err.io_error,
            )
        return Self(
            code=WsErrorCode.HTTP,
            message=err.message if err.message.byte_length() > 0 else message,
            io_error=err.io_error,
        )

    @staticmethod
    def from_compress_error(err: CompressError) -> Self:
        if (
            err.code == CompressErrorCode.OUTPUT_TOO_LARGE
            or err.code == CompressErrorCode.DECOMPRESSION_BOMB
        ):
            return Self(
                code=WsErrorCode.MESSAGE_TOO_BIG,
                message=err.message,
                close_code=Optional(WsCloseCode.MESSAGE_TOO_BIG),
            )
        return Self(
            code=WsErrorCode.COMPRESSION_ERROR,
            message=err.message,
            close_code=Optional(WsCloseCode.PROTOCOL_ERROR),
        )

    def to_http_error(self) -> HttpError:
        if self.code == WsErrorCode.TIMEOUT:
            return HttpError.simple(HttpErrorCode.TIMEOUT, self.message)
        if self.code == WsErrorCode.CANCELED:
            return HttpError.simple(HttpErrorCode.STOPPED, self.message)
        if self.code == WsErrorCode.IO and Bool(self.io_error):
            return HttpError.from_io_error(self.io_error.value(), self.message)
        return HttpError.simple(HttpErrorCode.PROTOCOL_ERROR, self.message)

    def __eq__(self, other: Self) -> Bool:
        return (
            self.code == other.code
            and self.close_code == other.close_code
            and self.io_error == other.io_error
            and self.http_status == other.http_status
            and self.message == other.message
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write("WsError(", self.code)
        if case .some(cc) = self.close_code:
            writer.write(", close=", cc)
        if case .some(st) = self.http_status:
            writer.write(", status=", st)
        if self.message.byte_length() > 0:
            writer.write(", ", self.message)
        writer.write(")")


struct WsCloseCode(
    Copyable, Defaultable, Equatable, Send, TrivialRegisterPassable, Writable
):
    """RFC 6455 WebSocket close status codes and wire validation."""

    var code: UInt16

    comptime NORMAL: UInt16 = 1000
    comptime GOING_AWAY: UInt16 = 1001
    comptime PROTOCOL_ERROR: UInt16 = 1002
    comptime UNSUPPORTED_DATA: UInt16 = 1003
    comptime NO_STATUS_RECEIVED: UInt16 = 1005
    comptime ABNORMAL_CLOSURE: UInt16 = 1006
    comptime INVALID_PAYLOAD: UInt16 = 1007
    comptime POLICY_VIOLATION: UInt16 = 1008
    comptime MESSAGE_TOO_BIG: UInt16 = 1009
    comptime MANDATORY_EXTENSION: UInt16 = 1010
    comptime INTERNAL_ERROR: UInt16 = 1011
    comptime SERVICE_RESTART: UInt16 = 1012
    comptime TRY_AGAIN_LATER: UInt16 = 1013
    comptime BAD_GATEWAY: UInt16 = 1014
    comptime TLS_HANDSHAKE: UInt16 = 1015

    @inline(.always)
    def __init__(out self):
        self.code = Self.NORMAL

    @inline(.always)
    def __init__(out self, code: UInt16):
        self.code = code

    @staticmethod
    @inline(.always)
    def is_valid_wire_code(code: UInt16) -> Bool:
        """Returns True iff `code` is valid in an RFC 6455 §7.4.2 Close frame payload.

        Valid wire ranges: 1000-1003, 1007-1014, 3000-4999.
        """
        if code >= 1000 and code <= 1003:
            return True
        if code >= 1007 and code <= 1014:
            return True
        if code >= 3000 and code <= 4999:
            return True
        return False

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.code)


@fieldwise_init
struct WsCodecError(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """Protocol/UTF-8/size/compression violation detected by `WsFrameCodec`."""

    var close_code: UInt16
    var ws_code: WsErrorCode
    var message: StaticString

    @inline(.always)
    def to_ws_error(self) -> WsError:
        return WsError(
            code=self.ws_code,
            message=self.message,
            close_code=Optional(self.close_code),
        )

    def __eq__(self, other: Self) -> Bool:
        return (
            self.close_code == other.close_code
            and self.ws_code == other.ws_code
            and self.message == other.message
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write("WsCodecError(", self.close_code, ", ", self.message, ")")
