"""HTTP protocol version (`Version`: HTTP/1.0, HTTP/1.1, HTTP/2.0)."""

from perno.core.traits import Send


@fieldwise_init
struct Version(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """HTTP wire protocol version (`TrivialRegisterPassable`, 1 byte)."""

    var _code: UInt8

    comptime HTTP_1_0 = Self(10)
    comptime HTTP_1_1 = Self(11)
    comptime HTTP_2_0 = Self(20)

    @inline(.always)
    def __init__(out self):
        self._code = 11

    @inline(.always)
    def as_static_string(self) -> StaticString:
        if self._code == 10:
            return "HTTP/1.0"
        if self._code == 20:
            return "HTTP/2.0"
        return "HTTP/1.1"

    @inline(.always)
    def is_http1(self) -> Bool:
        return self._code == 10 or self._code == 11

    @inline(.always)
    def is_http10(self) -> Bool:
        return self._code == 10

    @inline(.always)
    def is_http11(self) -> Bool:
        return self._code == 11

    @inline(.always)
    def is_http2(self) -> Bool:
        return self._code == 20

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_static_string())
