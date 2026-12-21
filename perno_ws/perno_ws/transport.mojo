"""Zero-vtable WebSocket transport unifying HTTP/1.1 `UpgradedIo` and RFC 8441 HTTP/2 `H2StreamIo`."""

from std.collections import Span

from perno import Duration, IoError, StopToken
from perno.spi import Io
from perno_http import UpgradedIo, UpgradedReadHalf, UpgradedWriteHalf
from perno_http.spi import H2StreamIo, H2StreamReadHalf, H2StreamWriteHalf


struct WsReadTransport(Deinitable, Movable):
    """Zero-vtable read half unifying `UpgradedReadHalf` (H1) and `H2StreamReadHalf` (H2).
    """

    var _is_h2: Bool
    var _h1: Optional[UpgradedReadHalf]
    var _h2: Optional[H2StreamReadHalf]

    def __init__(out self, var h1: UpgradedReadHalf):
        self._is_h2 = False
        self._h1 = Optional(h1^)
        self._h2 = None

    def __init__(out self, var h2: H2StreamReadHalf):
        self._is_h2 = True
        self._h1 = None
        self._h2 = Optional(h2^)

    def __init__(out self, *, deinit move: Self):
        self._is_h2 = move._is_h2
        self._h1 = move._h1^
        self._h2 = move._h2^

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._is_h2

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._is_h2:
            if not self._h2:
                return 0
            return self._h2.value().read_with(
                io, buf, timeout=timeout, stop_token=stop_token
            )
        if not self._h1:
            return 0
        return self._h1.value().read_with(io, buf, timeout, stop_token)

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().close(io)
        elif self._h1:
            self._h1.unsafe_take().close(io)

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().close_with(io, timeout, stop_token)
        elif self._h1:
            var h1 = self._h1.unsafe_take()
            if stop_token.stop_requested():
                h1^.abort(io)
                return
            if case .some(t) = timeout:
                if t.as_ns() == 0:
                    h1^.abort(io)
                    return
                h1.set_io_timeout(timeout)
            h1^.close(io)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().abort(io)
        elif self._h1:
            self._h1.unsafe_take().abort(io)


struct WsWriteTransport(Deinitable, Movable):
    """Zero-vtable write half unifying `UpgradedWriteHalf` (H1) and `H2StreamWriteHalf` (H2).
    """

    var _is_h2: Bool
    var _h1: Optional[UpgradedWriteHalf]
    var _h2: Optional[H2StreamWriteHalf]

    def __init__(out self, var h1: UpgradedWriteHalf):
        self._is_h2 = False
        self._h1 = Optional(h1^)
        self._h2 = None

    def __init__(out self, var h2: H2StreamWriteHalf):
        self._is_h2 = True
        self._h1 = None
        self._h2 = Optional(h2^)

    def __init__(out self, *, deinit move: Self):
        self._is_h2 = move._is_h2
        self._h1 = move._h1^
        self._h2 = move._h2^

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._is_h2

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._is_h2:
            if not self._h2:
                raise IoError.PIPE
            self._h2.value().write_all(
                io, data, timeout=timeout, stop_token=stop_token
            )
            return
        if not self._h1:
            raise IoError.PIPE
        self._h1.value().write_all(
            io, data, timeout=timeout, stop_token=stop_token
        )

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().close(io)
        elif self._h1:
            self._h1.unsafe_take().close(io)

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().close_with(io, timeout, stop_token)
        elif self._h1:
            var h1 = self._h1.unsafe_take()
            if stop_token.stop_requested():
                h1^.abort(io)
                return
            if case .some(t) = timeout:
                if t.as_ns() == 0:
                    h1^.abort(io)
                    return
                h1.set_io_timeout(timeout)
            h1^.close(io)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().abort(io)
        elif self._h1:
            self._h1.unsafe_take().abort(io)


struct WsTransport(Deinitable, Movable):
    """Zero-vtable full-duplex transport unifying HTTP/1.1 `UpgradedIo` and HTTP/2 `H2StreamIo`.
    """

    var _is_h2: Bool
    var _h1: Optional[UpgradedIo]
    var _h2: Optional[H2StreamIo]

    def __init__(out self, var h1: UpgradedIo):
        self._is_h2 = False
        self._h1 = Optional(h1^)
        self._h2 = None

    def __init__(out self, var h2: H2StreamIo):
        self._is_h2 = True
        self._h1 = None
        self._h2 = Optional(h2^)

    def __init__(out self, *, deinit move: Self):
        self._is_h2 = move._is_h2
        self._h1 = move._h1^
        self._h2 = move._h2^

    @staticmethod
    @inline(.always)
    def from_h1(var stream: UpgradedIo) -> Self:
        return Self(stream^)

    @staticmethod
    @inline(.always)
    def from_h2(var stream: H2StreamIo) -> Self:
        return Self(stream^)

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._is_h2

    @inline(.always)
    def is_tls(self) -> Bool:
        if self._is_h2:
            if case .some(ref s) = self._h2:
                if case .some(ref ci) = s.connection_info():
                    return ci.is_tls()
            return False
        if case .some(ref s) = self._h1:
            return s.is_tls()
        return False

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._is_h2:
            if not self._h2:
                return 0
            return self._h2.value().read_with(
                io, buf, timeout=timeout, stop_token=stop_token
            )
        if not self._h1:
            return 0
        return self._h1.value().read_with(io, buf, timeout, stop_token)

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._is_h2:
            if not self._h2:
                raise IoError.PIPE
            self._h2.value().write_all(
                io, data, timeout=timeout, stop_token=stop_token
            )
            return
        if not self._h1:
            raise IoError.PIPE
        self._h1.value().write_all(
            io, data, timeout=timeout, stop_token=stop_token
        )

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises IoError -> Tuple[
        WsReadTransport, WsWriteTransport
    ]:
        if self._is_h2:
            if not self._h2:
                raise IoError.PIPE
            var r2, w2 = self._h2.unsafe_take().into_split(io)
            return (WsReadTransport(r2^), WsWriteTransport(w2^))
        if not self._h1:
            raise IoError.PIPE
        var r1, w1 = self._h1.unsafe_take().into_split(io)
        return (WsReadTransport(r1^), WsWriteTransport(w1^))

    def close[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().close_with(io, timeout, stop_token)
        elif self._h1:
            var h1 = self._h1.unsafe_take()
            if stop_token.stop_requested():
                h1^.abort(io)
                return
            if case .some(t) = timeout:
                if t.as_ns() == 0:
                    h1^.abort(io)
                    return
                h1.set_io_timeout(timeout)
            h1^.close(io, timeout)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_h2:
            if self._h2:
                self._h2.unsafe_take().abort(io)
        elif self._h1:
            self._h1.unsafe_take().abort(io)
