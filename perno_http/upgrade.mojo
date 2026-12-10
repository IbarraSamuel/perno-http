"""Raw HTTP/1.1 `Upgrade` / `CONNECT` transport handoff (`UpgradedIo`, split halves, and linear `Closing*` guards)."""

from std.collections import Span
from std.memory import MutPointer, Pointer

from perno import Duration, IoError, SockAddr, StopToken, TcpStream
from perno.bytes import BufChain, Bytes
from perno.spi import (
    AsyncClose,
    AsyncRead,
    AsyncWrite,
    AsyncWriteVectored,
    Io,
    OwnedReadHalf,
    OwnedWriteHalf,
    SplittableStream,
    iovec,
)
from perno_tls import (
    MaybeTlsReadHalf,
    MaybeTlsStream,
    MaybeTlsWriteHalf,
    TlsConnectionInfo,
    TlsError,
    TlsErrorContext,
)


# ===-----------------------------------------------------------------------===#
# UpgradedIo (Drains Pre-Buffered Parser Bytes Before Reading Transport)
# ===-----------------------------------------------------------------------===#


struct UpgradedIo(
    AsyncClose,
    AsyncRead,
    AsyncWrite,
    AsyncWriteVectored,
    Deinitable,
    Movable,
    SplittableStream,
):
    """Raw bidirectional stream returned after HTTP/1.1 `101 Switching Protocols` or `CONNECT`.

    Drains any already-buffered bytes (`prebuf` from `ConnReadSlab`) before
    reading from the underlying `MaybeTlsStream[TcpStream]`, and supports
    `into_split(io)` / `reunite()`, `read_with`/`write_with`, plus linear
    `ClosingUpgradedIo`.
    """

    comptime ReadHalf = UpgradedReadHalf
    comptime WriteHalf = UpgradedWriteHalf

    var stream: MaybeTlsStream[TcpStream]
    var prebuf: Bytes

    def __init__(
        out self,
        var stream: MaybeTlsStream[TcpStream],
        var prebuf: Bytes = Bytes(),
    ):
        self.stream = stream^
        self.prebuf = prebuf^

    def __init__(out self, *, deinit move: Self):
        self.stream = move.stream^
        self.prebuf = move.prebuf^

    @inline(.always)
    def prebuffered_len(self) -> Int:
        return len(self.prebuf)

    @inline(.always)
    def is_tls(self) -> Bool:
        return self.stream.is_tls()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self.stream.is_poisoned()

    @inline(.always)
    def is_closed(self) -> Bool:
        return self.stream.is_closed()

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self.stream.last_tls_error()

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "upgrade"
    ) -> TlsErrorContext:
        return self.stream.last_error_context(op)

    @inline(.always)
    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
        return self.stream.connection_info()

    @inline(.always)
    def fd(self) -> Int32:
        return self.stream.fd()

    @inline(.always)
    def peer_addr[I: Io](self, mut io: I) raises IoError -> SockAddr:
        return self.stream.peer_addr(io)

    @inline(.always)
    def local_addr[I: Io](self, mut io: I) raises IoError -> SockAddr:
        return self.stream.local_addr(io)

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return len(self.prebuf) == 0 and self.stream.is_read_eof()

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self.stream.set_io_timeout(timeout)

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        var dst_len = len(buf)
        if dst_len == 0:
            return 0
        var pre_len = len(self.prebuf)
        if pre_len > 0:
            var take = pre_len if pre_len <= dst_len else dst_len
            buf.unsafe_subspan(offset=0, length=take).copy_from(
                self.prebuf.as_span().unsafe_subspan(offset=0, length=take)
            )
            self.prebuf.advance(take)
            return take
        return self.stream.read(io, buf)

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        """Reads prebuffered bytes first, then reads from the underlying transport with `timeout` and `stop_token`.
        """
        if stop_token.stop_requested():
            raise IoError.STOPPED
        var dst_len = len(buf)
        if dst_len == 0:
            return 0
        var pre_len = len(self.prebuf)
        if pre_len > 0:
            var take = pre_len if pre_len <= dst_len else dst_len
            buf.unsafe_subspan(offset=0, length=take).copy_from(
                self.prebuf.as_span().unsafe_subspan(offset=0, length=take)
            )
            self.prebuf.advance(take)
            return take
        return self.stream.read_with(io, buf, timeout, stop_token)

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self.stream.write(io, data)

    @inline(.always)
    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self.stream.write_with(io, data, timeout, stop_token)

    @inline(.always)
    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self.stream.write_all(io, data, timeout, stop_token)

    @inline(.always)
    def write_vectored[
        I: Io
    ](mut self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        return self.stream.write_vectored(io, iovs)

    @inline(.always)
    def write_chain[
        I: Io
    ](mut self, mut io: I, mut chain: BufChain) raises IoError -> Int:
        return self.stream.write_chain(io, chain)

    @inline(.always)
    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self.stream.write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_chain_with[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self.stream.write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def flush[I: Io](mut self, mut io: I) raises IoError:
        self.stream.flush(io)

    @inline(.always)
    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        self.stream.shutdown_write(io)

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises IoError -> Tuple[
        UpgradedReadHalf, UpgradedWriteHalf
    ]:
        """Splits into independent owned read/write halves via `SplittableStream` (`alloc_spy == 0`).
        """
        var r_half, w_half = self.stream^.into_split(io)
        return (
            UpgradedReadHalf(r_half^, self.prebuf^),
            UpgradedWriteHalf(w_half^),
        )

    @inline(.always)
    def close[I: Io](deinit self, mut io: I) raises IoError:
        self.stream^.close(io)

    @inline(.always)
    def close[
        I: Io
    ](deinit self, mut io: I, close_timeout: Optional[Duration]) raises IoError:
        self.stream^.close(io, close_timeout)

    @inline(.always)
    def abort[I: Io](deinit self, mut io: I):
        self.stream^.abort(io)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingUpgradedIo[
        io_origin=io_origin, I=I
    ]:
        return ClosingUpgradedIo[io_origin=io_origin, I=I](self^, io)


# ===-----------------------------------------------------------------------===#
# UpgradedReadHalf / UpgradedWriteHalf
# ===-----------------------------------------------------------------------===#


struct UpgradedReadHalf(AsyncClose, AsyncRead, Deinitable, Movable):
    """Read half of a split `UpgradedIo`, draining `prebuf` before `MaybeTlsReadHalf`.
    """

    var _half: MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf]
    var prebuf: Bytes

    def __init__(
        out self,
        var half: MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf],
        var prebuf: Bytes = Bytes(),
    ):
        self._half = half^
        self.prebuf = prebuf^

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^
        self.prebuf = move.prebuf^

    @inline(.always)
    def prebuffered_len(self) -> Int:
        return len(self.prebuf)

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._half.is_tls()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._half.is_poisoned()

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._half.last_tls_error()

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return len(self.prebuf) == 0 and self._half.is_read_eof()

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self._half.set_io_timeout(timeout)

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        var dst_len = len(buf)
        if dst_len == 0:
            return 0
        var pre_len = len(self.prebuf)
        if pre_len > 0:
            var take = pre_len if pre_len <= dst_len else dst_len
            buf.unsafe_subspan(offset=0, length=take).copy_from(
                self.prebuf.as_span().unsafe_subspan(offset=0, length=take)
            )
            self.prebuf.advance(take)
            return take
        return self._half.read(io, buf)

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        """Reads prebuffered bytes first, then reads from the split read half with `timeout` and `stop_token`.
        """
        if stop_token.stop_requested():
            raise IoError.STOPPED
        var dst_len = len(buf)
        if dst_len == 0:
            return 0
        var pre_len = len(self.prebuf)
        if pre_len > 0:
            var take = pre_len if pre_len <= dst_len else dst_len
            buf.unsafe_subspan(offset=0, length=take).copy_from(
                self.prebuf.as_span().unsafe_subspan(offset=0, length=take)
            )
            self.prebuf.advance(take)
            return take
        return self._half.read_with(io, buf, timeout, stop_token)

    @inline(.always)
    def into_parts(
        deinit self,
    ) -> Tuple[MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf], Bytes]:
        return (self._half^, self.prebuf^)

    def reunite(
        deinit self, var write_half: UpgradedWriteHalf
    ) raises TlsError -> UpgradedIo:
        var r_half, pre = self^.into_parts()
        var w_half = write_half^.into_half()
        var united = r_half^.reunite(w_half^)
        return UpgradedIo(united^, pre^)

    @inline(.always)
    def close[I: Io](deinit self, mut io: I) raises IoError:
        self._half^.close(io)

    @inline(.always)
    def abort[I: Io](deinit self, mut io: I):
        self._half^.abort(io)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingUpgradedReadHalf[
        io_origin=io_origin, I=I
    ]:
        return ClosingUpgradedReadHalf[io_origin=io_origin, I=I](self^, io)


struct UpgradedWriteHalf(
    AsyncClose, AsyncWrite, AsyncWriteVectored, Deinitable, Movable
):
    """Write half of a split `UpgradedIo`."""

    var _half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]

    def __init__(
        out self, var half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]
    ):
        self._half = half^

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._half.is_tls()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._half.is_poisoned()

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._half.last_tls_error()

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self._half.set_io_timeout(timeout)

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._half.write(io, data)

    @inline(.always)
    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._half.write_with(io, data, timeout, stop_token)

    @inline(.always)
    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._half.write_all(io, data, timeout, stop_token)

    @inline(.always)
    def write_vectored[
        I: Io
    ](mut self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        return self._half.write_vectored(io, iovs)

    @inline(.always)
    def write_chain[
        I: Io
    ](mut self, mut io: I, mut chain: BufChain) raises IoError -> Int:
        return self._half.write_chain(io, chain)

    @inline(.always)
    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._half.write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_chain_with[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._half.write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def flush[I: Io](mut self, mut io: I) raises IoError:
        self._half.flush(io)

    @inline(.always)
    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        self._half.shutdown_write(io)

    @inline(.always)
    def into_half(
        deinit self,
    ) -> MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]:
        return self._half^

    @inline(.always)
    def reunite(
        deinit self, var read_half: UpgradedReadHalf
    ) raises TlsError -> UpgradedIo:
        return read_half^.reunite(self^)

    @inline(.always)
    def close[I: Io](deinit self, mut io: I) raises IoError:
        self._half^.close(io)

    @inline(.always)
    def abort[I: Io](deinit self, mut io: I):
        self._half^.abort(io)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingUpgradedWriteHalf[
        io_origin=io_origin, I=I
    ]:
        return ClosingUpgradedWriteHalf[io_origin=io_origin, I=I](self^, io)


# ===-----------------------------------------------------------------------===#
# Handles & Linear Closing Guards (`not Deinitable`)
# ===-----------------------------------------------------------------------===#


struct UpgradedIoHandle[origin: MutOrigin](TrivialRegisterPassable):
    var _ptr: MutPointer[UpgradedIo, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[UpgradedIo, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] UpgradedIo:
        return self._ptr[]

    @inline(.always)
    def prebuffered_len(self) -> Int:
        return self._ptr[].prebuffered_len()

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._ptr[].is_poisoned()

    @inline(.always)
    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
        return self._ptr[].connection_info()

    @inline(.always)
    def read[
        I: Io
    ](self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._ptr[].read(io, buf)

    @inline(.always)
    def read_with[
        I: Io
    ](
        self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].read_with(io, buf, timeout, stop_token)

    @inline(.always)
    def write[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._ptr[].write(io, data)

    @inline(.always)
    def write_with[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_with(io, data, timeout, stop_token)

    @inline(.always)
    def write_all[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._ptr[].write_all(io, data, timeout, stop_token)

    @inline(.always)
    def write_vectored[
        I: Io
    ](self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        return self._ptr[].write_vectored(io, iovs)

    @inline(.always)
    def write_chain[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_chain_with[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def flush[I: Io](self, mut io: I) raises IoError:
        self._ptr[].flush(io)

    @inline(.always)
    def shutdown_write[I: Io](self, mut io: I) raises IoError:
        self._ptr[].shutdown_write(io)


struct ClosingUpgradedIo[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingUpgradedIo must be consumed via `with u^.closing(io) as h:`,"
        " `.close()`, or `.abort()`"
    ),
    Movable,
):
    var stream: UpgradedIo
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, var stream: UpgradedIo, ref[Self.io_origin] io: Self.I
    ):
        self.stream = stream^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> UpgradedIoHandle[origin_of(self.stream)] __accesses(
        none Self.io_origin
    ):
        return UpgradedIoHandle[origin_of(self.stream)](Pointer(to=self.stream))

    @inline(.always)
    def into_inner(deinit self) -> UpgradedIo:
        return self.stream^

    @inline(.always)
    def close(
        deinit self, close_timeout: Optional[Duration] = None
    ) raises IoError:
        self.stream^.close(self._io[], close_timeout)

    @inline(.always)
    def abort(deinit self):
        self.stream^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        if self.stream.is_poisoned():
            self.stream^.abort(self._io[])
        else:
            try:
                self.stream^.close(self._io[])
            except:
                pass


struct UpgradedReadHalfHandle[origin: MutOrigin](TrivialRegisterPassable):
    var _ptr: MutPointer[UpgradedReadHalf, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[UpgradedReadHalf, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] UpgradedReadHalf:
        return self._ptr[]

    @inline(.always)
    def prebuffered_len(self) -> Int:
        return self._ptr[].prebuffered_len()

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._ptr[].is_poisoned()

    @inline(.always)
    def read[
        I: Io
    ](self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._ptr[].read(io, buf)

    @inline(.always)
    def read_with[
        I: Io
    ](
        self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].read_with(io, buf, timeout, stop_token)


struct UpgradedWriteHalfHandle[origin: MutOrigin](TrivialRegisterPassable):
    var _ptr: MutPointer[UpgradedWriteHalf, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[UpgradedWriteHalf, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] UpgradedWriteHalf:
        return self._ptr[]

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._ptr[].is_poisoned()

    @inline(.always)
    def write[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._ptr[].write(io, data)

    @inline(.always)
    def write_with[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_with(io, data, timeout, stop_token)

    @inline(.always)
    def write_all[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._ptr[].write_all(io, data, timeout, stop_token)

    @inline(.always)
    def write_vectored[
        I: Io
    ](self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        return self._ptr[].write_vectored(io, iovs)

    @inline(.always)
    def write_chain[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_chain_with[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def flush[I: Io](self, mut io: I) raises IoError:
        self._ptr[].flush(io)

    @inline(.always)
    def shutdown_write[I: Io](self, mut io: I) raises IoError:
        self._ptr[].shutdown_write(io)


struct ClosingUpgradedReadHalf[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingUpgradedReadHalf must be consumed via `with rd^.closing(io)"
        " as r:`, `.close()`, or `.abort()`"
    ),
    Movable,
):
    var half: UpgradedReadHalf
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, var half: UpgradedReadHalf, ref[Self.io_origin] io: Self.I
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> UpgradedReadHalfHandle[origin_of(self.half)] __accesses(
        none Self.io_origin
    ):
        return UpgradedReadHalfHandle[origin_of(self.half)](
            Pointer(to=self.half)
        )

    @inline(.always)
    def close(deinit self) raises IoError:
        self.half^.close(self._io[])

    @inline(.always)
    def abort(deinit self):
        self.half^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        if self.half.is_poisoned():
            self.half^.abort(self._io[])
        else:
            try:
                self.half^.close(self._io[])
            except:
                pass


struct ClosingUpgradedWriteHalf[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingUpgradedWriteHalf must be consumed via `with wr^.closing(io)"
        " as w:`, `.close()`, or `.abort()`"
    ),
    Movable,
):
    var half: UpgradedWriteHalf
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, var half: UpgradedWriteHalf, ref[Self.io_origin] io: Self.I
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> UpgradedWriteHalfHandle[origin_of(self.half)] __accesses(
        none Self.io_origin
    ):
        return UpgradedWriteHalfHandle[origin_of(self.half)](
            Pointer(to=self.half)
        )

    @inline(.always)
    def close(deinit self) raises IoError:
        self.half^.close(self._io[])

    @inline(.always)
    def abort(deinit self):
        self.half^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        if self.half.is_poisoned():
            self.half^.abort(self._io[])
        else:
            try:
                self.half^.close(self._io[])
            except:
                pass
