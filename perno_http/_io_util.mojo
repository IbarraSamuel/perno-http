"""Internal timeout + `StopToken` transport read helper shared across `body` and H1 drivers.

Wave 3 will retire this module once `perno` `Io.io_recv_with` and `perno-tls`
`MaybeTlsStream.read_with` land.
"""

from std.collections import Span
from std.memory import Pointer
from std.reflection import reflect

from perno.core.combinators import WithStopToken
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.fiber.executor import FiberIo
from perno.io.tcp import RecvTimeoutSender, TcpStream
from perno.io.traits import Io, ProactorIo
from perno.proactor import (
    EpollProactor,
    IoUringProactor,
    KqueueProactor,
    NoopProactor,
    SimProactor,
)
from perno_tls.maybe_tls import MaybeTlsStream


def _plain_recv_timeout_stoppable[
    I: Io
](
    mut io: I,
    fd: Int32,
    buf: Span[mut=True, UInt8, _],
    timeout_ns: UInt64,
    stop_token: StopToken,
) raises IoError -> Int:
    var bptr = buf.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
    var blen = len(buf)
    comptime if I == FiberIo[SimProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[SimProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[SimProactor](
                fio[].proactor_ptr(), fd, bptr, blen, timeout_ns
            ),
            stop_token,
        )
    elif I == FiberIo[KqueueProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[KqueueProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[KqueueProactor](
                fio[].proactor_ptr(), fd, bptr, blen, timeout_ns
            ),
            stop_token,
        )
    elif I == FiberIo[IoUringProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[IoUringProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[IoUringProactor](
                fio[].proactor_ptr(), fd, bptr, blen, timeout_ns
            ),
            stop_token,
        )
    elif I == FiberIo[EpollProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[EpollProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[EpollProactor](
                fio[].proactor_ptr(), fd, bptr, blen, timeout_ns
            ),
            stop_token,
        )
    elif I == FiberIo[NoopProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[NoopProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[NoopProactor](
                fio[].proactor_ptr(), fd, bptr, blen, timeout_ns
            ),
            stop_token,
        )
    elif reflect[I].base_name() == "ProactorIo":
        if io.io_is_simulated():
            var pio = Pointer(to=io).unsafe_bitcast[
                ProactorIo[origin=MutUntrackedOrigin, P=SimProactor]
            ]()
            return pio[].async_op(
                WithStopToken(
                    RecvTimeoutSender[SimProactor](
                        pio[].proactor_ptr(), fd, bptr, blen, timeout_ns
                    ),
                    stop_token,
                )
            )
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return io.io_recv_timeout(fd, bptr, blen, timeout_ns)
    else:
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return io.io_recv_timeout(fd, bptr, blen, timeout_ns)


def _stream_read_with[
    I: Io
](
    mut stream: MaybeTlsStream[TcpStream],
    mut io: I,
    buf: Span[mut=True, UInt8, _],
    timeout: Optional[Duration],
    stop_token: StopToken,
) raises IoError -> Int:
    if stop_token.stop_requested():
        raise IoError.STOPPED
    if stream.is_tls():
        return stream._tls.unsafe_ptr()[].read_with(
            io, buf, timeout, stop_token
        )
    if case .some(t) = timeout:
        var ns = t.as_ns()
        if ns == 0:
            ns = 1
        if stop_token.stop_possible():
            return _plain_recv_timeout_stoppable(
                io, stream._plain.unsafe_ptr()[].fd, buf, ns, stop_token
            )
        return stream._plain.unsafe_ptr()[].recv_timeout(io, buf, ns)
    if stop_token.stop_possible():
        return stream._plain.unsafe_ptr()[].recv_stoppable(
            io, buf.unsafe_ptr(), len(buf), stop_token
        )
    return stream._plain.unsafe_ptr()[].read(io, buf)
