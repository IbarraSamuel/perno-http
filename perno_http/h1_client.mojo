"""Layer-1 HTTP/1.1 client connection driver over `MaybeTlsStream[TcpStream]`.

Provides:
  - Zero-alloc steady-state request/response driving using reused `ConnReadSlab`,
    `ConnWriteBuf`, `HeaderMap`, `H1Parser`, and `H1Encoder`.
  - Mode C (`H1ClientStream`) streaming response body with bounded synchronous
    unread-body drain or immediate connection eviction on drop.
  - Transport-safe idle staleness probing (`SPEC.md` Gap 2) across plain POSIX
    (`recv(..., MSG_DONTWAIT)`), TLS (`poll(..., 0)` + `read_with(..., 1ms)` so
    post-handshake TLS 1.3 `NewSessionTicket`/`KeyUpdate` records do not cause
    false-positive evictions), and `SimProactor` (`recv_timeout`/`read_with` 1ns).
  - Exact `wrote_to_wire` tracking so non-idempotent or post-write requests are
    never auto-retried.
"""

from std.collections import Array, Span
from std.ffi import c_int, c_size_t, c_uint, external_call
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.reflection import reflect
from std.sys import CompilationTarget

from perno.bytes import Bytes
from perno.core.combinators import WithStopToken
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.fiber.executor import FiberIo
from perno.io.tcp import RecvTimeoutSender, SockAddr, TcpStream
from perno.io.traits import Io, ProactorIo
from perno.proactor.linux_epoll import EpollProactor
from perno.proactor.linux_uring import IoUringProactor
from perno.proactor.macos_kqueue import KqueueProactor
from perno.proactor.noop import NoopProactor
from perno.proactor.sim import SimProactor
from perno.sys.posix import errno_val
from perno.sys.socket import (
    MSG_DONTWAIT,
    close as sys_close,
    recv as sys_recv,
)
from perno_http._compat import forget_deinit
from perno_http.body import (
    Body,
    BodyEvent,
    BodyStream,
    H1ClientEofFn,
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
)
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.request import Request
from perno_http.response import Response
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.spi.h1_codec import H1Encoder, H1Head, H1Limits, H1Parser
from perno_http.status import StatusCode
from perno_tls.maybe_tls import MaybeTlsStream
from perno_tls.session import TlsConnectionInfo


comptime H1PoolReturnFn = def(
    MutOpaquePointer[MutUntrackedOrigin], MutOpaquePointer[MutUntrackedOrigin]
) thin -> None
comptime H1PoolEvictFn = def(
    MutOpaquePointer[MutUntrackedOrigin], MutOpaquePointer[MutUntrackedOrigin]
) thin -> None


comptime _POLLIN: Int16 = 0x0001
comptime _POLLERR: Int16 = 0x0008
comptime _POLLHUP: Int16 = 0x0010
comptime _POLLNVAL: Int16 = 0x0020


@fieldwise_init
struct _H1PollFd(Defaultable, TrivialRegisterPassable):
    var fd: c_int
    var events: Int16
    var revents: Int16

    def __init__(out self):
        self.fd = 0
        self.events = 0
        self.revents = 0


def _plain_recv_timeout_stoppable[
    I: Io
](
    mut io: I,
    fd: Int32,
    buf: Span[mut=True, UInt8, _],
    rem_ns: UInt64,
    stop_token: StopToken,
) raises IoError -> Int:
    var bptr = buf.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
    var blen = len(buf)
    if not stop_token.stop_possible():
        return io.io_recv_timeout(fd, bptr, blen, rem_ns)
    if stop_token.stop_requested():
        raise IoError.STOPPED
    comptime if I == FiberIo[SimProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[SimProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[SimProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[KqueueProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[KqueueProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[KqueueProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[IoUringProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[IoUringProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[IoUringProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[EpollProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[EpollProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[EpollProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[NoopProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[NoopProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[NoopProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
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
                        pio[].proactor_ptr(), fd, bptr, blen, rem_ns
                    ),
                    stop_token,
                )
            )
        return io.io_recv_timeout(fd, bptr, blen, rem_ns)
    else:
        return io.io_recv_timeout(fd, bptr, blen, rem_ns)


def _build_conn_info[
    I: Io
](mut io: I, ref stream: MaybeTlsStream[TcpStream]) -> ArcConnectionInfo:
    var peer = SockAddr()
    var local = SockAddr()
    var tls_info: Optional[TlsConnectionInfo] = None
    if stream.is_tls():
        try:
            peer = stream._tls.unsafe_ptr()[].stream.peer_addr(io)
        except:
            pass
        try:
            local = stream._tls.unsafe_ptr()[].stream.local_addr(io)
        except:
            pass
        try:
            tls_info = stream.connection_info()
        except:
            pass
    else:
        try:
            peer = stream._plain.unsafe_ptr()[].peer_addr(io)
        except:
            pass
        try:
            local = stream._plain.unsafe_ptr()[].local_addr(io)
        except:
            pass
    return ArcConnectionInfo.create(peer, local, tls_info^)


# ===-----------------------------------------------------------------------===#
# _H1ClientBox (Heap-Allocated Reusable H1.1 Client Connection State)
# ===-----------------------------------------------------------------------===#


struct _H1ClientBox(Deinitable, not Movable):
    var stream: MaybeTlsStream[TcpStream]
    var slab: ConnReadSlab
    var wbuf: ConnWriteBuf
    var parser: H1Parser
    var conn_info: ArcConnectionInfo
    var created_ns: UInt64
    var last_used_ns: UInt64
    var max_unread_body_drain_bytes: Int
    var keep_alive: Bool
    var close_delimited: Bool
    var closed: Bool
    var errored: Bool
    var body_eof_clean: Bool
    var in_stream_use: Bool
    var needs_close: Bool
    var last_wrote_to_wire: Bool
    var pool_orphaned: Bool
    var pool_key_idx: Int
    var pool_ctx: MutOpaquePointer[MutUntrackedOrigin]
    var on_pool_return_fn: Optional[H1PoolReturnFn]
    var on_pool_evict_fn: Optional[H1PoolEvictFn]

    def __init__(
        out self,
        var stream: MaybeTlsStream[TcpStream],
        var conn_info: ArcConnectionInfo,
        now_ns: UInt64,
        limits: H1Limits = H1Limits(),
        max_unread_body_drain_bytes: Int = 65536,
    ):
        self.stream = stream^
        self.slab = ConnReadSlab(slab_size=ConnReadSlab.DEFAULT_SLAB_SIZE)
        self.wbuf = ConnWriteBuf(scratch_size=ConnWriteBuf.DEFAULT_SCRATCH_SIZE)
        self.parser = H1Parser(limits=limits, is_request=False)
        self.conn_info = conn_info^
        self.created_ns = now_ns
        self.last_used_ns = now_ns
        self.max_unread_body_drain_bytes = (
            max_unread_body_drain_bytes if max_unread_body_drain_bytes
            >= 0 else 0
        )
        self.keep_alive = True
        self.close_delimited = False
        self.closed = False
        self.errored = False
        self.body_eof_clean = False
        self.in_stream_use = False
        self.needs_close = False
        self.last_wrote_to_wire = False
        self.pool_orphaned = False
        self.pool_key_idx = -1
        self.pool_ctx = MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling()
        self.on_pool_return_fn = None
        self.on_pool_evict_fn = None

    @staticmethod
    def allocate(
        var stream: MaybeTlsStream[TcpStream],
        var conn_info: ArcConnectionInfo,
        now_ns: UInt64,
        limits: H1Limits = H1Limits(),
        max_unread_body_drain_bytes: Int = 65536,
    ) -> MutPointer[_H1ClientBox, MutUntrackedOrigin]:
        var a = alloc(Layout[_H1ClientBox].single())
        var ptr = a^.unsafe_leak()
        var s_ptr = Pointer(to=stream).unsafe_origin_cast[MutUntrackedOrigin]()
        var ci_ptr = Pointer(to=conn_info).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()

        def _init_box() {
            imm s_ptr,
            imm ci_ptr,
            now_ns,
            limits,
            max_unread_body_drain_bytes,
        } -> _H1ClientBox:
            return _H1ClientBox(
                s_ptr.unsafe_take_pointee(),
                ci_ptr.unsafe_take_pointee(),
                now_ns,
                limits,
                max_unread_body_drain_bytes,
            )

        ptr.unsafe_write(init_with=_init_box)
        forget_deinit(stream^)
        forget_deinit(conn_info^)
        return ptr

    def close_with_io[I: Io](mut self, mut io: I):
        if self.closed:
            return
        self.closed = True
        self.in_stream_use = False
        var dummy_plain = TcpStream(-1)
        dummy_plain._closed = True
        var stolen = MaybeTlsStream[TcpStream].plain(dummy_plain^)
        var p_self = Pointer(to=self.stream)
        var p_tmp = Pointer(to=stolen)
        var old = p_self.unsafe_take_pointee()
        p_self.unsafe_write(p_tmp.unsafe_take_pointee())
        forget_deinit(stolen^)
        if old.is_poisoned() or self.errored or self.needs_close:
            old^.abort(io)
        else:
            try:
                old^.close(io)
            except:
                pass

    def abort_with_io[I: Io](mut self, mut io: I):
        if self.closed:
            return
        self.closed = True
        self.in_stream_use = False
        var dummy_plain = TcpStream(-1)
        dummy_plain._closed = True
        var stolen = MaybeTlsStream[TcpStream].plain(dummy_plain^)
        var p_self = Pointer(to=self.stream)
        var p_tmp = Pointer(to=stolen)
        var old = p_self.unsafe_take_pointee()
        p_self.unsafe_write(p_tmp.unsafe_take_pointee())
        forget_deinit(stolen^)
        old^.abort(io)

    def abort_posix_fallback(mut self):
        """Emergency non-Io cleanup if pool was destroyed before a BodyStream dropped.
        """
        if self.closed:
            return
        self.closed = True
        self.in_stream_use = False
        comptime if CompilationTarget.is_macos() or CompilationTarget.is_linux():
            if self.stream.is_tls():
                var fd = self.stream._tls.unsafe_ptr()[].stream.fd
                if fd >= 0:
                    _ = sys_close(c_int(fd))
                    self.stream._tls.unsafe_ptr()[].stream._closed = True
                    self.stream._tls.unsafe_ptr()[].session.free_now()
                    self.stream._tls.unsafe_ptr()[]._closed = True
            else:
                var fd = self.stream._plain.unsafe_ptr()[].fd
                if fd >= 0:
                    _ = sys_close(c_int(fd))
                    self.stream._plain.unsafe_ptr()[]._closed = True
        self.stream._closed = True

    @staticmethod
    def free_box(box_ptr: MutPointer[_H1ClientBox, MutUntrackedOrigin]):
        box_ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[_H1ClientBox](
                unsafe_owned_ptr=box_ptr,
                layout=Layout[_H1ClientBox].single(),
            )
        )

    def is_connection_healthy[I: Io](mut self, mut io: I) -> Bool:
        """Transport-safe idle staleness probe (`SPEC.md` Gap 2).

        Detects half-closed/reset sockets without breaking TLS 1.3
        post-handshake `NewSessionTicket` or `KeyUpdate` records.
        """
        if (
            self.closed
            or self.errored
            or self.needs_close
            or self.in_stream_use
            or self.stream.is_closed()
            or self.stream.is_poisoned()
        ):
            return False
        if self.slab.readable_len() > 0:
            # Unsolicited leftover bytes on an idle H1.1 socket
            return False

        if io.io_is_simulated():
            var probe = Array[UInt8, 1](fill=UInt8(0))
            if self.stream.is_tls():
                if self.stream._tls.unsafe_ptr()[].session.read_eof:
                    return False
                try:
                    _ = self.stream._tls.unsafe_ptr()[].read_with(
                        io,
                        Span(probe),
                        timeout=Optional(Duration.ns(1)),
                    )
                    return False
                except err:
                    return err == IoError.TIMED_OUT or err == IoError.AGAIN
            else:
                try:
                    _ = self.stream._plain.unsafe_ptr()[].recv_timeout(
                        io, Span(probe), Duration.ns(1)
                    )
                    return False
                except err:
                    return err == IoError.TIMED_OUT or err == IoError.AGAIN

        comptime if CompilationTarget.is_macos() or CompilationTarget.is_linux():
            if not self.stream.is_tls():
                var fd = self.stream._plain.unsafe_ptr()[].fd
                if fd < 0:
                    return False
                var b: UInt8 = 0
                var rc = sys_recv(
                    c_int(fd),
                    Pointer(to=b)
                    .unsafe_bitcast[NoneType]()
                    .unsafe_origin_cast[MutUntrackedOrigin](),
                    1,
                    MSG_DONTWAIT,
                )
                if rc < 0:
                    var e = IoError.from_errno(errno_val())
                    return e == IoError.AGAIN
                return False

            # TLS on POSIX: check read_eof, then poll(0), then 1ms read_with on POLLIN
            if self.stream._tls.unsafe_ptr()[].session.read_eof:
                return False
            var fd = self.stream._tls.unsafe_ptr()[].stream.fd
            if fd < 0:
                return False
            var pfd = _H1PollFd(c_int(fd), _POLLIN, Int16(0))
            var ptr = Pointer(to=pfd).unsafe_bitcast[NoneType]()
            var rc: c_int
            while True:
                comptime if CompilationTarget.is_macos():
                    rc = external_call["poll", c_int](ptr, c_uint(1), c_int(0))
                else:
                    rc = external_call["poll", c_int](
                        ptr, c_size_t(1), c_int(0)
                    )
                if rc < 0 and IoError.from_errno(errno_val()) == IoError.INTR:
                    continue
                break
            _ = pfd
            if rc < 0:
                return False
            if rc == 0 or pfd.revents == 0:
                return True
            if (pfd.revents & (_POLLERR | _POLLHUP | _POLLNVAL)) != 0 and (
                pfd.revents & _POLLIN
            ) == 0:
                return False

            var probe = Array[UInt8, 1](fill=UInt8(0))
            try:
                _ = self.stream._tls.unsafe_ptr()[].read_with(
                    io,
                    Span(probe),
                    timeout=Optional(Duration.ms(1)),
                )
                return False
            except err:
                return err == IoError.TIMED_OUT or err == IoError.AGAIN
        else:
            return True


# ===-----------------------------------------------------------------------===#
# Mode C (H1ClientStream) Callbacks
# ===-----------------------------------------------------------------------===#


def _h1_client_step_fn(
    state_ptr: MutOpaquePointer[MutUntrackedOrigin],
    slab_ptr: MutPointer[ConnReadSlab, MutUntrackedOrigin],
    is_eof: Bool,
    mut out_event: Optional[BodyEvent],
) -> Int32:
    var box_ptr = state_ptr.unsafe_bitcast[_H1ClientBox]()
    try:
        return box_ptr[].parser.step_body(slab_ptr[], is_eof, out_event)
    except err:
        box_ptr[].errored = True
        box_ptr[].needs_close = True
        out_event = Optional(BodyEvent.err(err^))
        return H1_STEP_EVENT


def _h1_client_on_eof_fn(state_ptr: MutOpaquePointer[MutUntrackedOrigin]):
    var box_ptr = state_ptr.unsafe_bitcast[_H1ClientBox]()
    box_ptr[].body_eof_clean = True
    box_ptr[].in_stream_use = False
    var reusable = (
        box_ptr[].keep_alive
        and not box_ptr[].close_delimited
        and not box_ptr[].errored
        and not box_ptr[].needs_close
        and not box_ptr[].closed
        and not box_ptr[].stream.is_closed()
        and not box_ptr[].stream.is_poisoned()
        and box_ptr[].slab.readable_len() == 0
    )
    if reusable:
        if case .some(ret_fn) = box_ptr[].on_pool_return_fn:
            ret_fn(box_ptr[].pool_ctx, state_ptr)
            return
    if case .some(evict_fn) = box_ptr[].on_pool_evict_fn:
        evict_fn(box_ptr[].pool_ctx, state_ptr)


def _h1_client_on_drop_fn(
    state_ptr: MutOpaquePointer[MutUntrackedOrigin], stream_eof: Bool
):
    _ = stream_eof
    var box_ptr = state_ptr.unsafe_bitcast[_H1ClientBox]()
    if not box_ptr[].in_stream_use:
        return
    box_ptr[].in_stream_use = False

    if not box_ptr[].body_eof_clean:
        # Attempt zero-I/O bounded drain if the entire remaining fixed-length
        # body is already buffered in `ConnReadSlab`.
        var can_sync_drain = (
            box_ptr[].keep_alive
            and not box_ptr[].close_delimited
            and not box_ptr[].errored
            and not box_ptr[].needs_close
            and not box_ptr[].closed
            and not box_ptr[].stream.is_closed()
            and not box_ptr[].stream.is_poisoned()
        )
        if can_sync_drain:
            if case .some(rem) = box_ptr[].parser.body_remaining():
                if (
                    rem <= box_ptr[].max_unread_body_drain_bytes
                    and rem <= box_ptr[].slab.readable_len()
                ):
                    try:
                        var drained_ok = False
                        var drained = 0
                        while True:
                            var ev_opt: Optional[BodyEvent] = None
                            var rc = box_ptr[].parser.step_body(
                                box_ptr[].slab, False, ev_opt
                            )
                            if rc == H1_STEP_EOF:
                                drained_ok = True
                                break
                            if rc == H1_STEP_NEED_MORE:
                                break
                            if case .some(ref ev) = ev_opt:
                                if ev.is_data():
                                    drained += len(ev._data)
                                    if (
                                        drained
                                        > box_ptr[].max_unread_body_drain_bytes
                                    ):
                                        break
                                elif ev.is_end():
                                    drained_ok = True
                                    break
                                elif ev.is_err():
                                    break
                        if drained_ok and box_ptr[].slab.readable_len() == 0:
                            box_ptr[].body_eof_clean = True
                            if case .some(ret_fn) = box_ptr[].on_pool_return_fn:
                                ret_fn(box_ptr[].pool_ctx, state_ptr)
                                return
                            return
                    except:
                        pass
        box_ptr[].needs_close = True

    if case .some(evict_fn) = box_ptr[].on_pool_evict_fn:
        evict_fn(box_ptr[].pool_ctx, state_ptr)
    elif box_ptr[].pool_orphaned:
        box_ptr[].abort_posix_fallback()
        _H1ClientBox.free_box(box_ptr)


# ===-----------------------------------------------------------------------===#
# H1ClientConn
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_write_peer_closed_err(err: IoError) -> Bool:
    return (
        err == IoError.PIPE
        or err == IoError.CONNRESET
        or err == IoError.CONNABORTED
    )


def _remaining_timeout[
    I: Io
](mut io: I, deadline_ns: Optional[UInt64]) raises HttpError -> Optional[
    Duration
]:
    guard case .some(dl) = deadline_ns else:
        return None
    var now = io.io_now_ns()
    if now >= dl:
        raise HttpError.simple(
            HttpErrorCode.TIMEOUT, "HTTP/1.1 request timed out"
        )
    return Optional(Duration(dl - now))


def _read_into_slab[
    I: Io
](
    mut io: I,
    box_ptr: MutPointer[_H1ClientBox, MutUntrackedOrigin],
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises HttpError -> Int:
    if stop_token.stop_requested():
        raise HttpError.simple(HttpErrorCode.STOPPED, "HTTP/1.1 read stopped")
    box_ptr[].slab.prepare_read()
    var rem_opt = _remaining_timeout(io, deadline_ns)
    try:
        if case .some(rem) = rem_opt:
            if box_ptr[].stream.is_tls():
                return (
                    box_ptr[]
                    .stream._tls.unsafe_ptr()[]
                    .read_with(
                        io,
                        box_ptr[].slab.writable_span(),
                        timeout=Optional(rem),
                        stop_token=stop_token,
                    )
                )
            return _plain_recv_timeout_stoppable(
                io,
                box_ptr[].stream._plain.unsafe_ptr()[].fd,
                box_ptr[].slab.writable_span(),
                rem.as_ns(),
                stop_token,
            )
        if stop_token.stop_possible():
            if box_ptr[].stream.is_tls():
                return (
                    box_ptr[]
                    .stream._tls.unsafe_ptr()[]
                    .read_with(
                        io,
                        box_ptr[].slab.writable_span(),
                        timeout=None,
                        stop_token=stop_token,
                    )
                )
            var sp = box_ptr[].slab.writable_span()
            return io.io_recv_stoppable(
                box_ptr[].stream._plain.unsafe_ptr()[].fd,
                sp.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin](),
                len(sp),
                stop_token,
            )
        return box_ptr[].stream.read(io, box_ptr[].slab.writable_span())
    except err:
        raise HttpError.from_io_error(err, "HTTP/1.1 transport read failed")


struct H1ClientConn(
    not Deinitable else (
        "H1ClientConn must be consumed via .close(io), .abort(io), or"
        " .into_box()"
    ),
    Movable,
):
    """Linear HTTP/1.1 client connection driver over `MaybeTlsStream[TcpStream]`.
    """

    var _box: MutPointer[_H1ClientBox, MutUntrackedOrigin]

    def __init__[
        I: Io
    ](
        out self,
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        limits: H1Limits = H1Limits(),
        max_unread_body_drain_bytes: Int = 65536,
    ):
        var ci = _build_conn_info(io, stream)
        var now = io.io_now_ns()
        self._box = _H1ClientBox.allocate(
            stream^,
            ci^,
            now,
            limits,
            max_unread_body_drain_bytes,
        )

    @doc_hidden
    @inline(.always)
    def __init__(
        out self, *, _box: MutPointer[_H1ClientBox, MutUntrackedOrigin]
    ):
        self._box = _box

    @inline(.always)
    def into_box(
        deinit self,
    ) -> MutPointer[_H1ClientBox, MutUntrackedOrigin]:
        var ptr = self._box
        forget_deinit(self^)
        return ptr

    @inline(.always)
    def box_ptr(self) -> MutPointer[_H1ClientBox, MutUntrackedOrigin]:
        return self._box

    @inline(.always)
    def created_ns(self) -> UInt64:
        return self._box[].created_ns

    @inline(.always)
    def last_used_ns(self) -> UInt64:
        return self._box[].last_used_ns

    @inline(.always)
    def wrote_to_wire(self) -> Bool:
        return self._box[].last_wrote_to_wire

    @inline(.always)
    def is_keep_alive(self) -> Bool:
        return (
            self._box[].keep_alive
            and not self._box[].errored
            and not self._box[].needs_close
            and not self._box[].closed
            and not self._box[].stream.is_closed()
            and not self._box[].stream.is_poisoned()
        )

    @inline(.always)
    def is_healthy[I: Io](self, mut io: I) -> Bool:
        return self._box[].is_connection_healthy(io)

    @inline(.always)
    def set_pool_hooks(
        self,
        pool_ctx: MutOpaquePointer[MutUntrackedOrigin],
        pool_key_idx: Int,
        on_return: Optional[H1PoolReturnFn],
        on_evict: Optional[H1PoolEvictFn],
    ):
        self._box[].pool_ctx = pool_ctx
        self._box[].pool_key_idx = pool_key_idx
        self._box[].on_pool_return_fn = on_return
        self._box[].on_pool_evict_fn = on_evict

    @inline(.always)
    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        """Sends `req` and parses the HTTP/1.1 response head (and body).

        Reuses `ConnReadSlab` and `ConnWriteBuf` for zero steady-state
        allocations. Sets `wrote_to_wire()` so callers know whether a failed
        request may safely be retried on a fresh socket.
        """
        return self._send_mut(io, req, timeout=timeout, stop_token=stop_token)

    def _send_mut[
        I: Io
    ](
        mut self,
        mut io: I,
        mut req: Request,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        var box = self._box
        box[].last_wrote_to_wire = False

        if box[].in_stream_use or box[].needs_close:
            box[].needs_close = True
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED,
                "H1.1 connection has unconsumed previous body stream",
            )
        if (
            box[].closed
            or box[].errored
            or box[].stream.is_closed()
            or box[].stream.is_poisoned()
        ):
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED, "H1.1 connection is closed"
            )
        if stop_token.stop_requested():
            raise HttpError.simple(
                HttpErrorCode.STOPPED, "HTTP/1.1 request stopped"
            )

        var deadline_ns: Optional[UInt64] = None
        if case .some(d) = timeout:
            var now = io.io_now_ns()
            var d_ns = d.as_ns()
            deadline_ns = Optional(
                now + d_ns if UInt64.max - now > d_ns else UInt64.max
            )

        var is_head = req.method.is_head()
        var is_connect = req.method.is_connect()

        # 1. Serialize & write request head + body
        var early_resp_write_err: Optional[IoError] = None
        box[].wbuf.reset_after_write()
        if req.body.is_stream():
            H1Encoder.encode_request_head(
                box[].wbuf.scratch, req, auto_framing=True
            )
            box[].wbuf.finish_scratch_into_chain()
            var has_explicit_cl = req.headers.contains(HeaderId.CONTENT_LENGTH)
            var rem_tmo = _remaining_timeout(io, deadline_ns)
            try:
                var n_written = box[].stream.write_chain(
                    io,
                    box[].wbuf.chain,
                    timeout=rem_tmo,
                    stop_token=stop_token,
                )
                if n_written > 0 or box[].stream.is_poisoned():
                    box[].last_wrote_to_wire = True
            except err:
                if box[].wbuf.total_len() == 0 or box[].stream.is_poisoned():
                    box[].last_wrote_to_wire = True
                box[].wbuf.reset_after_write()
                box[].errored = True
                raise HttpError.from_io_error(
                    err, "HTTP/1.1 failed writing request head"
                )
            box[].wbuf.reset_after_write()
            box[].last_wrote_to_wire = True

            if case .some(var bstream) = req.body.take_stream():
                while True:
                    var chunk_opt = bstream.next_chunk(io)
                    if not chunk_opt:
                        break
                    var chunk = chunk_opt.unsafe_take()
                    if len(chunk) == 0:
                        continue
                    var tmo2 = _remaining_timeout(io, deadline_ns)
                    try:
                        if has_explicit_cl:
                            box[].stream.write_all(
                                io,
                                chunk.as_span(),
                                timeout=tmo2,
                                stop_token=stop_token,
                            )
                        else:
                            H1Encoder.encode_chunk(box[].wbuf, chunk^)
                            _ = box[].stream.write_chain(
                                io,
                                box[].wbuf.chain,
                                timeout=tmo2,
                                stop_token=stop_token,
                            )
                            box[].wbuf.reset_after_write()
                    except err:
                        box[].wbuf.reset_after_write()
                        bstream.abort()
                        if _is_write_peer_closed_err(err):
                            # RFC 9112 §9.6: server may have sent an early
                            # response and closed without draining body.
                            box[].needs_close = True
                            early_resp_write_err = Optional(err)
                            break
                        box[].errored = True
                        raise HttpError.from_io_error(
                            err, "HTTP/1.1 failed writing streaming body"
                        )
                if not Bool(early_resp_write_err) and not has_explicit_cl:
                    var tr_opt = bstream.take_trailers()
                    H1Encoder.encode_chunk_end(box[].wbuf, tr_opt)
                    var tmo3 = _remaining_timeout(io, deadline_ns)
                    try:
                        _ = box[].stream.write_chain(
                            io,
                            box[].wbuf.chain,
                            timeout=tmo3,
                            stop_token=stop_token,
                        )
                    except err:
                        box[].wbuf.reset_after_write()
                        if _is_write_peer_closed_err(err):
                            box[].needs_close = True
                            early_resp_write_err = Optional(err)
                        else:
                            box[].errored = True
                            raise HttpError.from_io_error(
                                err, "HTTP/1.1 failed writing chunk terminator"
                            )
                    box[].wbuf.reset_after_write()
        else:
            H1Encoder.encode_request(box[].wbuf, req)
            var initial_chain_len = box[].wbuf.total_len()
            var rem_tmo = _remaining_timeout(io, deadline_ns)
            try:
                var n_written = box[].stream.write_chain(
                    io,
                    box[].wbuf.chain,
                    timeout=rem_tmo,
                    stop_token=stop_token,
                )
                if n_written > 0 or box[].stream.is_poisoned():
                    box[].last_wrote_to_wire = True
            except err:
                var wrote_some = (
                    box[].wbuf.total_len() < initial_chain_len
                    or box[].stream.is_poisoned()
                )
                if wrote_some:
                    box[].last_wrote_to_wire = True
                box[].wbuf.reset_after_write()
                if wrote_some and _is_write_peer_closed_err(err):
                    # RFC 9112 §9.6: server may have sent an early response and
                    # closed its socket without reading the remaining request body.
                    box[].needs_close = True
                    early_resp_write_err = Optional(err)
                else:
                    box[].errored = True
                    raise HttpError.from_io_error(
                        err, "HTTP/1.1 failed writing request"
                    )
            if not Bool(early_resp_write_err):
                box[].wbuf.reset_after_write()
                box[].last_wrote_to_wire = True

        # 2. Parse response head (skipping 1xx interim responses except 101)
        var resp_headers = HeaderMap()
        var parsed_head: H1Head
        var hit_eof = False
        while True:
            box[].parser.reset_for_response(
                request_was_head=is_head,
                request_was_connect=is_connect,
            )
            resp_headers.clear()
            while True:
                var h_opt: Optional[H1Head]
                try:
                    h_opt = box[].parser.parse_head(
                        box[].slab, resp_headers, is_eof=hit_eof
                    )
                except err:
                    box[].errored = True
                    if case .some(werr) = early_resp_write_err:
                        raise HttpError.from_io_error(
                            werr, "HTTP/1.1 failed writing request"
                        )
                    raise err^
                if case .some(h) = h_opt:
                    parsed_head = h.copy()
                    break
                if hit_eof:
                    box[].errored = True
                    if case .some(werr) = early_resp_write_err:
                        raise HttpError.from_io_error(
                            werr, "HTTP/1.1 failed writing request"
                        )
                    raise HttpError.simple(
                        HttpErrorCode.CONNECTION_CLOSED,
                        "unexpected EOF reading HTTP/1.1 response head",
                    )
                var n: Int
                try:
                    n = _read_into_slab(io, box, deadline_ns, stop_token)
                except err:
                    box[].errored = True
                    if case .some(werr) = early_resp_write_err:
                        raise HttpError.from_io_error(
                            werr, "HTTP/1.1 failed writing request"
                        )
                    raise err^
                if n == 0:
                    hit_eof = True
                else:
                    box[].slab.commit_read(n)

            if (
                parsed_head.status.is_informational()
                and parsed_head.status != StatusCode.SWITCHING_PROTOCOLS
            ):
                continue
            break

        box[].last_used_ns = io.io_now_ns()
        box[].keep_alive = parsed_head.keep_alive and not Bool(
            early_resp_write_err
        )
        box[].close_delimited = parsed_head.close_delimited
        if (
            parsed_head.is_upgrade
            or parsed_head.status == StatusCode.SWITCHING_PROTOCOLS
        ):
            box[].keep_alive = False

        # 3. Construct Body (Empty, fast-path Full if already in slab, or Mode C Stream)
        if not parsed_head.has_body:
            box[].body_eof_clean = True
            return Response(
                status=parsed_head.status,
                version=parsed_head.version,
                headers=resp_headers^,
                body=Body.empty(),
                connection_info=Optional(box[].conn_info.copy()),
            )

        if not parsed_head.is_chunked and not parsed_head.close_delimited:
            if case .some(cl) = parsed_head.content_length:
                if cl <= box[].slab.readable_len():
                    var data = box[].slab.split_to(cl)
                    box[].body_eof_clean = True
                    return Response(
                        status=parsed_head.status,
                        version=parsed_head.version,
                        headers=resp_headers^,
                        body=Body.full(data^),
                        connection_info=Optional(box[].conn_info.copy()),
                    )

        # Streaming body via Mode C (H1ClientStream)
        box[].in_stream_use = True
        box[].body_eof_clean = False
        var stream_ptr = Pointer(to=box[].stream).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var slab_ptr = Pointer(to=box[].slab).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var bstream = BodyStream.from_h1_client(
            stream_ptr,
            slab_ptr,
            box.unsafe_bitcast[NoneType](),
            _h1_client_step_fn,
            Optional[H1ClientEofFn](_h1_client_on_eof_fn),
            _h1_client_on_drop_fn,
        )
        return Response(
            status=parsed_head.status,
            version=parsed_head.version,
            headers=resp_headers^,
            body=Body.stream(bstream^),
            connection_info=Optional(box[].conn_info.copy()),
        )

    def close[I: Io](deinit self, mut io: I):
        var box = self._box
        forget_deinit(self^)
        box[].close_with_io(io)
        _H1ClientBox.free_box(box)

    def abort[I: Io](deinit self, mut io: I):
        var box = self._box
        forget_deinit(self^)
        box[].abort_with_io(io)
        _H1ClientBox.free_box(box)
