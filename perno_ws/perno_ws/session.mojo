"""Full-duplex RFC 6455 / RFC 7692 / RFC 8441 `WebSocket`, `WsReadHalf`, `WsWriteHalf`, and linear `Closing*` guards."""

from std.atomic import Atomic
from std.collections import Array, List, Span
from std.memory import (
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
)
from std.sys import align_of, size_of

from perno import Duration, IoError, StopToken
from perno.bytes import BytesMut
from perno.spi import (
    Io,
    LocalMutex,
    LocalMutexGuard,
    SlabAllocator,
    WithStopToken,
    WithTimeout,
)
from perno_http import UpgradedIo
from perno_http.spi import H2StreamIo
from perno_ws.codec import (
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
    WsConfig,
    WsFrameCodec,
    WsMessage,
    _WS_BASELINE_BUF_CAP,
    _WsOutboundDeflate,
    _shrink_bytes_mut_if_oversized,
)
from perno_ws.error import WsCloseCode, WsError, WsErrorCode
from perno_ws.extensions import NegotiatedPerMessageDeflate
from perno_ws.transport import WsReadTransport, WsTransport, WsWriteTransport


def _make_outbound_mask_key[
    I: Io
](mut io: I, is_server: Bool) raises WsError -> Optional[Array[UInt8, 4]]:
    if is_server:
        return None
    var mk = Array[UInt8, 4](fill=UInt8(0))
    try:
        io.io_fill_random(Span(mk))
    except err:
        raise WsError.from_io_error(
            err, "failed to generate client websocket mask key"
        )
    return Optional(mk^)


@inline(.always)
def _lock_ws_write_mutex[
    I: Io
](
    mut io: I,
    mut mtx: LocalMutex,
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> LocalMutexGuard:
    """Acquires the split write-half `LocalMutex` while honoring `deadline_ns` and `stop_token`.
    """
    if stop_token.stop_requested():
        raise IoError.STOPPED
    if case .some(var g) = mtx.try_lock_guard():
        return g^
    var rem_opt: Optional[UInt64] = None
    if case .some(dl) = deadline_ns:
        var now = io.io_now_ns()
        if now >= dl:
            raise IoError.TIMED_OUT
        rem_opt = Optional(dl - now)
    var has_stop = stop_token.stop_possible()
    if case .some(rem) = rem_opt:
        if has_stop:
            return io.async_op(
                WithStopToken(WithTimeout(mtx.lock(), rem), stop_token)
            )
        return io.async_op(WithTimeout(mtx.lock(), rem))
    if has_stop:
        return io.async_op(WithStopToken(mtx.lock(), stop_token))
    return io.async_op(mtx.lock())


struct _WsSplitWriteState(Deinitable, not Movable):
    """Shared refcounted write-side state coordinating `WsReadHalf` control replies with `WsWriteHalf`.

    `write_mutex` serializes `WsWriteHalf` data/control sends with `WsReadHalf`
    RFC 6455 control replies (`auto_pong`, `CLOSE` echo, protocol-error `CLOSE`)
    on the same shard without ever holding the lock across socket reads.
    """

    var refs: Atomic[UInt8]
    var write_mutex: LocalMutex
    var half: Optional[WsWriteTransport]
    var config: WsConfig
    var is_server: Bool
    var is_h2: Bool
    var deflate_enabled: Bool
    var close_sent: Bool
    var write_half_dropped: Bool
    var tx_buf: BytesMut
    var deflate: _WsOutboundDeflate
    var slab: Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]]


def _alloc_ws_split_write_state_mem[
    I: Io
](mut io: I) -> Tuple[
    MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin],
    Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]],
]:
    comptime if size_of[_WsSplitWriteState]() <= 4096 and align_of[
        _WsSplitWriteState
    ]() <= 64:
        var slab_opt = io.io_shard_slab_ptr()
        if case .some(slab) = slab_opt:
            if case .some(blk) = slab[].alloc[_WsSplitWriteState]():
                return (blk, slab_opt)
    var mem = alloc(Layout[_WsSplitWriteState].single())
    return (
        mem^.into_thin().unsafe_leak(),
        Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]](None),
    )


def _alloc_ws_split_write_state[
    I: Io
](
    mut io: I,
    var half: WsWriteTransport,
    config: WsConfig,
    is_server: Bool,
    var tx_buf: BytesMut,
    var deflate: _WsOutboundDeflate,
    close_sent: Bool,
    initial_refs: UInt8,
) -> MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]:
    var ptr, slab_out = _alloc_ws_split_write_state_mem(io)

    var is_h2 = half.is_h2()
    var def_en = deflate.enabled

    def _init_refs() -> Atomic[UInt8]:
        return Atomic[UInt8](UInt8(2))

    def _init_mtx() -> LocalMutex:
        return LocalMutex()

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_refs)
    _ = initial_refs
    Pointer(to=ptr[].write_mutex).unsafe_write(init_with=_init_mtx)
    Pointer(to=ptr[].half).unsafe_write(Optional(half^))
    Pointer(to=ptr[].config).unsafe_write(config)
    Pointer(to=ptr[].is_server).unsafe_write(is_server)
    Pointer(to=ptr[].is_h2).unsafe_write(is_h2)
    Pointer(to=ptr[].deflate_enabled).unsafe_write(def_en)
    Pointer(to=ptr[].close_sent).unsafe_write(close_sent)
    Pointer(to=ptr[].write_half_dropped).unsafe_write(False)
    Pointer(to=ptr[].tx_buf).unsafe_write(tx_buf^)
    Pointer(to=ptr[].deflate).unsafe_write(deflate^)
    Pointer(to=ptr[].slab).unsafe_write(slab_out)
    return ptr


def _alloc_ws_split_write_state_standalone(
    var half: WsWriteTransport,
    config: WsConfig,
    is_server: Bool,
    var tx_buf: BytesMut,
    var deflate: _WsOutboundDeflate,
    close_sent: Bool,
) -> MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]:
    var mem = alloc(Layout[_WsSplitWriteState].single())
    var ptr = mem^.into_thin().unsafe_leak()
    var is_h2 = half.is_h2()
    var def_en = deflate.enabled

    def _init_refs() -> Atomic[UInt8]:
        return Atomic[UInt8](UInt8(1))

    def _init_mtx() -> LocalMutex:
        return LocalMutex()

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_refs)
    Pointer(to=ptr[].write_mutex).unsafe_write(init_with=_init_mtx)
    Pointer(to=ptr[].half).unsafe_write(Optional(half^))
    Pointer(to=ptr[].config).unsafe_write(config)
    Pointer(to=ptr[].is_server).unsafe_write(is_server)
    Pointer(to=ptr[].is_h2).unsafe_write(is_h2)
    Pointer(to=ptr[].deflate_enabled).unsafe_write(def_en)
    Pointer(to=ptr[].close_sent).unsafe_write(close_sent)
    Pointer(to=ptr[].write_half_dropped).unsafe_write(False)
    Pointer(to=ptr[].tx_buf).unsafe_write(tx_buf^)
    Pointer(to=ptr[].deflate).unsafe_write(deflate^)
    Pointer(to=ptr[].slab).unsafe_write(
        Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]](None)
    )
    return ptr


@inline(.always)
def _release_ws_split_write_state(
    state: Optional[MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]]
):
    if case .some(p) = state:
        if p[].refs.fetch_sub[ordering=.acquire_release](UInt8(1)) == UInt8(1):
            var slab_opt = p[].slab
            p.unsafe_deinit_pointee()
            comptime if size_of[_WsSplitWriteState]() <= 4096 and align_of[
                _WsSplitWriteState
            ]() <= 64:
                if case .some(slab) = slab_opt:
                    slab[].free_typed[_WsSplitWriteState](p)
                    return
            dealloc(
                ThinAllocation[_WsSplitWriteState](
                    unsafe_owned_ptr=p
                ).unsafe_with_layout(Layout[_WsSplitWriteState].single())
            )


def _send_shared_pong[
    I: Io
](
    mut io: I,
    state: Optional[MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]],
    payload: Span[UInt8, _],
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises WsError:
    guard case .some(p) = state else:
        return
    var guard_mtx: LocalMutexGuard
    try:
        guard_mtx = _lock_ws_write_mutex(
            io, p[].write_mutex, deadline_ns, stop_token
        )
    except err:
        if err == IoError.STOPPED or err == IoError.CANCELED:
            return
        if err == IoError.TIMED_OUT:
            raise WsError.simple(
                WsErrorCode.TIMEOUT, "websocket auto-pong timed out"
            )
        raise WsError.from_io_error(err, "websocket auto-pong lock failed")

    if not p[].half:
        _ = guard_mtx^
        return

    var mask_key = _make_outbound_mask_key(io, p[].is_server)
    p[].tx_buf.clear()
    try:
        p[].deflate.encode_frame_maybe_compressed(
            p[].tx_buf, True, WS_OPCODE_PONG, payload, mask_key
        )
    except err:
        _ = guard_mtx^
        raise err.to_ws_error()

    var rem_tmo: Optional[Duration] = None
    if case .some(dl) = deadline_ns:
        var now = io.io_now_ns()
        if now >= dl:
            _ = guard_mtx^
            raise WsError.simple(
                WsErrorCode.TIMEOUT, "websocket auto-pong timed out"
            )
        rem_tmo = Optional(Duration.ns(dl - now))
    try:
        p[].half.value().write_all(
            io, p[].tx_buf.as_span(), timeout=rem_tmo, stop_token=stop_token
        )
    except err:
        p[].tx_buf.clear()
        _shrink_bytes_mut_if_oversized(
            p[].tx_buf,
            p[].config.max_retained_buffer_bytes,
            _WS_BASELINE_BUF_CAP,
        )
        _ = guard_mtx^
        raise WsError.from_io_error(err, "websocket auto-pong write failed")
    p[].tx_buf.clear()
    _shrink_bytes_mut_if_oversized(
        p[].tx_buf, p[].config.max_retained_buffer_bytes, _WS_BASELINE_BUF_CAP
    )
    _ = guard_mtx^


def _send_shared_close_code_best_effort[
    I: Io
](
    mut io: I,
    state: Optional[MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]],
    code: UInt16,
):
    guard case .some(p) = state else:
        return
    var tmo = p[].config.close_timeout
    var dl = Optional(io.io_now_ns() + tmo.as_ns())
    try:
        var guard_mtx = _lock_ws_write_mutex(
            io, p[].write_mutex, dl, StopToken()
        )
        if p[].close_sent or not Bool(p[].half):
            _ = guard_mtx^
            return
        p[].close_sent = True
        p[].tx_buf.clear()
        if p[].tx_buf.spare_capacity() < 12:
            p[].tx_buf.reserve(12)
        var mask_key = _make_outbound_mask_key(io, p[].is_server)
        var payload: Array[UInt8, 2] = [
            UInt8((code >> 8) & 0xFF),
            UInt8(code & 0xFF),
        ]
        WsFrameCodec.encode_frame(
            p[].tx_buf, True, WS_OPCODE_CLOSE, Span(payload), mask_key
        )
        p[].half.value().write_all(
            io, p[].tx_buf.as_span(), timeout=Optional(tmo)
        )
        p[].tx_buf.clear()
        _shrink_bytes_mut_if_oversized(
            p[].tx_buf,
            p[].config.max_retained_buffer_bytes,
            _WS_BASELINE_BUF_CAP,
        )
        _ = guard_mtx^
    except:
        pass


struct WsReadHalf(Deinitable, Movable):
    """Read half of a split full-duplex `WebSocket` (works over H1 `UpgradedIo` and H2 `H2StreamIo`).

    Preserves full RFC 6455 control-frame handling (`auto_pong` on `PING`,
    automatic `CLOSE` echo, and protocol-error `CLOSE` frame emission) via
    shared fiber-safe write coordination with `WsWriteHalf`.
    """

    var _half: WsReadTransport
    var _codec: WsFrameCodec
    var _stop_token: StopToken
    var _closed: Bool
    var _auto_pong: Bool
    var _read_buf: List[UInt8]
    var _shared_write: Optional[
        MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        var half: WsReadTransport,
        var codec: WsFrameCodec,
        stop_token: StopToken,
        var read_buf: List[UInt8],
        auto_pong: Bool = True,
        shared_write: Optional[
            MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self._half = half^
        self._codec = codec^
        self._stop_token = stop_token.copy()
        self._closed = False
        self._auto_pong = auto_pong
        self._read_buf = read_buf^
        if len(self._read_buf) < 4096:
            self._read_buf.resize(4096, UInt8(0))
        self._shared_write = shared_write

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^
        self._codec = move._codec^
        self._stop_token = move._stop_token^
        self._closed = move._closed
        self._auto_pong = move._auto_pong
        self._read_buf = move._read_buf^
        self._shared_write = move._shared_write

    def __deinit__(deinit self):
        _release_ws_split_write_state(self._shared_write)
        _ = self._half^
        _ = self._codec^
        _ = self._stop_token^
        _ = self._read_buf^

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._half.is_h2()

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._codec.is_deflate_enabled()

    def recv[I: Io](mut self, mut io: I) raises WsError -> Optional[WsMessage]:
        """Reads and decodes the next WebSocket message (with `auto_pong` & `CLOSE` echo).
        """
        var tok = self._stop_token.copy()
        return self.recv_with(io, None, tok)

    def recv_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        """Reads the next WebSocket message with bounded `timeout` and `stop_token`.

        Automatically replies `PONG` when `auto_pong=True`, echoes peer `CLOSE`
        if no Close frame was already sent, and emits a best-effort protocol-error
        `CLOSE` frame on `WsCodecError`.
        """
        if self._closed:
            return None
        var eff_stop = (
            stop_token.copy() if stop_token.stop_possible() else self._stop_token.copy()
        )
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            deadline_ns = Optional(io.io_now_ns() + dur.as_ns())
        while True:
            var msg_opt: Optional[WsMessage]
            try:
                msg_opt = self._codec.next_message()
            except err:
                self._closed = True
                _send_shared_close_code_best_effort(
                    io, self._shared_write, err.close_code
                )
                raise err.to_ws_error()
            if msg_opt:
                var msg = msg_opt.unsafe_take()
                if msg.is_ping() and self._auto_pong:
                    _send_shared_pong(
                        io,
                        self._shared_write,
                        msg.data.as_span(),
                        deadline_ns,
                        eff_stop,
                    )
                elif msg.is_close():
                    self._closed = True
                    var echo_code = (
                        WsCloseCode.NORMAL if msg.close_code
                        == WsCloseCode.NO_STATUS_RECEIVED else msg.close_code
                    )
                    _send_shared_close_code_best_effort(
                        io, self._shared_write, echo_code
                    )
                return Optional(msg^)

            if eff_stop.stop_requested() or self._stop_token.stop_requested():
                self._closed = True
                return None

            var rem_tmo: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                rem_tmo = Optional(Duration.ns(dl - now))

            var n: Int
            try:
                n = self._half.read_with(
                    io, Span(self._read_buf), rem_tmo, eff_stop
                )
            except err:
                if err == IoError.STOPPED or err == IoError.CANCELED:
                    self._closed = True
                    return None
                if err == IoError.TIMED_OUT:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                self._closed = True
                raise WsError.from_io_error(err, "websocket read failed")
            if n <= 0:
                self._closed = True
                return None
            self._codec.feed(
                Span(self._read_buf).unsafe_subspan(offset=0, length=n)
            )

    def close[I: Io](deinit self, mut io: I) raises WsError:
        var shared = self._shared_write
        _ = self._codec^
        _ = self._stop_token^
        _ = self._read_buf^
        var close_err: Optional[WsError] = None
        try:
            self._half^.close(io)
        except err:
            close_err = Optional(
                WsError.from_io_error(err, "websocket read half close failed")
            )
        if case .some(p) = shared:
            if p[].write_half_dropped and Bool(p[].half):
                var wh = p[].half.unsafe_take()
                try:
                    wh^.close_with(io, Optional(p[].config.close_timeout))
                except:
                    pass
        _release_ws_split_write_state(shared)
        if case .some(e) = close_err:
            raise e.copy()

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        var shared = self._shared_write
        _ = self._codec^
        _ = self._stop_token^
        _ = self._read_buf^
        var close_err: Optional[WsError] = None
        try:
            self._half^.close_with(io, timeout, stop_token)
        except err:
            close_err = Optional(
                WsError.from_io_error(err, "websocket read half close failed")
            )
        if case .some(p) = shared:
            if p[].write_half_dropped and Bool(p[].half):
                var wh = p[].half.unsafe_take()
                try:
                    wh^.close_with(io, timeout, stop_token)
                except:
                    pass
        _release_ws_split_write_state(shared)
        if case .some(e) = close_err:
            raise e.copy()

    def abort[I: Io](deinit self, mut io: I):
        var shared = self._shared_write
        _ = self._codec^
        _ = self._stop_token^
        _ = self._read_buf^
        self._half^.abort(io)
        if case .some(p) = shared:
            if p[].write_half_dropped and Bool(p[].half):
                var wh = p[].half.unsafe_take()
                wh^.abort(io)
        _release_ws_split_write_state(shared)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingWsReadHalf[
        io_origin=io_origin, I=I
    ]:
        """Wraps this `WsReadHalf` in a linear (`not Deinitable`) RAII closing guard.
        """
        return ClosingWsReadHalf[io_origin=io_origin, I=I](self^, io)


struct WsWriteHalf(Deinitable, Movable):
    """Write half of a split full-duplex `WebSocket` (works over H1 `UpgradedIo` and H2 `H2StreamIo`).
    """

    var _state: Optional[
        MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        var half: WsWriteTransport,
        config: WsConfig,
        is_server: Bool,
        var tx_buf: BytesMut,
        var deflate: _WsOutboundDeflate,
        close_sent: Bool = False,
    ):
        self._state = Optional(
            _alloc_ws_split_write_state_standalone(
                half^, config, is_server, tx_buf^, deflate^, close_sent
            )
        )

    def __init__(
        out self,
        *,
        shared_state: MutPointer[_WsSplitWriteState, MutUnsafeUntrackedOrigin],
    ):
        self._state = Optional(shared_state)

    def __init__(out self, *, deinit move: Self):
        self._state = move._state

    def __deinit__(deinit self):
        if case .some(p) = self._state:
            p[].write_half_dropped = True
            _release_ws_split_write_state(self._state)

    @inline(.always)
    def is_h2(self) -> Bool:
        if case .some(p) = self._state:
            return p[].is_h2
        return False

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        if case .some(p) = self._state:
            return p[].deflate_enabled
        return False

    def _send_frame_raw[
        I: Io
    ](
        mut self,
        mut io: I,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        guard case .some(p) = self._state else:
            raise WsError.simple(
                WsErrorCode.CLOSED, "websocket write half closed"
            )
        var guard_mtx: LocalMutexGuard
        try:
            guard_mtx = _lock_ws_write_mutex(
                io, p[].write_mutex, None, stop_token
            )
        except err:
            raise WsError.from_io_error(err, "websocket write lock failed")

        if not p[].half:
            _ = guard_mtx^
            raise WsError.simple(
                WsErrorCode.CLOSED, "websocket write half closed"
            )
        if p[].close_sent and opcode < 0x8:
            _ = guard_mtx^
            raise WsError.simple(
                WsErrorCode.CLOSED,
                "cannot send WebSocket data frame after Close frame was sent",
            )
        var mask_key: Optional[Array[UInt8, 4]]
        try:
            mask_key = _make_outbound_mask_key(io, p[].is_server)
        except err:
            _ = guard_mtx^
            raise err^
        p[].tx_buf.clear()
        try:
            p[].deflate.encode_frame_maybe_compressed(
                p[].tx_buf, fin, opcode, payload, mask_key
            )
        except err:
            _ = guard_mtx^
            raise err.to_ws_error()
        try:
            p[].half.value().write_all(
                io, p[].tx_buf.as_span(), stop_token=stop_token
            )
        except err:
            p[].tx_buf.clear()
            _shrink_bytes_mut_if_oversized(
                p[].tx_buf,
                p[].config.max_retained_buffer_bytes,
                _WS_BASELINE_BUF_CAP,
            )
            _ = guard_mtx^
            raise WsError.from_io_error(err, "websocket write failed")
        p[].tx_buf.clear()
        _shrink_bytes_mut_if_oversized(
            p[].tx_buf,
            p[].config.max_retained_buffer_bytes,
            _WS_BASELINE_BUF_CAP,
        )
        _ = guard_mtx^

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        msg: WsMessage,
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        if msg.kind == WsMessage.KIND_TEXT:
            self._send_frame_raw(
                io, True, WS_OPCODE_TEXT, msg.data.as_span(), stop_token
            )
            return
        if msg.kind == WsMessage.KIND_BINARY:
            self._send_frame_raw(
                io, True, WS_OPCODE_BINARY, msg.data.as_span(), stop_token
            )
            return
        if msg.kind == WsMessage.KIND_PING:
            self._send_frame_raw(
                io, True, WS_OPCODE_PING, msg.data.as_span(), stop_token
            )
            return
        if msg.kind == WsMessage.KIND_PONG:
            self._send_frame_raw(
                io, True, WS_OPCODE_PONG, msg.data.as_span(), stop_token
            )
            return
        guard case .some(p) = self._state else:
            raise WsError.simple(
                WsErrorCode.CLOSED, "websocket write half closed"
            )
        var guard_mtx: LocalMutexGuard
        try:
            guard_mtx = _lock_ws_write_mutex(
                io, p[].write_mutex, None, stop_token
            )
        except err:
            raise WsError.from_io_error(err, "websocket write lock failed")
        if not p[].half:
            _ = guard_mtx^
            raise WsError.simple(
                WsErrorCode.CLOSED, "websocket write half closed"
            )
        var mask_key: Optional[Array[UInt8, 4]]
        try:
            mask_key = _make_outbound_mask_key(io, p[].is_server)
        except err:
            _ = guard_mtx^
            raise err^
        p[].tx_buf.clear()
        var need = 14 + msg.close_reason.byte_length()
        if p[].tx_buf.spare_capacity() < need:
            p[].tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(p[].tx_buf, msg, mask_key)
        except err:
            _ = guard_mtx^
            raise err.to_ws_error()
        p[].close_sent = True
        try:
            p[].half.value().write_all(
                io, p[].tx_buf.as_span(), stop_token=stop_token
            )
        except err:
            _ = guard_mtx^
            raise WsError.from_io_error(err, "websocket write failed")
        _ = guard_mtx^

    @inline(.always)
    def send_text[I: Io](mut self, mut io: I, text: StringSpan) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_TEXT, text.as_bytes())

    @inline(.always)
    def send_binary[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_BINARY, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PING, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PONG, data)

    def close_frame[
        I: Io
    ](
        mut self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WsError:
        guard case .some(p) = self._state else:
            return
        var guard_mtx: LocalMutexGuard
        try:
            guard_mtx = _lock_ws_write_mutex(
                io, p[].write_mutex, None, StopToken()
            )
        except err:
            raise WsError.from_io_error(err, "websocket write lock failed")
        if p[].close_sent or not Bool(p[].half):
            _ = guard_mtx^
            return
        var mask_key: Optional[Array[UInt8, 4]]
        try:
            mask_key = _make_outbound_mask_key(io, p[].is_server)
        except err:
            _ = guard_mtx^
            raise err^
        p[].tx_buf.clear()
        var need = 14 + reason.byte_length()
        if p[].tx_buf.spare_capacity() < need:
            p[].tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(
                p[].tx_buf, WsMessage.close(code, String(reason)), mask_key
            )
        except err:
            _ = guard_mtx^
            raise err.to_ws_error()
        p[].close_sent = True
        try:
            p[].half.value().write_all(io, p[].tx_buf.as_span())
        except err:
            _ = guard_mtx^
            raise WsError.from_io_error(err, "websocket write failed")
        _ = guard_mtx^

    def close[I: Io](deinit self, mut io: I) raises WsError:
        var tmo: Optional[Duration] = None
        if case .some(p) = self._state:
            tmo = Optional(p[].config.close_timeout)
        self^.close_with(io, tmo, StopToken())

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        var state_opt = self._state
        guard case .some(p) = state_opt else:
            return
        var dl: Optional[UInt64] = None
        if case .some(d) = timeout:
            dl = Optional(io.io_now_ns() + d.as_ns())
        var half_opt: Optional[WsWriteTransport] = None
        var locked = False
        try:
            var guard_mtx = _lock_ws_write_mutex(
                io, p[].write_mutex, dl, stop_token
            )
            locked = True
            p[].write_half_dropped = True
            if p[].half:
                half_opt = Optional(p[].half.unsafe_take())
            _ = guard_mtx^
        except:
            pass
        if not locked:
            p[].write_half_dropped = True
            if case .some(var g) = p[].write_mutex.try_lock_guard():
                if p[].half:
                    half_opt = Optional(p[].half.unsafe_take())
                _ = g^
        var close_err: Optional[WsError] = None
        if half_opt:
            var rem_tmo = timeout
            if case .some(dl_ns) = dl:
                var now = io.io_now_ns()
                rem_tmo = Optional(
                    Duration.ns(dl_ns - now if dl_ns > now else 0)
                )
            try:
                half_opt.unsafe_take().close_with(io, rem_tmo, stop_token)
            except err:
                close_err = Optional(
                    WsError.from_io_error(
                        err, "websocket write half close failed"
                    )
                )
        _release_ws_split_write_state(state_opt)
        if case .some(e) = close_err:
            raise e.copy()

    def abort[I: Io](deinit self, mut io: I):
        var state_opt = self._state
        guard case .some(p) = state_opt else:
            return
        var half_opt: Optional[WsWriteTransport] = None
        var locked = False
        try:
            var guard_mtx = _lock_ws_write_mutex(
                io, p[].write_mutex, None, StopToken()
            )
            locked = True
            p[].write_half_dropped = True
            if p[].half:
                half_opt = Optional(p[].half.unsafe_take())
            _ = guard_mtx^
        except:
            pass
        if not locked:
            p[].write_half_dropped = True
            if case .some(var g) = p[].write_mutex.try_lock_guard():
                if p[].half:
                    half_opt = Optional(p[].half.unsafe_take())
                _ = g^
        if half_opt:
            half_opt.unsafe_take().abort(io)
        _release_ws_split_write_state(state_opt)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingWsWriteHalf[
        io_origin=io_origin, I=I
    ]:
        """Wraps this `WsWriteHalf` in a linear (`not Deinitable`) RAII closing guard.
        """
        return ClosingWsWriteHalf[io_origin=io_origin, I=I](self^, io)


struct WebSocket(Deinitable, Movable):
    """RFC 6455 / RFC 7692 / RFC 8441 WebSocket session over H1 `UpgradedIo` or H2 `H2StreamIo`.
    """

    var _stream: Optional[WsTransport]
    var _codec: WsFrameCodec
    var _deflate: _WsOutboundDeflate
    var _config: WsConfig
    var _is_server: Bool
    var _stop_token: StopToken
    var _protocol: Optional[String]
    var _negotiated_deflate: Optional[NegotiatedPerMessageDeflate]
    var _close_sent: Bool
    var _close_received: Bool
    var _read_buf: List[UInt8]
    var _tx_buf: BytesMut

    def __init__(
        out self,
        var stream: UpgradedIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ):
        self._stream = Optional(WsTransport.from_h1(stream^))
        self._codec = WsFrameCodec(
            config=config,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )
        self._deflate = _WsOutboundDeflate(
            config, is_server, negotiated_deflate
        )
        self._config = config
        self._is_server = is_server
        self._stop_token = stop_token.copy()
        self._protocol = protocol^
        self._negotiated_deflate = negotiated_deflate
        self._close_sent = False
        self._close_received = False
        self._read_buf = List[UInt8](capacity=4096)
        self._read_buf.resize(4096, UInt8(0))
        self._tx_buf = BytesMut(capacity=4096)

    def __init__(
        out self,
        var transport: WsTransport,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ):
        self._stream = Optional(transport^)
        self._codec = WsFrameCodec(
            config=config,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )
        self._deflate = _WsOutboundDeflate(
            config, is_server, negotiated_deflate
        )
        self._config = config
        self._is_server = is_server
        self._stop_token = stop_token.copy()
        self._protocol = protocol^
        self._negotiated_deflate = negotiated_deflate
        self._close_sent = False
        self._close_received = False
        self._read_buf = List[UInt8](capacity=4096)
        self._read_buf.resize(4096, UInt8(0))
        self._tx_buf = BytesMut(capacity=4096)

    def __init__(out self, *, deinit move: Self):
        self._stream = move._stream^
        self._codec = move._codec^
        self._deflate = move._deflate^
        self._config = move._config
        self._is_server = move._is_server
        self._stop_token = move._stop_token^
        self._protocol = move._protocol^
        self._negotiated_deflate = move._negotiated_deflate
        self._close_sent = move._close_sent
        self._close_received = move._close_received
        self._read_buf = move._read_buf^
        self._tx_buf = move._tx_buf^

    @staticmethod
    def from_upgraded(
        var stream: UpgradedIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ) -> Self:
        return Self(
            WsTransport.from_h1(stream^),
            config=config,
            stop_token=stop_token,
            protocol=protocol^,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )

    @staticmethod
    def from_h2_stream(
        var stream: H2StreamIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ) -> Self:
        return Self(
            WsTransport.from_h2(stream^),
            config=config,
            stop_token=stop_token,
            protocol=protocol^,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )

    @inline(.always)
    def protocol(ref self) -> ref[self] Optional[String]:
        return self._protocol

    @inline(.always)
    def negotiated_deflate(self) -> Optional[NegotiatedPerMessageDeflate]:
        return self._negotiated_deflate

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._deflate.enabled

    @inline(.always)
    def is_server(self) -> Bool:
        return self._is_server

    @inline(.always)
    def is_h2(self) -> Bool:
        if case .some(ref s) = self._stream:
            return s.is_h2()
        return False

    @inline(.always)
    def is_tls(self) -> Bool:
        if case .some(ref s) = self._stream:
            return s.is_tls()
        return False

    def _send_frame_raw[
        I: Io
    ](
        mut self,
        mut io: I,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
    ) raises WsError:
        if not self._stream:
            raise WsError.simple(WsErrorCode.CLOSED, "websocket closed")
        if self._close_sent and opcode < 0x8:
            raise WsError.simple(
                WsErrorCode.CLOSED,
                "cannot send WebSocket data frame after Close frame was sent",
            )
        var mask_key = _make_outbound_mask_key(io, self._is_server)
        self._tx_buf.clear()
        try:
            self._deflate.encode_frame_maybe_compressed(
                self._tx_buf, fin, opcode, payload, mask_key
            )
        except err:
            raise err.to_ws_error()
        try:
            self._stream.value().write_all(
                io, self._tx_buf.as_span(), stop_token=self._stop_token
            )
        except err:
            self._tx_buf.clear()
            _shrink_bytes_mut_if_oversized(
                self._tx_buf,
                self._config.max_retained_buffer_bytes,
                _WS_BASELINE_BUF_CAP,
            )
            raise WsError.from_io_error(err, "websocket write failed")
        self._tx_buf.clear()
        _shrink_bytes_mut_if_oversized(
            self._tx_buf,
            self._config.max_retained_buffer_bytes,
            _WS_BASELINE_BUF_CAP,
        )

    def _send_close_code_best_effort[I: Io](mut self, mut io: I, code: UInt16):
        if self._close_sent or not self._stream:
            return
        self._close_sent = True
        self._tx_buf.clear()
        if self._tx_buf.spare_capacity() < 12:
            self._tx_buf.reserve(12)
        try:
            var mask_key = _make_outbound_mask_key(io, self._is_server)
            var payload: Array[UInt8, 2] = [
                UInt8((code >> 8) & 0xFF),
                UInt8(code & 0xFF),
            ]
            WsFrameCodec.encode_frame(
                self._tx_buf, True, WS_OPCODE_CLOSE, Span(payload), mask_key
            )
            self._stream.value().write_all(io, self._tx_buf.as_span())
        except:
            pass

    def _close_stream_quiet[I: Io](mut self, mut io: I):
        if self._stream:
            var st = self._stream.unsafe_take()
            try:
                st^.close(
                    io,
                    Optional(self._config.close_timeout),
                    self._stop_token,
                )
            except:
                pass

    def recv[I: Io](mut self, mut io: I) raises WsError -> Optional[WsMessage]:
        """Receives the next WebSocket message (auto-ponging `PING` if `auto_pong=True` and echoing `CLOSE`).
        """
        var tok = self._stop_token.copy()
        return self.recv_with(io, None, tok)

    def recv_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        """Receives the next WebSocket message with bounded `timeout` and `stop_token`.
        """
        if self._close_received or not self._stream:
            return None
        var eff_stop = (
            stop_token.copy() if stop_token.stop_possible() else self._stop_token.copy()
        )
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            deadline_ns = Optional(io.io_now_ns() + dur.as_ns())
        while True:
            var msg_opt: Optional[WsMessage]
            try:
                msg_opt = self._codec.next_message()
            except err:
                self._close_received = True
                self._send_close_code_best_effort(io, err.close_code)
                self._close_stream_quiet(io)
                raise err.to_ws_error()
            if msg_opt:
                var msg = msg_opt.unsafe_take()
                if msg.is_ping() and self._config.auto_pong:
                    self._send_frame_raw(
                        io, True, WS_OPCODE_PONG, msg.data.as_span()
                    )
                elif msg.is_close():
                    self._close_received = True
                    if not self._close_sent:
                        var echo_code = (
                            WsCloseCode.NORMAL if msg.close_code
                            == WsCloseCode.NO_STATUS_RECEIVED else msg.close_code
                        )
                        self._send_close_code_best_effort(io, echo_code)
                return Optional(msg^)

            if eff_stop.stop_requested() or self._stop_token.stop_requested():
                return None

            var rem_tmo: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                rem_tmo = Optional(Duration.ns(dl - now))

            var n: Int
            try:
                n = self._stream.value().read_with(
                    io, Span(self._read_buf), rem_tmo, eff_stop
                )
            except err:
                if err == IoError.STOPPED or err == IoError.CANCELED:
                    return None
                if err == IoError.TIMED_OUT:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                raise WsError.from_io_error(err, "websocket read failed")
            if n <= 0:
                return None
            self._codec.feed(
                Span(self._read_buf).unsafe_subspan(offset=0, length=n)
            )

    def send[I: Io](mut self, mut io: I, msg: WsMessage) raises WsError:
        """Sends a `WsMessage` (masked for clients, unmasked for servers; RFC 7692 if enabled).
        """
        if not self._stream:
            raise WsError.simple(WsErrorCode.CLOSED, "websocket closed")
        if msg.kind == WsMessage.KIND_TEXT:
            self._send_frame_raw(io, True, WS_OPCODE_TEXT, msg.data.as_span())
            return
        if msg.kind == WsMessage.KIND_BINARY:
            self._send_frame_raw(io, True, WS_OPCODE_BINARY, msg.data.as_span())
            return
        if msg.kind == WsMessage.KIND_PING:
            self._send_frame_raw(io, True, WS_OPCODE_PING, msg.data.as_span())
            return
        if msg.kind == WsMessage.KIND_PONG:
            self._send_frame_raw(io, True, WS_OPCODE_PONG, msg.data.as_span())
            return
        var mask_key = _make_outbound_mask_key(io, self._is_server)
        self._tx_buf.clear()
        var need = 14 + msg.close_reason.byte_length()
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(self._tx_buf, msg, mask_key)
        except err:
            raise err.to_ws_error()
        self._close_sent = True
        try:
            self._stream.value().write_all(
                io, self._tx_buf.as_span(), stop_token=self._stop_token
            )
        except err:
            self._tx_buf.clear()
            _shrink_bytes_mut_if_oversized(
                self._tx_buf,
                self._config.max_retained_buffer_bytes,
                _WS_BASELINE_BUF_CAP,
            )
            raise WsError.from_io_error(err, "websocket write failed")
        self._tx_buf.clear()
        _shrink_bytes_mut_if_oversized(
            self._tx_buf,
            self._config.max_retained_buffer_bytes,
            _WS_BASELINE_BUF_CAP,
        )

    @inline(.always)
    def send_text[I: Io](mut self, mut io: I, text: StringSpan) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_TEXT, text.as_bytes())

    @inline(.always)
    def send_binary[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_BINARY, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PING, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PONG, data)

    def close[
        I: Io
    ](
        deinit self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WsError:
        """Initiates/completes the RFC 6455 close handshake with bounded peer-ack wait and closes transport.
        """
        var stream_opt = self._stream^
        var codec = self._codec^
        _ = self._deflate^
        var cfg = self._config
        var is_srv = self._is_server
        var stop_tok = self._stop_token^
        var close_sent = self._close_sent
        var close_received = self._close_received
        var read_buf = self._read_buf^
        var tx_buf = self._tx_buf^
        _ = self._protocol^

        if not stream_opt:
            return
        var stream = stream_opt.unsafe_take()
        var close_deadline_ns = io.io_now_ns() + cfg.close_timeout.as_ns()

        if not close_sent:
            var mask_key: Optional[Array[UInt8, 4]]
            try:
                mask_key = _make_outbound_mask_key(io, is_srv)
            except err:
                stream^.abort(io)
                raise err^
            tx_buf.clear()
            var need = 14 + reason.byte_length()
            if tx_buf.spare_capacity() < need:
                tx_buf.reserve(need)
            try:
                WsFrameCodec.encode_message(
                    tx_buf, WsMessage.close(code, String(reason)), mask_key
                )
            except err:
                stream^.abort(io)
                raise err.to_ws_error()
            try:
                stream.write_all(
                    io,
                    tx_buf.as_span(),
                    timeout=Optional(cfg.close_timeout),
                    stop_token=stop_tok,
                )
            except:
                stream^.abort(io)
                return

        if not close_received and not stop_tok.stop_requested():
            if len(read_buf) < 1024:
                read_buf.resize(1024, UInt8(0))
            var drained_bytes = 0
            var max_drain = cfg.close_drain_max_bytes
            while not close_received:
                var now = io.io_now_ns()
                if now >= close_deadline_ns or stop_tok.stop_requested():
                    break
                try:
                    var m_opt = codec.next_message()
                    if m_opt:
                        if m_opt.unsafe_take().is_close():
                            break
                        continue
                except:
                    break
                if max_drain > 0 and drained_bytes >= max_drain:
                    break
                var rem_ns = close_deadline_ns - now
                var n: Int
                try:
                    n = stream.read_with(
                        io,
                        Span(read_buf),
                        timeout=Optional(Duration.ns(rem_ns)),
                        stop_token=stop_tok,
                    )
                except:
                    break
                if n <= 0:
                    break
                drained_bytes += n
                codec.feed(Span(read_buf).unsafe_subspan(offset=0, length=n))

        var rem_close_now = io.io_now_ns()
        var rem_close_dur = Duration.ns(
            close_deadline_ns - rem_close_now if close_deadline_ns
            > rem_close_now else 0
        )
        try:
            stream^.close(io, Optional(rem_close_dur), stop_tok)
        except err:
            if (
                err != IoError.EOF
                and err != IoError.PIPE
                and err != IoError.CONNRESET
            ):
                raise WsError.from_io_error(
                    err, "websocket stream close failed"
                )

    def abort[I: Io](deinit self, mut io: I):
        var stream_opt = self._stream^
        _ = self._codec^
        _ = self._deflate^
        _ = self._stop_token^
        _ = self._protocol^
        _ = self._read_buf^
        _ = self._tx_buf^
        if stream_opt:
            stream_opt.unsafe_take().abort(io)

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises WsError -> Tuple[WsReadHalf, WsWriteHalf]:
        """Splits `WebSocket` into independent `(WsReadHalf, WsWriteHalf)` (works over both H1 and H2).
        """
        var stream_opt = self._stream^
        var codec = self._codec^
        var deflate = self._deflate^
        var cfg = self._config
        var is_srv = self._is_server
        var stop_tok = self._stop_token^
        var close_sent = self._close_sent
        var read_buf = self._read_buf^
        var tx_buf = self._tx_buf^
        _ = self._protocol^

        if not stream_opt:
            raise WsError.simple(WsErrorCode.CLOSED, "websocket closed")
        var stream = stream_opt.unsafe_take()
        var r_tr: WsReadTransport
        var w_tr: WsWriteTransport
        try:
            r_tr, w_tr = stream^.into_split(io)
        except err:
            raise WsError.from_io_error(
                err, "failed to split websocket transport"
            )
        var shared = _alloc_ws_split_write_state(
            io,
            w_tr^,
            cfg,
            is_srv,
            tx_buf^,
            deflate^,
            close_sent,
            initial_refs=UInt8(2),
        )
        var rh = WsReadHalf(
            r_tr^,
            codec^,
            stop_tok,
            read_buf^,
            auto_pong=cfg.auto_pong,
            shared_write=Optional(shared),
        )
        var wh = WsWriteHalf(shared_state=shared)
        return (rh^, wh^)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingWebSocket[
        io_origin=io_origin, I=I
    ]:
        """Wraps this `WebSocket` in a linear (`not Deinitable`) RAII closing guard.
        """
        return ClosingWebSocket[io_origin=io_origin, I=I](self^, io)


# ===-----------------------------------------------------------------------===#
# Handles & Linear Closing Guards (`not Deinitable`)
# ===-----------------------------------------------------------------------===#


struct WebSocketHandle[origin: MutOrigin](TrivialRegisterPassable):
    """Scoped handle borrowed from `ClosingWebSocket.__enter__`."""

    var _ptr: MutPointer[WebSocket, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[WebSocket, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] WebSocket:
        return self._ptr[]

    @inline(.always)
    def protocol(self) -> ref[Self.origin] Optional[String]:
        return self._ptr[].protocol()

    @inline(.always)
    def negotiated_deflate(self) -> Optional[NegotiatedPerMessageDeflate]:
        return self._ptr[].negotiated_deflate()

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._ptr[].is_deflate_enabled()

    @inline(.always)
    def is_server(self) -> Bool:
        return self._ptr[].is_server()

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._ptr[].is_h2()

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

    @inline(.always)
    def recv[I: Io](self, mut io: I) raises WsError -> Optional[WsMessage]:
        return self._ptr[].recv(io)

    @inline(.always)
    def recv_with[
        I: Io
    ](
        self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        return self._ptr[].recv_with(io, timeout, stop_token)

    @inline(.always)
    def send[I: Io](self, mut io: I, msg: WsMessage) raises WsError:
        self._ptr[].send(io, msg)

    @inline(.always)
    def send_text[I: Io](self, mut io: I, text: StringSpan) raises WsError:
        self._ptr[].send_text(io, text)

    @inline(.always)
    def send_binary[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises WsError:
        self._ptr[].send_binary(io, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._ptr[].send_ping(io, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._ptr[].send_pong(io, data)


struct ClosingWebSocket[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingWebSocket must be consumed via `with ws^.closing(io) as h:`,"
        " `.close()`, `.abort()`, or `.into_inner()`"
    ),
    Movable,
):
    """Linear (`not Deinitable`) RAII lifecycle guard guaranteeing `WebSocket` shutdown.
    """

    var ws: WebSocket
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(out self, var ws: WebSocket, ref[Self.io_origin] io: Self.I):
        self.ws = ws^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> WebSocketHandle[origin_of(self.ws)] __accesses(none Self.io_origin):
        return WebSocketHandle[origin_of(self.ws)](Pointer(to=self.ws))

    @inline(.always)
    def into_inner(deinit self) -> WebSocket:
        return self.ws^

    @inline(.always)
    def close(
        deinit self,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WsError:
        self.ws^.close(self._io[], code, reason)

    @inline(.always)
    def abort(deinit self):
        self.ws^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        try:
            self.ws^.close(self._io[])
        except:
            pass


struct WsReadHalfHandle[origin: MutOrigin](TrivialRegisterPassable):
    """Scoped handle borrowed from `ClosingWsReadHalf.__enter__`."""

    var _ptr: MutPointer[WsReadHalf, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[WsReadHalf, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] WsReadHalf:
        return self._ptr[]

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._ptr[].is_h2()

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._ptr[].is_deflate_enabled()

    @inline(.always)
    def recv[I: Io](self, mut io: I) raises WsError -> Optional[WsMessage]:
        return self._ptr[].recv(io)

    @inline(.always)
    def recv_with[
        I: Io
    ](
        self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        return self._ptr[].recv_with(io, timeout, stop_token)


struct ClosingWsReadHalf[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingWsReadHalf must be consumed via `with rh^.closing(io) as r:`,"
        " `.close()`, `.abort()`, or `.into_inner()`"
    ),
    Movable,
):
    """Linear (`not Deinitable`) RAII lifecycle guard for `WsReadHalf`."""

    var half: WsReadHalf
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, var half: WsReadHalf, ref[Self.io_origin] io: Self.I
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> WsReadHalfHandle[origin_of(self.half)] __accesses(none Self.io_origin):
        return WsReadHalfHandle[origin_of(self.half)](Pointer(to=self.half))

    @inline(.always)
    def into_inner(deinit self) -> WsReadHalf:
        return self.half^

    @inline(.always)
    def close(deinit self) raises WsError:
        self.half^.close(self._io[])

    @inline(.always)
    def close_with(
        deinit self,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        self.half^.close_with(self._io[], timeout, stop_token)

    @inline(.always)
    def abort(deinit self):
        self.half^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        try:
            self.half^.close(self._io[])
        except:
            pass


struct WsWriteHalfHandle[origin: MutOrigin](TrivialRegisterPassable):
    """Scoped handle borrowed from `ClosingWsWriteHalf.__enter__`."""

    var _ptr: MutPointer[WsWriteHalf, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[WsWriteHalf, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] WsWriteHalf:
        return self._ptr[]

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._ptr[].is_h2()

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._ptr[].is_deflate_enabled()

    @inline(.always)
    def send[
        I: Io
    ](
        self,
        mut io: I,
        msg: WsMessage,
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        self._ptr[].send(io, msg, stop_token)

    @inline(.always)
    def send_text[I: Io](self, mut io: I, text: StringSpan) raises WsError:
        self._ptr[].send_text(io, text)

    @inline(.always)
    def send_binary[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises WsError:
        self._ptr[].send_binary(io, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._ptr[].send_ping(io, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._ptr[].send_pong(io, data)

    @inline(.always)
    def close_frame[
        I: Io
    ](
        self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WsError:
        self._ptr[].close_frame(io, code, reason)


struct ClosingWsWriteHalf[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingWsWriteHalf must be consumed via `with wh^.closing(io) as w:`,"
        " `.close()`, `.abort()`, or `.into_inner()`"
    ),
    Movable,
):
    """Linear (`not Deinitable`) RAII lifecycle guard for `WsWriteHalf`."""

    var half: WsWriteHalf
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, var half: WsWriteHalf, ref[Self.io_origin] io: Self.I
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> WsWriteHalfHandle[origin_of(self.half)] __accesses(
        none Self.io_origin
    ):
        return WsWriteHalfHandle[origin_of(self.half)](Pointer(to=self.half))

    @inline(.always)
    def into_inner(deinit self) -> WsWriteHalf:
        return self.half^

    @inline(.always)
    def close(deinit self) raises WsError:
        self.half^.close(self._io[])

    @inline(.always)
    def close_with(
        deinit self,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        self.half^.close_with(self._io[], timeout, stop_token)

    @inline(.always)
    def abort(deinit self):
        self.half^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        try:
            self.half^.close(self._io[])
        except:
            pass
