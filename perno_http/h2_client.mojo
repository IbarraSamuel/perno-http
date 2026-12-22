"""Layer-1 HTTP/2 multiplexed client connection driver (`H2ClientConn`).

Implements:
  - `MaybeTlsStream[TcpStream].into_split(io)` with dedicated reader & writer
    fibers managed by a structured `ScopedIoGroup` supervisor fiber.
  - Dual-ring priority outbound queue prioritizing control frames (`SETTINGS`
    ACK, `PING` ACK, `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`) ahead of bulk
    `HEADERS` / `DATA` frames with zero-alloc `ConnWriteBuf` coalescing.
  - Strictly ordered stream ID allocation + HPACK encoding so `HEADERS` always
    hit the wire in ascending odd `stream_id` order (`1, 3, 5, ...`).
  - Mode A `H2BodySlot` pooling (`alloc_spy == 0` in steady state) with
    incremental recv `WINDOW_UPDATE` release and immediate `RST_STREAM(CANCEL)`
    when a client drops an unread `Body.Stream`.
  - Immediate `GOAWAY` pool-eviction callback while letting in-flight streams
    (`stream_id <= last_stream_id`) complete cleanly.
"""

from std.collections import List, Span
from std.memory import (
    Allocation,
    Layout,
    MaybeUninit,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)

from perno import Duration, IoError, StopSource, StopToken, TcpStream
from perno.bytes import BufChain, Bytes, BytesMut
from perno.spi import (
    Io,
    LocalNotify,
    OwnedReadHalf,
    OwnedWriteHalf,
    WaitNode,
    WithStopToken,
    WithTimeout,
    WorkerHandle,
)
from perno_http._compat import forget_deinit, rebind_var
from perno_http.body import (
    Body,
    BodyEvent,
    BodySender,
    BodyStream,
    H2AbortFn,
    H2BodySlot,
    H2ConsumeFn,
)
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.h1_client import _build_conn_info
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.spi.h2_codec import (
    H2Codec,
    H2Config,
    H2Role,
    H2StepEvent,
    H2StepEventKind,
    H2StreamIndexMap,
    H2StreamState,
)
from perno_http.spi.h2_frame import (
    H2_DEFAULT_MAX_FRAME_SIZE,
    H2Flags,
    encode_data_frame_header,
    encode_goaway,
    encode_headers_and_continuations,
)
from perno_http.spi.hpack import (
    H2ExtendedConnectProtocol,
    HpackPseudoHeaders,
    _is_valid_h2_tchar_token,
)
from perno_http.status import StatusCode
from perno_http.version import Version
from perno_tls import (
    MaybeTlsReadHalf,
    MaybeTlsStream,
    MaybeTlsWriteHalf,
)


comptime H2GoawayCallbackFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
) thin -> None


def _parse_status_bytes(b: Bytes) raises HttpError -> StatusCode:
    var sp = b.as_span()
    if len(sp) != 3:
        raise HttpError.simple(
            HttpErrorCode.INVALID_STATUS, "invalid H2 :status length"
        )
    var code = (
        UInt16(sp[0] - UInt8(ord("0"))) * 100
        + UInt16(sp[1] - UInt8(ord("0"))) * 10
        + UInt16(sp[2] - UInt8(ord("0")))
    )
    return StatusCode.from_u16(code)


def _h2_remaining_timeout[
    I: Io
](mut io: I, deadline_ns: Optional[UInt64]) raises HttpError -> Optional[
    Duration
]:
    guard case .some(dl) = deadline_ns else:
        return None
    var now = io.io_now_ns()
    if now >= dl:
        raise HttpError.simple(HttpErrorCode.TIMEOUT, "H2 request timed out")
    return Optional(Duration(dl - now))


def _await_notify_with_deadline[
    I: Io
](
    mut io: I,
    mut notify: LocalNotify,
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises HttpError:
    if stop_token.stop_requested():
        raise HttpError.simple(HttpErrorCode.STOPPED, "H2 operation stopped")
    if case .some(dl) = deadline_ns:
        var now = io.io_now_ns()
        if now >= dl:
            raise HttpError.simple(
                HttpErrorCode.TIMEOUT, "H2 operation timed out"
            )
        var rem = dl - now
        try:
            if stop_token.stop_possible():
                io.async_op(
                    WithStopToken(
                        WithTimeout(notify.notified(), rem),
                        stop_token,
                    )
                )
            else:
                io.async_op(WithTimeout(notify.notified(), rem))
        except err:
            raise HttpError.from_io_error(err, "H2 wait failed")
    else:
        try:
            if stop_token.stop_possible():
                io.async_op(WithStopToken(notify.notified(), stop_token))
            else:
                io.async_op(notify.notified())
        except err:
            raise HttpError.from_io_error(err, "H2 wait failed")


# ===-----------------------------------------------------------------------===#
# Pooled Stream Slot & H2BodySlot Lifecycle
# ===-----------------------------------------------------------------------===#


struct _H2StreamSlot(Deinitable, not Movable):
    var stream_id: UInt32
    var active: Bool
    var reader_attached: Bool
    var caller_attached: Bool
    var locally_aborted: Bool
    var headers_ready: Bool
    var response_end_stream: Bool
    var response_status: StatusCode
    var response_headers: HeaderMap
    var headers_err: Optional[HttpError]
    var headers_notify: LocalNotify
    var reader_bslot: Optional[MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]]
    var caller_bslot: Optional[MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]]

    def __init__(out self):
        self.stream_id = 0
        self.active = False
        self.reader_attached = False
        self.caller_attached = False
        self.locally_aborted = False
        self.headers_ready = False
        self.response_end_stream = False
        self.response_status = StatusCode.OK
        self.response_headers = HeaderMap()
        self.headers_err = None
        self.headers_notify = LocalNotify()
        self.reader_bslot = None
        self.caller_bslot = None

    def reset_for_reuse(mut self):
        self.stream_id = 0
        self.active = False
        self.reader_attached = False
        self.caller_attached = False
        self.locally_aborted = False
        self.headers_ready = False
        self.response_end_stream = False
        self.response_status = StatusCode.OK
        self.response_headers.clear()
        self.headers_err = None
        _ = self.headers_notify.try_consume()
        self.reader_bslot = None
        self.caller_bslot = None

    @staticmethod
    def allocate() -> MutPointer[Self, MutUnsafeUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()

        def _mk() -> _H2StreamSlot:
            return _H2StreamSlot()

        ptr.unsafe_write(init_with=_mk)
        return ptr

    @staticmethod
    def free_slot(ptr: MutPointer[Self, MutUnsafeUntrackedOrigin]):
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


struct _H2BodySlotTag(Deinitable, not Movable):
    """Per-stream context attached to `H2BodySlot.ctx`."""

    var core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
    var stream_id: UInt32
    var bslot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]
    var stream_slot: Optional[
        MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],
        stream_id: UInt32,
        bslot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin],
        stream_slot: Optional[
            MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
        ],
    ):
        self.core = core
        self.stream_id = stream_id
        self.bslot = bslot
        self.stream_slot = stream_slot

    @staticmethod
    def allocate(
        core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],
        stream_id: UInt32,
        bslot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin],
        stream_slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin],
    ) -> MutPointer[Self, MutUnsafeUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()

        def _mk() {core, stream_id, bslot, stream_slot} -> _H2BodySlotTag:
            return _H2BodySlotTag(core, stream_id, bslot, Optional(stream_slot))

        ptr.unsafe_write(init_with=_mk)
        return ptr

    @staticmethod
    def free_tag(ptr: MutPointer[Self, MutUnsafeUntrackedOrigin]):
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


def _h2_client_on_consume(
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], consumed: Int
):
    if consumed <= 0:
        return
    var tag = ctx.unsafe_bitcast[_H2BodySlotTag]()
    var core = tag[].core
    if core[].closed or core[].fatal_err:
        return
    var cbuf = core[].outbound.acquire_ctrl_buf()
    core[].codec.release_recv_window(tag[].stream_id, consumed, cbuf)
    core[].push_ctrl_buf(cbuf^)


def _h2_client_on_abort(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var tag = ctx.unsafe_bitcast[_H2BodySlotTag]()
    var core = tag[].core
    var sid = tag[].stream_id
    if sid == 0:
        return

    # Drain any unread buffered DATA bytes and return them to conn recv window
    var unconsumed = 0
    var bs = tag[].bslot
    while case .some(var ev) = bs[].channel.try_recv():
        if ev.is_data():
            unconsumed += len(ev.take_data())

    var cbuf = core[].outbound.acquire_ctrl_buf()
    if unconsumed > 0:
        core[].codec.release_recv_window(UInt32(0), unconsumed, cbuf)

    if not core[].closed and not core[].fatal_err:
        if core[].codec.get_stream_state(sid).code != 4:  # not CLOSED
            core[].codec.mark_local_rst_stream(sid, H2ErrorCode.CANCEL, cbuf)
    core[].push_ctrl_buf(cbuf^)

    # Detach and release reader's slot ref if reader hasn't detached yet
    core[].finish_slot_from_abort(sid)


def _h2_client_free_body_slot(raw: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var bslot = raw.unsafe_bitcast[H2BodySlot]()
    var tag = bslot[].ctx.unsafe_bitcast[_H2BodySlotTag]()
    var core = tag[].core
    tag[].stream_id = 0
    tag[].stream_slot = None

    # Drain any leftover events so channel stays open & clean for reuse
    while Bool(bslot[].channel.try_recv()):
        pass
    bslot[].aborted = False
    bslot[].eof = False
    bslot[].refcount = 1

    if core[].shutting_down_slots:
        _H2BodySlotTag.free_tag(tag)
        bslot[].ctx = MutOpaquePointer[
            MutUnsafeUntrackedOrigin
        ].unsafe_dangling()
        bslot.unsafe_deinit_pointee()
        dealloc(
            Allocation[H2BodySlot](
                unsafe_owned_ptr=bslot,
                layout=Layout[H2BodySlot].single(),
            )
        )
    else:
        core[].free_body_slots.append(bslot)
    core[].release()


# ===-----------------------------------------------------------------------===#
# Outbound Dual-Ring Priority Queue
# ===-----------------------------------------------------------------------===#


struct _H2ClientDataEntry(Defaultable, Movable):
    var hdr: BytesMut
    var payload: Bytes

    @inline(.always)
    def __init__(out self):
        self.hdr = BytesMut()
        self.payload = Bytes()

    @inline(.always)
    def __init__(out self, var hdr: BytesMut, var payload: Bytes):
        self.hdr = hdr^
        self.payload = payload^

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self.hdr = move.hdr^
        self.payload = move.payload^

    @inline(.always)
    def into_parts(deinit self) -> Tuple[BytesMut, Bytes]:
        return (self.hdr^, self.payload^)


struct _H2ClientOutboundQueue(Defaultable, Deinitable, not Movable):
    """Dual-ring priority queue using pooled `BytesMut` buffers.

    Producers acquire a dedicated `BytesMut` per frame/batch and transfer
    ownership into the queue; bulk `DATA` payloads are attached as zero-copy
    `Bytes` segments alongside the 9-byte frame header so large uploads avoid
    copying into `BytesMut`. The writer fiber drains into `ConnWriteBuf`, calls
    `reset_after_write()` (restoring `refcount == 1`), and recycles each
    `BytesMut` back into the free pool for deterministic zero-alloc steady
    state under any scheduling order.
    """

    comptime DATA_RING_CAP: Int = 256
    comptime CTRL_POOL_INIT: Int = 32
    comptime DATA_POOL_INIT: Int = 32
    comptime CTRL_BUF_CAP: Int = 512
    comptime DATA_BUF_CAP: Int = 4096
    comptime MAX_POOL_KEEP: Int = 64

    var ctrl_queue: List[BytesMut]
    var ctrl_head: Int
    var data_queue: List[_H2ClientDataEntry]
    var data_head: Int
    var free_ctrl_bufs: List[BytesMut]
    var free_data_bufs: List[BytesMut]
    var writer_notify: LocalNotify
    var space_notify: LocalNotify
    var closed: Bool

    def __init__(out self):
        self.ctrl_queue = List[BytesMut](capacity=32)
        self.ctrl_head = 0
        self.data_queue = List[_H2ClientDataEntry](capacity=64)
        self.data_head = 0
        self.free_ctrl_bufs = List[BytesMut](capacity=Self.MAX_POOL_KEEP)
        for _ in range(Self.CTRL_POOL_INIT):
            self.free_ctrl_bufs.append(BytesMut(capacity=Self.CTRL_BUF_CAP))
        self.free_data_bufs = List[BytesMut](capacity=Self.MAX_POOL_KEEP)
        for _ in range(Self.DATA_POOL_INIT):
            self.free_data_bufs.append(BytesMut(capacity=Self.DATA_BUF_CAP))
        self.writer_notify = LocalNotify()
        self.space_notify = LocalNotify()
        self.closed = False

    @inline(.always)
    def has_ctrl(self) -> Bool:
        return self.ctrl_head < len(self.ctrl_queue)

    @inline(.always)
    def has_data(self) -> Bool:
        return self.data_head < len(self.data_queue)

    @inline(.always)
    def data_len(self) -> Int:
        return len(self.data_queue) - self.data_head

    @inline(.always)
    def is_data_full(self) -> Bool:
        return self.data_len() >= Self.DATA_RING_CAP

    @inline(.always)
    def acquire_ctrl_buf(mut self) -> BytesMut:
        if len(self.free_ctrl_bufs) > 0:
            var bm = self.free_ctrl_bufs.pop()
            bm.clear()
            return bm^
        return BytesMut(capacity=Self.CTRL_BUF_CAP)

    @inline(.always)
    def acquire_data_buf(mut self) -> BytesMut:
        if len(self.free_data_bufs) > 0:
            var bm = self.free_data_bufs.pop()
            bm.clear()
            return bm^
        return BytesMut(capacity=Self.DATA_BUF_CAP)

    @inline(.always)
    def recycle_ctrl_buf(mut self, var bm: BytesMut):
        bm.clear()
        if len(self.free_ctrl_bufs) < Self.MAX_POOL_KEEP:
            self.free_ctrl_bufs.append(bm^)

    @inline(.always)
    def recycle_data_buf(mut self, var bm: BytesMut):
        bm.clear()
        if len(self.free_data_bufs) < Self.MAX_POOL_KEEP:
            self.free_data_bufs.append(bm^)

    @inline(.always)
    def push_ctrl_buf(mut self, var bm: BytesMut):
        if self.closed or len(bm) == 0:
            self.recycle_ctrl_buf(bm^)
            return
        self.ctrl_queue.append(bm^)
        self.writer_notify.notify_one()

    @inline(.always)
    def push_data_buf(mut self, var bm: BytesMut):
        if self.closed or len(bm) == 0:
            self.recycle_data_buf(bm^)
            return
        self.data_queue.append(_H2ClientDataEntry(bm^, Bytes()))
        self.writer_notify.notify_one()

    @inline(.always)
    def push_data_segment(mut self, var hdr: BytesMut, var payload: Bytes):
        if self.closed or (len(hdr) == 0 and len(payload) == 0):
            self.recycle_data_buf(hdr^)
            return
        self.data_queue.append(_H2ClientDataEntry(hdr^, payload^))
        self.writer_notify.notify_one()

    def pop_ctrl_buf(mut self) -> Optional[BytesMut]:
        if self.ctrl_head >= len(self.ctrl_queue):
            return None
        var bm = Pointer(
            to=self.ctrl_queue[self.ctrl_head]
        ).unsafe_take_pointee()
        Pointer(to=self.ctrl_queue[self.ctrl_head]).unsafe_write(BytesMut())
        self.ctrl_head += 1
        if self.ctrl_head == len(self.ctrl_queue):
            self.ctrl_queue.clear()
            self.ctrl_head = 0
        return Optional(bm^)

    def pop_data_entry(mut self) -> Optional[_H2ClientDataEntry]:
        if self.data_head >= len(self.data_queue):
            return None
        var entry = Pointer(
            to=self.data_queue[self.data_head]
        ).unsafe_take_pointee()
        Pointer(to=self.data_queue[self.data_head]).unsafe_write(
            _H2ClientDataEntry()
        )
        self.data_head += 1
        if self.data_head == len(self.data_queue):
            self.data_queue.clear()
            self.data_head = 0
        self.space_notify.notify_all()
        return Optional(entry^)

    def close(mut self):
        self.closed = True
        self.writer_notify.notify_all()
        self.space_notify.notify_all()


# ===-----------------------------------------------------------------------===#
# _H2ClientCore (Shared Shard-Local Connection State)
# ===-----------------------------------------------------------------------===#


struct _H2ClientCore(Deinitable, not Movable):
    var supervisor_wait_node: WaitNode
    var refs: Int
    var owned_by_stream_refs: Int
    var is_https: Bool
    var codec: H2Codec
    var conn_info: ArcConnectionInfo
    var created_ns: UInt64
    var last_used_ns: UInt64
    var max_unread_body_drain_bytes: Int

    var init_stream: Optional[MaybeTlsStream[TcpStream]]
    var init_r_half: Optional[MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf]]
    var init_w_half: Optional[MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]]
    var outbound: _H2ClientOutboundQueue
    var stop_src: StopSource
    var writer_abort_src: StopSource

    # Reusable HPACK encoding scratch buffer (never split; zero allocs)
    var hpack_scratch: BytesMut

    # Active & pooled stream slots
    var active_slots: List[MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]]
    var active_slot_index: H2StreamIndexMap
    var free_slots: List[MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]]
    var free_body_slots: List[MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]]
    var shutting_down_slots: Bool

    # Notifications
    var slot_freed_notify: LocalNotify
    var window_notify: LocalNotify

    # Lifecycle state
    var closed: Bool
    var fatal_err: Optional[HttpError]
    var goaway_received: Bool
    var goaway_last_stream_id: UInt32
    var supervisor_exited: Bool

    # Supervisor lifetime: the detached supervisor fiber holds its own core ref
    # (`supervisor_ref_held`). It is released either by `close`/`abort` after
    # awaiting `supervisor_wait_node`, or (when the last owned H2 stream half is
    # dropped without close/abort) by `_h2_supervisor_done_cb` once the
    # supervisor finishes (`reap_on_supervisor_exit`).
    var worker: Optional[WorkerHandle]
    var supervisor_ref_held: Bool
    var reap_on_supervisor_exit: Bool
    var owned_conn_abort_requested: Bool

    # Pool GOAWAY callback
    var pool_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var on_goaway_fn: Optional[H2GoawayCallbackFn]

    def __init__(
        out self,
        var stream: MaybeTlsStream[TcpStream],
        var conn_info: ArcConnectionInfo,
        now_ns: UInt64,
        config: H2Config,
        is_https: Bool,
        max_unread_body_drain_bytes: Int,
    ):
        self.supervisor_wait_node = WaitNode()
        self.refs = 1
        self.owned_by_stream_refs = 0
        self.is_https = is_https
        var eff_cfg = config
        eff_cfg.auto_window_update_on_recv = False
        self.codec = H2Codec(role=H2Role.CLIENT, config=eff_cfg)
        self.conn_info = conn_info^
        self.created_ns = now_ns
        self.last_used_ns = now_ns
        self.max_unread_body_drain_bytes = max_unread_body_drain_bytes

        self.init_stream = Optional(stream^)
        self.init_r_half = None
        self.init_w_half = None
        self.outbound = _H2ClientOutboundQueue()
        self.stop_src = StopSource()
        self.writer_abort_src = StopSource()

        self.hpack_scratch = BytesMut(capacity=4096)

        self.active_slots = List[
            MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
        ](capacity=32)
        self.active_slot_index = H2StreamIndexMap(initial_buckets=256)
        self.free_slots = List[
            MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
        ](capacity=32)
        self.free_body_slots = List[
            MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]
        ](capacity=32)
        self.shutting_down_slots = False

        self.slot_freed_notify = LocalNotify()
        self.window_notify = LocalNotify()

        self.closed = False
        self.fatal_err = None
        self.goaway_received = False
        self.goaway_last_stream_id = 0x7FFF_FFFF
        self.supervisor_exited = False

        self.worker = None
        self.supervisor_ref_held = False
        self.reap_on_supervisor_exit = False
        self.owned_conn_abort_requested = False

        self.pool_ctx = MutOpaquePointer[
            MutUnsafeUntrackedOrigin
        ].unsafe_dangling()
        self.on_goaway_fn = None

    def __deinit__(deinit self):
        for i in range(len(self.active_slots)):
            _H2StreamSlot.free_slot(self.active_slots[i])
        for i in range(len(self.free_slots)):
            _H2StreamSlot.free_slot(self.free_slots[i])
        for i in range(len(self.free_body_slots)):
            var bs = self.free_body_slots[i]
            var tag = bs[].ctx.unsafe_bitcast[_H2BodySlotTag]()
            _H2BodySlotTag.free_tag(tag)
            bs[].ctx = MutOpaquePointer[
                MutUnsafeUntrackedOrigin
            ].unsafe_dangling()
            bs.unsafe_deinit_pointee()
            dealloc(
                Allocation[H2BodySlot](
                    unsafe_owned_ptr=bs,
                    layout=Layout[H2BodySlot].single(),
                )
            )

    @staticmethod
    def allocate(
        var stream: MaybeTlsStream[TcpStream],
        var conn_info: ArcConnectionInfo,
        now_ns: UInt64,
        config: H2Config,
        is_https: Bool,
        max_unread_body_drain_bytes: Int,
    ) -> MutPointer[Self, MutUnsafeUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()
        var s_ptr = Pointer(to=stream).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var ci_ptr = Pointer(to=conn_info).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        def _init_core() {
            imm s_ptr,
            imm ci_ptr,
            now_ns,
            config,
            is_https,
            max_unread_body_drain_bytes,
        } -> _H2ClientCore:
            return _H2ClientCore(
                s_ptr.unsafe_take_pointee(),
                ci_ptr.unsafe_take_pointee(),
                now_ns,
                config,
                is_https,
                max_unread_body_drain_bytes,
            )

        ptr.unsafe_write(init_with=_init_core)
        forget_deinit(stream^)
        forget_deinit(conn_info^)
        return ptr

    @inline(.always)
    def retain(mut self):
        self.refs += 1

    @staticmethod
    def release_ptr(ptr: MutPointer[Self, MutUnsafeUntrackedOrigin]):
        ptr[].refs -= 1
        if ptr[].refs <= 0:
            ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[Self](
                    unsafe_owned_ptr=ptr,
                    layout=Layout[Self].single(),
                )
            )

    @inline(.always)
    def release(mut self):
        var p = Pointer(to=self).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        Self.release_ptr(p)

    @inline(.always)
    def push_ctrl_buf(mut self, var bm: BytesMut):
        self.outbound.push_ctrl_buf(bm^)

    @inline(.always)
    def push_data_buf(mut self, var bm: BytesMut):
        self.outbound.push_data_buf(bm^)

    @inline(.always)
    def push_data_segment(mut self, var hdr: BytesMut, var payload: Bytes):
        self.outbound.push_data_segment(hdr^, payload^)

    def active_stream_count(self) -> Int:
        return len(self.active_slots)

    def can_accept_stream(self) -> Bool:
        return (
            not self.closed
            and not Bool(self.fatal_err)
            and not self.goaway_received
            and not self.supervisor_exited
            and len(self.active_slots)
            < Int(self.codec.peer_max_concurrent_streams)
        )

    def acquire_slot(
        mut self,
        self_ptr: MutPointer[Self, MutUnsafeUntrackedOrigin],
        stream_id: UInt32,
    ) -> MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]:
        var slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
        if len(self.free_slots) > 0:
            slot = self.free_slots.pop()
            slot[].reset_for_reuse()
        else:
            slot = _H2StreamSlot.allocate()

        var bslot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]
        self_ptr[].retain()
        if len(self.free_body_slots) > 0:
            bslot = self.free_body_slots.pop()
            bslot[].refcount = 2
            bslot[].aborted = False
            bslot[].eof = False
            var tag = bslot[].ctx.unsafe_bitcast[_H2BodySlotTag]()
            tag[].stream_id = stream_id
            tag[].stream_slot = Optional(slot)
        else:
            bslot = H2BodySlot.allocate(
                capacity=256,
                ctx=MutOpaquePointer[
                    MutUnsafeUntrackedOrigin
                ].unsafe_dangling(),
                on_consume_fn=Optional[H2ConsumeFn](_h2_client_on_consume),
                on_abort_fn=Optional[H2AbortFn](_h2_client_on_abort),
            )
            bslot[].refcount = 2
            bslot[].free_slot_fn = Optional[H2AbortFn](
                _h2_client_free_body_slot
            )
            var tag = _H2BodySlotTag.allocate(self_ptr, stream_id, bslot, slot)
            bslot[].ctx = tag.unsafe_bitcast[NoneType]()

        slot[].stream_id = stream_id
        slot[].active = True
        slot[].reader_attached = True
        slot[].caller_attached = True
        slot[].reader_bslot = Optional(bslot)
        slot[].caller_bslot = Optional(bslot)
        var sidx = len(self.active_slots)
        self.active_slots.append(slot)
        self.active_slot_index.put(stream_id, sidx)
        return slot

    @inline(.always)
    def find_active_slot_idx(self, stream_id: UInt32) -> Int:
        return self.active_slot_index.get(stream_id)

    def detach_reader_slot(mut self, stream_id: UInt32):
        var idx = self.find_active_slot_idx(stream_id)
        if idx < 0:
            return
        var slot = self.active_slots[idx]
        var last = len(self.active_slots) - 1
        if idx != last:
            var moved = self.active_slots[last]
            self.active_slots[idx] = moved
            self.active_slot_index.update(moved[].stream_id, idx)
        _ = self.active_slots.pop()
        self.active_slot_index.remove(stream_id)

        slot[].reader_attached = False
        slot[].active = False
        if slot[].reader_bslot:
            var rbs = slot[].reader_bslot.unsafe_take()
            if case .some(tag_ptr) = Optional(
                rbs[].ctx.unsafe_bitcast[_H2BodySlotTag]()
            ):
                tag_ptr[].stream_slot = None
            H2BodySlot.release(rbs)
        if not slot[].caller_attached:
            self.free_slots.append(slot)
        self.slot_freed_notify.notify_all()

    def release_caller_slot(
        mut self, slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ):
        if not slot[].caller_attached:
            return
        slot[].caller_attached = False
        if slot[].caller_bslot:
            var cbs = slot[].caller_bslot.unsafe_take()
            H2BodySlot.release(cbs)
        if not slot[].reader_attached:
            self.free_slots.append(slot)

    def finish_slot_from_abort(mut self, stream_id: UInt32):
        var idx = self.find_active_slot_idx(stream_id)
        if idx < 0:
            return
        var slot = self.active_slots[idx]
        slot[].locally_aborted = True
        if not slot[].headers_ready and not Bool(slot[].headers_err):
            slot[].headers_err = Optional(
                HttpError.simple(
                    HttpErrorCode.CANCEL, "stream canceled by client"
                )
            )
            slot[].headers_notify.notify_all()
        self.detach_reader_slot(stream_id)

    def fail_slot_with_err(mut self, stream_id: UInt32, var err: HttpError):
        var idx = self.find_active_slot_idx(stream_id)
        if idx < 0:
            return
        var slot = self.active_slots[idx]
        if not slot[].headers_ready:
            slot[].headers_err = Optional(err.copy())
            slot[].headers_notify.notify_all()
        if case .some(bs) = slot[].reader_bslot:
            if not bs[].aborted and not bs[].eof:
                bs[].eof = True
                _ = bs[].channel.try_send(BodyEvent.err(err^))
        self.detach_reader_slot(stream_id)

    def fail_all_active_streams(mut self, var err: HttpError):
        while len(self.active_slots) > 0:
            var sid = self.active_slots[0][].stream_id
            self.fail_slot_with_err(sid, err.copy())


# ===-----------------------------------------------------------------------===#
# Reader, Writer, and Supervisor Fibers
# ===-----------------------------------------------------------------------===#


def _h2_writer_fiber[
    I: Io
](mut io: I, var core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],):
    var w_half = core[].init_w_half.unsafe_take()
    var wbuf = ConnWriteBuf(scratch_size=1024, chain_capacity=128)
    var in_ctrl = List[BytesMut](capacity=64)
    var in_data = List[BytesMut](capacity=64)
    var abort_tok = core[].writer_abort_src.token()

    with w_half^.closing(io) as w:
        while True:
            if abort_tok.stop_requested():
                break
            wbuf.reset_after_write()
            var pushed = 0

            # 1. Drain control ring unconditionally ahead of bulk DATA
            while core[].outbound.has_ctrl() and len(in_ctrl) < 64:
                if case .some(var bm) = core[].outbound.pop_ctrl_buf():
                    in_ctrl.append(bm^)
                    var idx = len(in_ctrl) - 1
                    wbuf.push_bytes(in_ctrl[idx].split().freeze())
                    pushed += 1
                    if wbuf.total_len() >= 65536:
                        break

            # 2. Drain request/data ring up to batch budget
            while (
                wbuf.total_len() < 65536
                and len(in_data) < 64
                and core[].outbound.has_data()
            ):
                if case .some(var entry) = core[].outbound.pop_data_entry():
                    var hdr_bm, payload_b = entry^.into_parts()
                    if len(hdr_bm) > 0:
                        in_data.append(hdr_bm^)
                        var idx = len(in_data) - 1
                        wbuf.push_bytes(in_data[idx].split().freeze())
                        pushed += 1
                    else:
                        core[].outbound.recycle_data_buf(hdr_bm^)
                    if len(payload_b) > 0:
                        wbuf.push_bytes(payload_b^)
                        pushed += 1

            if pushed > 0:
                try:
                    _ = w.write_chain(
                        io,
                        wbuf.chain,
                        stop_token=abort_tok,
                    )
                except err:
                    wbuf.reset_after_write()
                    while len(in_ctrl) > 0:
                        core[].outbound.recycle_ctrl_buf(in_ctrl.pop())
                    while len(in_data) > 0:
                        core[].outbound.recycle_data_buf(in_data.pop())
                    if not Bool(core[].fatal_err):
                        core[].fatal_err = Optional(
                            HttpError.from_io_error(
                                err, "H2 client writer failed"
                            )
                        )
                    core[].fail_all_active_streams(
                        core[].fatal_err.value().copy()
                    )
                    core[].outbound.close()
                    _ = core[].stop_src.request_stop(io.worker())
                    _ = core[].writer_abort_src.request_stop(io.worker())
                    return
                wbuf.reset_after_write()
                while len(in_ctrl) > 0:
                    core[].outbound.recycle_ctrl_buf(in_ctrl.pop())
                while len(in_data) > 0:
                    core[].outbound.recycle_data_buf(in_data.pop())
                continue

            if core[].outbound.closed or abort_tok.stop_requested():
                break

            try:
                # Wait on `abort_tok` (not `stop_tok`) so graceful `close()`
                # wakes via `outbound.close()` and always flushes queued
                # `GOAWAY` before exiting.
                if abort_tok.stop_possible():
                    io.async_op(
                        WithStopToken(
                            core[].outbound.writer_notify.notified(),
                            abort_tok,
                        )
                    )
                else:
                    io.async_op(core[].outbound.writer_notify.notified())
            except:
                break

        if (
            not abort_tok.stop_requested()
            and not w.is_poisoned()
            and not Bool(core[].fatal_err)
        ):
            w.set_io_timeout(Optional(Duration.secs(2)))
            try:
                w.shutdown_write(io)
            except:
                pass


def _h2_reader_fiber[
    I: Io
](mut io: I, var core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],):
    var r_half = core[].init_r_half.unsafe_take()
    var slab = ConnReadSlab(slab_size=ConnReadSlab.DEFAULT_SLAB_SIZE)
    var pseudo = HpackPseudoHeaders()
    var headers = HeaderMap()
    var ev = H2StepEvent()
    var stop_tok = core[].stop_src.token()

    with r_half^.closing(io) as r:
        while not stop_tok.stop_requested() and not core[].closed:
            slab.prepare_read()
            var n: Int
            try:
                n = r.read_with(
                    io,
                    slab.writable_span(),
                    timeout=None,
                    stop_token=stop_tok,
                )
            except err:
                if not Bool(core[].fatal_err) and not core[].closed:
                    core[].fatal_err = Optional(
                        HttpError.from_io_error(err, "H2 client read failed")
                    )
                break

            if n == 0:
                if not Bool(core[].fatal_err):
                    core[].fatal_err = Optional(
                        HttpError.simple(
                            HttpErrorCode.CONNECTION_CLOSED,
                            "peer closed HTTP/2 connection",
                        )
                    )
                break

            slab.commit_read(n)
            var now_ns = io.io_now_ns()
            core[].last_used_ns = now_ns

            while True:
                var cbuf = core[].outbound.acquire_ctrl_buf()
                var produced = core[].codec.step(
                    slab.buf,
                    now_ns,
                    pseudo,
                    headers,
                    ev,
                    cbuf,
                )
                core[].push_ctrl_buf(cbuf^)
                if not produced:
                    break

                var kind = ev.kind
                if kind == H2StepEventKind.NONE:
                    continue
                if kind == H2StepEventKind.SETTINGS_RECEIVED:
                    core[].slot_freed_notify.notify_all()
                    core[].window_notify.notify_all()
                    continue
                if (
                    kind == H2StepEventKind.SETTINGS_ACK
                    or kind == H2StepEventKind.PING_ACK
                ):
                    continue

                if kind == H2StepEventKind.GOAWAY_RECEIVED:
                    core[].goaway_received = True
                    core[].goaway_last_stream_id = ev.goaway_last_stream_id
                    if case .some(ga_fn) = core[].on_goaway_fn:
                        ga_fn(
                            core[].pool_ctx,
                            core.unsafe_bitcast[NoneType](),
                        )
                    # Fail active streams above last_stream_id
                    var to_fail = List[UInt32]()
                    for i in range(len(core[].active_slots)):
                        var sid = core[].active_slots[i][].stream_id
                        if sid > ev.goaway_last_stream_id:
                            to_fail.append(sid)
                    for i in range(len(to_fail)):
                        core[].fail_slot_with_err(
                            to_fail[i],
                            HttpError.simple(
                                HttpErrorCode.REFUSED_STREAM,
                                "stream refused by peer GOAWAY",
                            ),
                        )
                    core[].slot_freed_notify.notify_all()
                    core[].window_notify.notify_all()
                    continue

                if kind == H2StepEventKind.CONNECTION_ERROR:
                    core[].fatal_err = Optional(
                        HttpError.from_h2_error(
                            ev.error_code, "H2 connection error"
                        )
                    )
                    break

                if (
                    kind == H2StepEventKind.RST_STREAM
                    or kind == H2StepEventKind.STREAM_ERROR
                ):
                    core[].fail_slot_with_err(
                        ev.stream_id,
                        HttpError.from_h2_error(
                            ev.error_code, "H2 stream error/reset"
                        ),
                    )
                    core[].window_notify.notify_all()
                    continue

                if kind == H2StepEventKind.HEADERS:
                    var sidx = core[].find_active_slot_idx(ev.stream_id)
                    if sidx < 0:
                        continue
                    var slot = core[].active_slots[sidx]
                    if ev.is_informational:
                        continue
                    if ev.is_trailers:
                        if case .some(bs) = slot[].reader_bslot:
                            if not bs[].aborted and not bs[].eof:
                                _ = bs[].channel.try_send(
                                    BodyEvent.trailers(headers^)
                                )
                                headers = HeaderMap()
                                if ev.end_stream:
                                    bs[].eof = True
                                    _ = bs[].channel.try_send(BodyEvent.end())
                        if ev.end_stream:
                            core[].detach_reader_slot(ev.stream_id)
                        continue

                    # Final response HEADERS
                    var status_val = StatusCode.OK
                    if case .some(ref sb) = pseudo.status:
                        try:
                            status_val = _parse_status_bytes(sb)
                        except err:
                            core[].fail_slot_with_err(ev.stream_id, err^)
                            continue
                    slot[].response_status = status_val
                    slot[].response_headers = headers^
                    headers = HeaderMap()
                    slot[].response_end_stream = ev.end_stream
                    slot[].headers_ready = True
                    slot[].headers_notify.notify_all()
                    if ev.end_stream:
                        if case .some(bs) = slot[].reader_bslot:
                            if not bs[].aborted and not bs[].eof:
                                bs[].eof = True
                                _ = bs[].channel.try_send(BodyEvent.end())
                        core[].detach_reader_slot(ev.stream_id)
                    continue

                if kind == H2StepEventKind.DATA:
                    core[].window_notify.notify_all()
                    var sidx = core[].find_active_slot_idx(ev.stream_id)
                    if sidx < 0:
                        if len(ev.data) > 0:
                            var cbuf = core[].outbound.acquire_ctrl_buf()
                            core[].codec.release_recv_window(
                                UInt32(0), len(ev.data), cbuf
                            )
                            core[].push_ctrl_buf(cbuf^)
                        continue
                    var slot = core[].active_slots[sidx]
                    if case .some(bs) = slot[].reader_bslot:
                        if bs[].aborted:
                            if len(ev.data) > 0:
                                var cbuf = core[].outbound.acquire_ctrl_buf()
                                core[].codec.release_recv_window(
                                    UInt32(0), len(ev.data), cbuf
                                )
                                core[].push_ctrl_buf(cbuf^)
                        else:
                            if len(ev.data) > 0:
                                var chunk = Pointer(
                                    to=ev.data
                                ).unsafe_take_pointee()
                                Pointer(to=ev.data).unsafe_write(Bytes())
                                var ok = bs[].channel.try_send(
                                    BodyEvent.data(chunk^)
                                )
                                if not ok:
                                    # Peer sent >256 tiny chunks without consumer draining
                                    var cbuf = (
                                        core[].outbound.acquire_ctrl_buf()
                                    )
                                    core[].codec.mark_local_rst_stream(
                                        ev.stream_id,
                                        H2ErrorCode.ENHANCE_YOUR_CALM,
                                        cbuf,
                                    )
                                    core[].push_ctrl_buf(cbuf^)
                                    core[].fail_slot_with_err(
                                        ev.stream_id,
                                        HttpError.from_h2_error(
                                            H2ErrorCode.ENHANCE_YOUR_CALM,
                                            "H2 client stream buffer overflow",
                                        ),
                                    )
                                    continue
                            if ev.end_stream and not bs[].eof:
                                bs[].eof = True
                                _ = bs[].channel.try_send(BodyEvent.end())
                    if ev.end_stream:
                        core[].detach_reader_slot(ev.stream_id)
                    continue

            if core[].codec.is_connection_closed() or Bool(core[].fatal_err):
                break

    # Reader exited: fail remaining active streams and stop writer cleanly
    var end_err = (
        core[]
        .fatal_err.value()
        .copy() if core[]
        .fatal_err else HttpError.simple(
            HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
        )
    )
    core[].fail_all_active_streams(end_err^)
    core[].outbound.close()
    core[].slot_freed_notify.notify_all()
    core[].window_notify.notify_all()


def _h2_supervisor_entry[
    I: Io
](
    io_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    arg: MutOpaquePointer[MutUnsafeUntrackedOrigin],
):
    ref io = io_opaque.unsafe_bitcast[I]()[]
    var core = arg.unsafe_bitcast[_H2ClientCore]()

    try:
        var stream = core[].init_stream.unsafe_take()
        var r_half: MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf]
        var w_half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]
        r_half, w_half = stream^.into_split(io)
        core[].init_r_half = Optional(r_half^)
        core[].init_w_half = Optional(w_half^)
    except err:
        core[].fatal_err = Optional(
            HttpError.from_io_error(err, "H2 stream into_split failed")
        )
        core[].fail_all_active_streams(core[].fatal_err.value().copy())
        core[].outbound.close()
        core[].supervisor_exited = True
        return

    with io.scope() as grp:
        try:
            grp[].spawn(io, core, _h2_writer_fiber[I])
            grp[].spawn(io, core, _h2_reader_fiber[I])
        except err:
            if core[].init_r_half:
                var rh = core[].init_r_half.unsafe_take()
                rh^.abort(io)
            if core[].init_w_half:
                var wh = core[].init_w_half.unsafe_take()
                wh^.abort(io)
            if not Bool(core[].fatal_err):
                core[].fatal_err = Optional(
                    HttpError.from_io_error(
                        err, "failed spawning H2 reader/writer fibers"
                    )
                )
            core[].outbound.close()
            _ = core[].stop_src.request_stop(io.worker())
        try:
            grp[].join_all(io)
        except:
            pass

    core[].supervisor_exited = True


# ===-----------------------------------------------------------------------===#
# H2ClientConn (Public Driver Handle)
# ===-----------------------------------------------------------------------===#


struct H2ClientConn(
    not Deinitable else (
        "H2ClientConn must be consumed via .close(io) or .abort(io)"
    ),
    Movable,
):
    """Linear multiplexed HTTP/2 client connection driver."""

    var _core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]

    @doc_hidden
    @inline(.always)
    def __init__(
        out self, *, _core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
    ):
        self._core = _core

    @staticmethod
    def handshake[
        I: Io
    ](
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        config: H2Config = H2Config(),
        is_https: Bool = False,
        max_unread_body_drain_bytes: Int = 65536,
    ) raises HttpError -> Self:
        """Initializes an HTTP/2 client connection, sends preface+SETTINGS, and spawns reader/writer fibers.
        """
        if not io.supports_concurrency():
            stream^.abort(io)
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONFIG,
                (
                    "H2ClientConn requires an async Io backend supporting"
                    " concurrency"
                ),
            )
        var ci = _build_conn_info(io, stream)
        var now = io.io_now_ns()
        var core = _H2ClientCore.allocate(
            stream^,
            ci^,
            now,
            config,
            is_https,
            max_unread_body_drain_bytes,
        )

        # Enqueue client connection preface + initial SETTINGS before spawning
        var init_cbuf = core[].outbound.acquire_ctrl_buf()
        core[].codec.encode_local_initial_settings(
            init_cbuf, include_client_preface=True
        )
        core[].push_ctrl_buf(init_cbuf^)

        var wn_ptr = Pointer(to=core[].supervisor_wait_node).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        # The detached supervisor holds its own ref; see `_h2_supervisor_done_cb`.
        core[].worker = Optional(io.worker())
        core[].retain()
        core[].supervisor_ref_held = True
        core[].supervisor_wait_node.resume_fn = _h2_supervisor_done_cb
        try:
            io.io_spawn_raw(
                _h2_supervisor_entry[I],
                core.unsafe_bitcast[NoneType](),
                wn_ptr,
            )
        except err:
            if core[].init_stream:
                var s = core[].init_stream.unsafe_take()
                s^.abort(io)
            core[].supervisor_ref_held = False
            _H2ClientCore.release_ptr(core)
            _H2ClientCore.release_ptr(core)
            raise HttpError.from_io_error(
                rebind_var[IoError](err),
                "failed to spawn H2 client supervisor fiber",
            )
        return Self(_core=core)

    @inline(.always)
    def core_ptr(self) -> MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]:
        return self._core

    @inline(.always)
    def created_ns(self) -> UInt64:
        return self._core[].created_ns

    @inline(.always)
    def last_used_ns(self) -> UInt64:
        return self._core[].last_used_ns

    @inline(.always)
    def active_streams(self) -> Int:
        return self._core[].active_stream_count()

    @inline(.always)
    def is_goaway_received(self) -> Bool:
        return self._core[].goaway_received

    @inline(.always)
    def is_usable(self) -> Bool:
        return (
            not self._core[].closed
            and not Bool(self._core[].fatal_err)
            and not self._core[].goaway_received
            and not self._core[].supervisor_exited
        )

    @inline(.always)
    def peer_enable_connect_protocol(self) -> Bool:
        """Returns whether the peer has advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`.
        """
        return self._core[].codec.peer_enable_connect_protocol

    def wait_peer_settings[
        I: Io
    ](
        self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bool:
        """Waits for the peer's initial `SETTINGS` frame and returns `peer_enable_connect_protocol`.
        """
        var core = self._core
        var deadline_ns: Optional[UInt64] = None
        if case .some(d) = timeout:
            var now = io.io_now_ns()
            var d_ns = d.as_ns()
            deadline_ns = Optional(
                now + d_ns if UInt64.max - now > d_ns else UInt64.max
            )
        while not core[].codec.peer_settings_received:
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "H2 settings wait stopped"
                )
            if core[].closed or core[].supervisor_exited:
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            if case .some(ref ferr) = core[].fatal_err:
                raise ferr.copy()
            _await_notify_with_deadline(
                io, core[].slot_freed_notify, deadline_ns, stop_token
            )
        return core[].codec.peer_enable_connect_protocol

    @inline(.always)
    def set_goaway_callback(
        self,
        pool_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        cb: Optional[H2GoawayCallbackFn],
    ):
        self._core[].pool_ctx = pool_ctx
        self._core[].on_goaway_fn = cb

    def _send_data_bytes[
        I: Io
    ](
        self,
        mut io: I,
        sid: UInt32,
        var data: Bytes,
        end_stream: Bool,
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
    ) raises HttpError:
        var core = self._core
        var total = len(data)
        var off = 0
        while off < total or (total == 0 and end_stream):
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "H2 body send stopped"
                )
            if (
                core[].closed
                or Bool(core[].fatal_err)
                or core[].supervisor_exited
            ):
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            var sidx = core[].find_active_slot_idx(sid)
            if sidx < 0:
                raise HttpError.simple(
                    HttpErrorCode.STREAM_CLOSED, "H2 stream closed during send"
                )
            if core[].active_slots[sidx][].locally_aborted:
                raise HttpError.simple(
                    HttpErrorCode.CANCEL, "H2 stream canceled during send"
                )
            if Bool(core[].active_slots[sidx][].headers_err):
                raise core[].active_slots[sidx][].headers_err.value().copy()

            while core[].outbound.is_data_full():
                _await_notify_with_deadline(
                    io, core[].outbound.space_notify, deadline_ns, stop_token
                )
                if (
                    core[].closed
                    or Bool(core[].fatal_err)
                    or core[].supervisor_exited
                ):
                    raise HttpError.simple(
                        HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                    )

            var rem = total - off
            if rem == 0:
                var dbuf = core[].outbound.acquire_data_buf()
                encode_data_frame_header(dbuf, sid, 0, end_stream=True)
                core[].push_data_buf(dbuf^)
                core[].codec.mark_local_end_stream(sid)
                return

            var mfs = core[].codec.peer_max_frame_size
            if mfs < H2_DEFAULT_MAX_FRAME_SIZE:
                mfs = H2_DEFAULT_MAX_FRAME_SIZE
            var stream_win = core[].codec.get_stream_send_window(sid).or_else(0)
            var conn_win = core[].codec.conn_send_window
            var avail = Int(stream_win if stream_win < conn_win else conn_win)
            if avail <= 0:
                _await_notify_with_deadline(
                    io, core[].window_notify, deadline_ns, stop_token
                )
                continue

            var chunk_len = rem if rem < avail else avail
            if chunk_len > mfs:
                chunk_len = mfs
            if not core[].codec.consume_send_window(sid, chunk_len):
                _await_notify_with_deadline(
                    io, core[].window_notify, deadline_ns, stop_token
                )
                continue

            var is_last = end_stream and (off + chunk_len == total)
            var dbuf = core[].outbound.acquire_data_buf()
            dbuf.reserve(9)
            encode_data_frame_header(dbuf, sid, chunk_len, end_stream=is_last)
            if off == 0 and chunk_len == total:
                core[].push_data_segment(dbuf^, data^)
                if is_last:
                    core[].codec.mark_local_end_stream(sid)
                return
            var seg = data.slice(off, off + chunk_len)
            core[].push_data_segment(dbuf^, seg^)
            off += chunk_len
            if is_last:
                core[].codec.mark_local_end_stream(sid)
                return

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        """Sends an HTTP/2 request on a new stream and awaits response headers.
        """
        var core = self._core
        if stop_token.stop_requested():
            raise HttpError.simple(HttpErrorCode.STOPPED, "H2 request stopped")

        var deadline_ns: Optional[UInt64] = None
        if case .some(d) = timeout:
            var now = io.io_now_ns()
            var d_ns = d.as_ns()
            deadline_ns = Optional(
                now + d_ns if UInt64.max - now > d_ns else UInt64.max
            )

        # Wait for stream concurrency & outbound queue space BEFORE allocating stream_id
        while True:
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "H2 request stopped"
                )
            if core[].closed or core[].supervisor_exited:
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            if case .some(ref ferr) = core[].fatal_err:
                raise ferr.copy()
            if core[].goaway_received:
                raise HttpError.simple(
                    HttpErrorCode.REFUSED_STREAM,
                    "H2 connection received GOAWAY",
                )
            if core[].active_stream_count() >= Int(
                core[].codec.peer_max_concurrent_streams
            ):
                _await_notify_with_deadline(
                    io, core[].slot_freed_notify, deadline_ns, stop_token
                )
                continue
            if core[].outbound.is_data_full():
                _await_notify_with_deadline(
                    io, core[].outbound.space_notify, deadline_ns, stop_token
                )
                continue
            break

        var has_req_body = not req.body.is_empty()
        if req.body.is_stream():
            has_req_body = True
        elif case .some(kl) = req.body.known_len():
            has_req_body = kl > 0
        var end_stream_on_headers = not has_req_body

        # Synchronous (zero-yield) stream ID allocation + HPACK encode + queue push
        var sid = core[].codec.open_client_stream(
            end_stream=end_stream_on_headers,
            is_head=req.method.is_head(),
            is_connect=req.method.is_connect(),
        )
        var slot = core[].acquire_slot(core, sid)

        core[].hpack_scratch.clear()
        core[].codec.hpack_encoder.encode_request(
            req,
            core[].is_https,
            core[].hpack_scratch,
            auto_content_length=True,
        )
        var hdr_dbuf = core[].outbound.acquire_data_buf()
        encode_headers_and_continuations(
            hdr_dbuf,
            sid,
            core[].hpack_scratch.as_span(),
            end_stream=end_stream_on_headers,
            max_frame_size=core[].codec.peer_max_frame_size,
        )
        core[].push_data_buf(hdr_dbuf^)
        core[].last_used_ns = io.io_now_ns()

        # Send request body if present
        if not end_stream_on_headers:
            try:
                if req.body.is_stream():
                    if case .some(var bstream) = req.body.take_stream():
                        try:
                            while True:
                                var tmo_chunk = _h2_remaining_timeout(
                                    io, deadline_ns
                                )
                                var chunk_opt = bstream.next_chunk(
                                    io,
                                    timeout=tmo_chunk,
                                    stop_token=stop_token,
                                )
                                if not chunk_opt:
                                    break
                                var chunk = chunk_opt.unsafe_take()
                                if len(chunk) > 0:
                                    self._send_data_bytes(
                                        io,
                                        sid,
                                        chunk^,
                                        end_stream=False,
                                        deadline_ns=deadline_ns,
                                        stop_token=stop_token,
                                    )
                        except err:
                            bstream.abort()
                            raise err^
                        if case .some(tr_ptr) = bstream.trailers():
                            core[].hpack_scratch.clear()
                            core[].codec.hpack_encoder.encode_headers_map(
                                tr_ptr[], core[].hpack_scratch
                            )
                            var tr_dbuf = core[].outbound.acquire_data_buf()
                            encode_headers_and_continuations(
                                tr_dbuf,
                                sid,
                                core[].hpack_scratch.as_span(),
                                end_stream=True,
                                max_frame_size=core[].codec.peer_max_frame_size,
                            )
                            core[].push_data_buf(tr_dbuf^)
                            core[].codec.mark_local_end_stream(sid)
                        else:
                            self._send_data_bytes(
                                io,
                                sid,
                                Bytes(),
                                end_stream=True,
                                deadline_ns=deadline_ns,
                                stop_token=stop_token,
                            )
                elif case .some(b) = req.body.as_bytes():
                    self._send_data_bytes(
                        io,
                        sid,
                        b.copy(),
                        end_stream=True,
                        deadline_ns=deadline_ns,
                        stop_token=stop_token,
                    )
            except err:
                var cbuf = core[].outbound.acquire_ctrl_buf()
                core[].codec.mark_local_rst_stream(
                    sid, H2ErrorCode.CANCEL, cbuf
                )
                core[].push_ctrl_buf(cbuf^)
                core[].finish_slot_from_abort(sid)
                core[].release_caller_slot(slot)
                raise err^

        # Await response headers
        while not slot[].headers_ready:
            if case .some(ref herr) = slot[].headers_err:
                var e = herr.copy()
                if slot[].active:
                    core[].detach_reader_slot(sid)
                core[].release_caller_slot(slot)
                raise e^
            if core[].closed or core[].supervisor_exited:
                if slot[].active:
                    core[].detach_reader_slot(sid)
                core[].release_caller_slot(slot)
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            try:
                _await_notify_with_deadline(
                    io, slot[].headers_notify, deadline_ns, stop_token
                )
            except err:
                var cbuf = core[].outbound.acquire_ctrl_buf()
                core[].codec.mark_local_rst_stream(
                    sid, H2ErrorCode.CANCEL, cbuf
                )
                core[].push_ctrl_buf(cbuf^)
                core[].finish_slot_from_abort(sid)
                core[].release_caller_slot(slot)
                raise err^

        var status = slot[].response_status
        var resp_headers = Pointer(
            to=slot[].response_headers
        ).unsafe_take_pointee()
        Pointer(to=slot[].response_headers).unsafe_write(HeaderMap())
        var body: Body
        if slot[].response_end_stream:
            body = Body.empty()
        elif slot[].caller_bslot:
            var bslot = slot[].caller_bslot.unsafe_take()
            body = Body.stream(BodyStream.from_h2_slot(bslot, retain=False))
        else:
            body = Body.empty()
        core[].release_caller_slot(slot)

        return Response(
            status=status,
            version=Version.HTTP_2_0,
            headers=resp_headers^,
            body=body^,
            connection_info=Optional(core[].conn_info.copy()),
        )

    def open_extended_connect[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        protocol: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Response, Optional[H2StreamIo]]:
        """Opens an RFC 8441 HTTP/2 Extended CONNECT stream (`:protocol`).

        Waits for peer initial `SETTINGS` and verifies
        `SETTINGS_ENABLE_CONNECT_PROTOCOL == 1`, sends `HEADERS(END_STREAM=false)`
        without draining any request body upfront, awaits response headers, and
        returns `(Response, Some(H2StreamIo))` on `2xx` or `(Response, None)` on
        non-2xx rejection.
        """
        var core = self._core
        if stop_token.stop_requested():
            raise HttpError.simple(
                HttpErrorCode.STOPPED, "H2 extended CONNECT stopped"
            )
        if not _is_valid_h2_tchar_token(protocol.as_bytes()):
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "invalid RFC 8441 :protocol token",
            )

        var deadline_ns: Optional[UInt64] = None
        if case .some(d) = timeout:
            var now = io.io_now_ns()
            var d_ns = d.as_ns()
            deadline_ns = Optional(
                now + d_ns if UInt64.max - now > d_ns else UInt64.max
            )

        # Wait for peer initial SETTINGS before checking ENABLE_CONNECT_PROTOCOL
        while not core[].codec.peer_settings_received:
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "H2 extended CONNECT stopped"
                )
            if core[].closed or core[].supervisor_exited:
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            if case .some(ref ferr) = core[].fatal_err:
                raise ferr.copy()
            _await_notify_with_deadline(
                io, core[].slot_freed_notify, deadline_ns, stop_token
            )

        if not core[].codec.peer_enable_connect_protocol:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "peer did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1",
            )

        # Wait for stream concurrency & outbound queue space BEFORE allocating stream_id
        while True:
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "H2 extended CONNECT stopped"
                )
            if core[].closed or core[].supervisor_exited:
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            if case .some(ref ferr) = core[].fatal_err:
                raise ferr.copy()
            if core[].goaway_received:
                raise HttpError.simple(
                    HttpErrorCode.REFUSED_STREAM,
                    "H2 connection received GOAWAY",
                )
            if core[].active_stream_count() >= Int(
                core[].codec.peer_max_concurrent_streams
            ):
                _await_notify_with_deadline(
                    io, core[].slot_freed_notify, deadline_ns, stop_token
                )
                continue
            if core[].outbound.is_data_full():
                _await_notify_with_deadline(
                    io, core[].outbound.space_notify, deadline_ns, stop_token
                )
                continue
            break

        req.method = Method.CONNECT
        _ = req.extensions.insert(
            H2ExtendedConnectProtocol(Bytes.copy_from(protocol.as_bytes()))
        )

        # Synchronous stream ID allocation + HPACK encode + HEADERS(END_STREAM=false)
        var sid = core[].codec.open_client_stream(
            end_stream=False,
            is_head=False,
            is_connect=True,
        )
        var slot = core[].acquire_slot(core, sid)

        core[].hpack_scratch.clear()
        core[].codec.hpack_encoder.encode_request(
            req,
            core[].is_https,
            core[].hpack_scratch,
            auto_content_length=False,
        )
        var hdr_dbuf = core[].outbound.acquire_data_buf()
        encode_headers_and_continuations(
            hdr_dbuf,
            sid,
            core[].hpack_scratch.as_span(),
            end_stream=False,
            max_frame_size=core[].codec.peer_max_frame_size,
        )
        core[].push_data_buf(hdr_dbuf^)
        core[].last_used_ns = io.io_now_ns()

        # Await response headers (WITHOUT draining request body!)
        while not slot[].headers_ready:
            if case .some(ref herr) = slot[].headers_err:
                var e = herr.copy()
                if slot[].active:
                    core[].detach_reader_slot(sid)
                core[].release_caller_slot(slot)
                raise e^
            if core[].closed or core[].supervisor_exited:
                if slot[].active:
                    core[].detach_reader_slot(sid)
                core[].release_caller_slot(slot)
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "H2 connection closed"
                )
            try:
                _await_notify_with_deadline(
                    io, slot[].headers_notify, deadline_ns, stop_token
                )
            except err:
                var cbuf = core[].outbound.acquire_ctrl_buf()
                core[].codec.mark_local_rst_stream(
                    sid, H2ErrorCode.CANCEL, cbuf
                )
                core[].push_ctrl_buf(cbuf^)
                core[].finish_slot_from_abort(sid)
                core[].release_caller_slot(slot)
                raise err^

        var status = slot[].response_status
        var resp_headers = Pointer(
            to=slot[].response_headers
        ).unsafe_take_pointee()
        Pointer(to=slot[].response_headers).unsafe_write(HeaderMap())

        if status.is_success():
            var bstream: BodyStream
            if slot[].response_end_stream or not Bool(slot[].caller_bslot):
                bstream = BodyStream.from_chunks(List[Bytes]())
            else:
                var bslot = slot[].caller_bslot.unsafe_take()
                bstream = BodyStream.from_h2_slot(bslot, retain=False)
            core[].release_caller_slot(slot)
            core[].retain()
            var stream_io = H2StreamIo._from_client_parts(
                core,
                sid,
                bstream^,
                Optional(core[].conn_info.copy()),
            )
            var resp = Response(
                status=status,
                version=Version.HTTP_2_0,
                headers=resp_headers^,
                body=Body.empty(),
                connection_info=Optional(core[].conn_info.copy()),
            )
            return (resp^, Optional(stream_io^))

        # Non-2xx rejection: close client's half-open write side cleanly and return error response
        var cur_st = core[].codec.get_stream_state(sid)
        if (
            cur_st == H2StreamState.OPEN
            or cur_st == H2StreamState.HALF_CLOSED_REMOTE
        ):
            var end_dbuf = core[].outbound.acquire_data_buf()
            encode_data_frame_header(end_dbuf, sid, 0, end_stream=True)
            core[].push_data_buf(end_dbuf^)
            core[].codec.mark_local_end_stream(sid)

        var err_body: Body
        if slot[].response_end_stream:
            err_body = Body.empty()
        elif slot[].caller_bslot:
            var bslot = slot[].caller_bslot.unsafe_take()
            err_body = Body.stream(BodyStream.from_h2_slot(bslot, retain=False))
        else:
            err_body = Body.empty()
        core[].release_caller_slot(slot)

        var rej_resp = Response(
            status=status,
            version=Version.HTTP_2_0,
            headers=resp_headers^,
            body=err_body^,
            connection_info=Optional(core[].conn_info.copy()),
        )
        return (rej_resp^, None)

    def into_extended_connect[
        I: Io
    ](
        deinit self,
        mut io: I,
        var req: Request,
        protocol: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Response, Optional[H2StreamIo]]:
        """Consumes `H2ClientConn` and opens an RFC 8441 Extended CONNECT stream owning the connection lifetime.

        On `2xx`, returns `(resp, Some(stream_io))` where closing/aborting `stream_io`
        (or both halves after `into_split`) gracefully closes the underlying H2 connection.
        On non-`2xx`, materializes the response body, closes the H2 connection, and returns `(resp, None)`.
        """
        var core = self._core
        var resp: Response
        var stream_opt: Optional[H2StreamIo]
        try:
            resp, stream_opt = self.open_extended_connect(
                io, req^, protocol, timeout=timeout, stop_token=stop_token
            )
        except err:
            self^.abort(io)
            raise err^
        if stream_opt:
            var stream_io = stream_opt.unsafe_take()
            forget_deinit(self^)
            core[].owned_by_stream_refs = 2
            stream_io._read._owned_conn_core = Optional(core)
            stream_io._write._owns_conn = True
            return (resp^, Optional(stream_io^))
        # Non-2xx: materialize body before closing connection
        if resp.body.is_stream():
            var b = resp.take_body().collect(
                io, max_bytes=core[].max_unread_body_drain_bytes
            )
            resp.body = Body.full(b^)
        self^.close(io)
        return (resp^, None)

    def close[I: Io](deinit self, mut io: I):
        var core = self._core
        forget_deinit(self^)
        _h2_close_core(io, core)
        _H2ClientCore.release_ptr(core)

    def abort[I: Io](deinit self, mut io: I):
        var core = self._core
        forget_deinit(self^)
        _h2_abort_core(io, core)
        _H2ClientCore.release_ptr(core)


def _h2_close_core[
    I: Io
](mut io: I, core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]):
    if not core[].closed:
        core[].closed = True
        if not core[].supervisor_exited:
            var ga_cbuf = core[].outbound.acquire_ctrl_buf()
            encode_goaway(
                ga_cbuf,
                core[].codec.last_peer_stream_id,
                H2ErrorCode.NO_ERROR,
            )
            core[].push_ctrl_buf(ga_cbuf^)
            core[].outbound.close()
            _ = core[].stop_src.request_stop(io.worker())
        try:
            var wn_ptr = Pointer(
                to=core[].supervisor_wait_node
            ).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            io.io_await_wait_node(wn_ptr)
        except:
            pass
    _h2_release_supervisor_ref(core)


def _h2_abort_core[
    I: Io
](mut io: I, core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]):
    if not core[].closed:
        core[].closed = True
        core[].outbound.close()
        _ = core[].stop_src.request_stop(io.worker())
        _ = core[].writer_abort_src.request_stop(io.worker())
        try:
            var wn_ptr = Pointer(
                to=core[].supervisor_wait_node
            ).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            io.io_await_wait_node(wn_ptr)
        except:
            pass
    _h2_release_supervisor_ref(core)


def _h2_supervisor_done_cb(
    node: MutPointer[WaitNode, MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    """Supervisor completion hook (runs as the trampoline's final `notify_done`).

    `supervisor_wait_node` is the first field of `_H2ClientCore`, so the node
    address is the core address. Only releases the supervisor's ref when the
    last owned stream half was dropped without `close`/`abort` (no awaiter).
    This may free the core, which is safe because the trampoline never touches
    the node again after invoking `resume_fn`.
    """
    _ = worker
    var core = node.unsafe_bitcast[_H2ClientCore]()
    if core[].reap_on_supervisor_exit and core[].supervisor_ref_held:
        core[].supervisor_ref_held = False
        _H2ClientCore.release_ptr(core)


def _h2_release_supervisor_ref(
    core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
):
    """Releases the supervisor's ref once it has finished, else defers to the reap hook.

    Callers always hold their own ref, so this never frees the core.
    """
    if not core[].supervisor_ref_held:
        return
    if core[].supervisor_wait_node.is_done():
        core[].supervisor_ref_held = False
        _H2ClientCore.release_ptr(core)
    else:
        # Awaiting failed before the supervisor finished: restore the reap hook
        # (the await may have replaced `resume_fn`) and let it release the ref.
        core[].supervisor_wait_node.resume_fn = _h2_supervisor_done_cb
        core[].supervisor_wait_node.fiber_ctx = None
        core[].reap_on_supervisor_exit = True


def _h2_drop_shutdown_core(
    core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
):
    """Non-blocking abortive shutdown used when the last owned stream half is dropped.

    Requests the supervisor/reader/writer fibers to stop without awaiting them;
    the supervisor's own ref keeps the core alive until it exits. The caller
    must still hold (and afterwards release) its own ref.
    """
    if not core[].closed:
        core[].closed = True
        core[].outbound.close()
        if case .some(w) = core[].worker:
            var wh = w
            _ = core[].stop_src.request_stop(wh)
            _ = core[].writer_abort_src.request_stop(wh)
        core[].slot_freed_notify.notify_all()
        core[].window_notify.notify_all()
    if not core[].supervisor_ref_held:
        return
    if core[].supervisor_wait_node.is_done():
        core[].supervisor_ref_held = False
        _H2ClientCore.release_ptr(core)
    else:
        core[].reap_on_supervisor_exit = True


def _drop_owned_h2_conn_ref(
    core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
):
    """Implicit-drop counterpart of `_release_owned_h2_conn` (no `Io` available).
    """
    if core[].owned_by_stream_refs <= 0:
        return
    core[].owned_by_stream_refs -= 1
    if core[].owned_by_stream_refs == 0:
        _h2_drop_shutdown_core(core)


def _release_owned_h2_conn[
    I: Io
](
    mut io: I,
    core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],
    abort: Bool,
):
    if abort:
        core[].owned_conn_abort_requested = True
    if core[].owned_by_stream_refs <= 0:
        return
    core[].owned_by_stream_refs -= 1
    if core[].owned_by_stream_refs == 0:
        if abort or core[].owned_conn_abort_requested:
            _h2_abort_core(io, core)
        else:
            _h2_close_core(io, core)


# ===-----------------------------------------------------------------------===#
# Bidirectional HTTP/2 Stream Transport (`H2StreamIo` + Split Halves)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _http_err_to_io_err(err: HttpError) -> IoError:
    if case .some(ioe) = err.io_error:
        return ioe
    if err.code == HttpErrorCode.TIMEOUT:
        return IoError.TIMED_OUT
    if err.code == HttpErrorCode.STOPPED:
        return IoError.STOPPED
    if err.code == HttpErrorCode.CANCEL:
        return IoError.CANCELED
    if (
        err.code == HttpErrorCode.CONNECTION_CLOSED
        or err.code == HttpErrorCode.STREAM_CLOSED
    ):
        return IoError.CONNRESET
    return IoError.INVAL


def _h2_client_send_stream_data[
    I: Io
](
    mut io: I,
    core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],
    sid: UInt32,
    var data: Bytes,
    end_stream: Bool,
    timeout: Optional[Duration],
    stop_token: StopToken,
) raises IoError:
    var deadline_ns: Optional[UInt64] = None
    if case .some(d) = timeout:
        var now = io.io_now_ns()
        var d_ns = d.as_ns()
        deadline_ns = Optional(
            now + d_ns if UInt64.max - now > d_ns else UInt64.max
        )

    var total = len(data)
    var off = 0
    while off < total or (total == 0 and end_stream):
        if stop_token.stop_requested():
            raise IoError.STOPPED
        if core[].closed or Bool(core[].fatal_err) or core[].supervisor_exited:
            raise IoError.CONNRESET
        var st = core[].codec.get_stream_state(sid)
        if st != H2StreamState.OPEN and st != H2StreamState.HALF_CLOSED_REMOTE:
            raise IoError.PIPE
        var sidx = core[].find_active_slot_idx(sid)
        if sidx >= 0:
            if core[].active_slots[sidx][].locally_aborted:
                raise IoError.CANCELED
            if Bool(core[].active_slots[sidx][].headers_err):
                raise _http_err_to_io_err(
                    core[].active_slots[sidx][].headers_err.value()
                )

        while core[].outbound.is_data_full():
            try:
                _await_notify_with_deadline(
                    io, core[].outbound.space_notify, deadline_ns, stop_token
                )
            except err:
                raise _http_err_to_io_err(err)
            if (
                core[].closed
                or Bool(core[].fatal_err)
                or core[].supervisor_exited
            ):
                raise IoError.CONNRESET

        var rem = total - off
        if rem == 0:
            var dbuf = core[].outbound.acquire_data_buf()
            encode_data_frame_header(dbuf, sid, 0, end_stream=True)
            core[].push_data_buf(dbuf^)
            core[].codec.mark_local_end_stream(sid)
            return

        var mfs = core[].codec.peer_max_frame_size
        if mfs < H2_DEFAULT_MAX_FRAME_SIZE:
            mfs = H2_DEFAULT_MAX_FRAME_SIZE
        var stream_win = core[].codec.get_stream_send_window(sid).or_else(0)
        var conn_win = core[].codec.conn_send_window
        var avail = Int(stream_win if stream_win < conn_win else conn_win)
        if avail <= 0:
            try:
                _await_notify_with_deadline(
                    io, core[].window_notify, deadline_ns, stop_token
                )
            except err:
                raise _http_err_to_io_err(err)
            continue

        var chunk_len = rem if rem < avail else avail
        if chunk_len > mfs:
            chunk_len = mfs
        if not core[].codec.consume_send_window(sid, chunk_len):
            try:
                _await_notify_with_deadline(
                    io, core[].window_notify, deadline_ns, stop_token
                )
            except err:
                raise _http_err_to_io_err(err)
            continue

        var is_last = end_stream and (off + chunk_len == total)
        var dbuf = core[].outbound.acquire_data_buf()
        dbuf.reserve(9)
        encode_data_frame_header(dbuf, sid, chunk_len, end_stream=is_last)
        if off == 0 and chunk_len == total:
            core[].push_data_segment(dbuf^, data^)
            if is_last:
                core[].codec.mark_local_end_stream(sid)
            return
        var seg = data.slice(off, off + chunk_len)
        core[].push_data_segment(dbuf^, seg^)
        off += chunk_len
        if is_last:
            core[].codec.mark_local_end_stream(sid)
            return


struct H2StreamReadHalf(Deinitable, Movable):
    """Read half of a full-duplex HTTP/2 Extended CONNECT stream (`H2StreamIo`).
    """

    var _stream: BodyStream
    var _prebuf: Bytes
    var _eof: Bool
    var _owned_conn_core: Optional[
        MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
    ]

    def __init__(out self, var stream: BodyStream):
        self._stream = stream^
        self._prebuf = Bytes()
        self._eof = False
        self._owned_conn_core = None

    def __init__(out self, *, deinit move: Self):
        self._stream = move._stream^
        self._prebuf = move._prebuf^
        self._eof = move._eof
        self._owned_conn_core = move._owned_conn_core

    def __deinit__(deinit self):
        _ = self._stream^
        _ = self._prebuf^
        if case .some(core) = self._owned_conn_core:
            _drop_owned_h2_conn_ref(core)
            _H2ClientCore.release_ptr(core)

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return len(self._prebuf) == 0 and (self._eof or self._stream.is_eof())

    @inline(.always)
    def prebuffered_len(self) -> Int:
        return len(self._prebuf)

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self.read_with(io, buf)

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        """Reads bytes from peer `DATA` frames with non-aborting timeout support.
        """
        if stop_token.stop_requested():
            raise IoError.STOPPED
        var dst_len = len(buf)
        if dst_len == 0:
            return 0
        var pre_len = len(self._prebuf)
        if pre_len > 0:
            var take = pre_len if pre_len <= dst_len else dst_len
            buf.unsafe_subspan(offset=0, length=take).copy_from(
                self._prebuf.as_span().unsafe_subspan(offset=0, length=take)
            )
            self._prebuf.advance(take)
            return take
        if self._eof:
            return 0
        while True:
            var chunk_opt: Optional[Bytes]
            try:
                chunk_opt = self._stream.next_chunk(
                    io,
                    timeout=timeout,
                    stop_token=stop_token,
                    abort_on_timeout=False,
                )
            except err:
                raise _http_err_to_io_err(err)
            if not chunk_opt:
                self._eof = True
                return 0
            var chunk = chunk_opt.unsafe_take()
            var clen = len(chunk)
            if clen == 0:
                continue
            if clen <= dst_len:
                buf.unsafe_subspan(offset=0, length=clen).copy_from(
                    chunk.as_span()
                )
                return clen
            buf.unsafe_subspan(offset=0, length=dst_len).copy_from(
                chunk.as_span().unsafe_subspan(offset=0, length=dst_len)
            )
            chunk.advance(dst_len)
            self._prebuf = chunk^
            return dst_len

    def close[I: Io](deinit self, mut io: I) raises IoError:
        """Closes the read side immediately (`RST_STREAM(CANCEL)` if peer `END_STREAM` not yet seen).

        Use `close_with(io, timeout)` for a graceful bounded close.
        """
        self._stream.abort()
        if self._owned_conn_core:
            var core = self._owned_conn_core.unsafe_take()
            _release_owned_h2_conn(io, core, abort=False)
            _H2ClientCore.release_ptr(core)

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        """Gracefully closes the read side: waits (bounded by `timeout`) for peer `END_STREAM`.

        Unread `DATA` is discarded. Only if `END_STREAM` does not arrive before
        the deadline (or `stop_token` fires) is the stream reset with
        `RST_STREAM(CANCEL)`, and an owned connection is then aborted instead
        of gracefully closed.
        """
        var graceful = self._wait_end_stream(io, timeout, stop_token)
        self._stream.abort()
        if self._owned_conn_core:
            var core = self._owned_conn_core.unsafe_take()
            _release_owned_h2_conn(io, core, abort=not graceful)
            _H2ClientCore.release_ptr(core)

    def _wait_end_stream[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken,
    ) -> Bool:
        self._prebuf = Bytes()
        if self._eof or self._stream.is_eof():
            return True
        var deadline_ns: Optional[UInt64] = None
        if case .some(d) = timeout:
            var now = io.io_now_ns()
            var d_ns = d.as_ns()
            deadline_ns = Optional(
                now + d_ns if UInt64.max - now > d_ns else UInt64.max
            )
        while True:
            if stop_token.stop_requested():
                return False
            var rem: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    return False
                rem = Optional(Duration.ns(dl - now))
            try:
                var chunk_opt = self._stream.next_chunk(
                    io,
                    timeout=rem,
                    stop_token=stop_token,
                    abort_on_timeout=False,
                )
                if not chunk_opt:
                    self._eof = True
                    return True
            except:
                return self._stream.is_eof()

    def abort[I: Io](deinit self, mut io: I):
        self._stream.abort()
        if self._owned_conn_core:
            var core = self._owned_conn_core.unsafe_take()
            _release_owned_h2_conn(io, core, abort=True)
            _H2ClientCore.release_ptr(core)


struct H2StreamWriteHalf(Deinitable, Movable):
    """Write half of a full-duplex HTTP/2 Extended CONNECT stream (`H2StreamIo`).
    """

    var _is_client: Bool
    var _sender: Optional[BodySender]
    var _client_core: Optional[
        MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]
    ]
    var _stream_id: UInt32
    var _closed: Bool
    var _owns_conn: Bool

    @doc_hidden
    def __init__(out self, var sender: BodySender):
        self._is_client = False
        self._sender = Optional(sender^)
        self._client_core = None
        self._stream_id = 0
        self._closed = False
        self._owns_conn = False

    @doc_hidden
    def __init__(
        out self,
        core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],
        stream_id: UInt32,
    ):
        self._is_client = True
        self._sender = None
        self._client_core = Optional(core)
        self._stream_id = stream_id
        self._closed = False
        self._owns_conn = False

    def __init__(out self, *, deinit move: Self):
        self._is_client = move._is_client
        self._sender = move._sender^
        self._client_core = move._client_core
        self._stream_id = move._stream_id
        self._closed = move._closed
        self._owns_conn = move._owns_conn

    def __deinit__(deinit self):
        if case .some(core) = self._client_core:
            if (
                not self._closed
                and not core[].closed
                and not Bool(core[].fatal_err)
            ):
                var st = core[].codec.get_stream_state(self._stream_id)
                if (
                    st == H2StreamState.OPEN
                    or st == H2StreamState.HALF_CLOSED_REMOTE
                ):
                    var cbuf = core[].outbound.acquire_ctrl_buf()
                    core[].codec.mark_local_rst_stream(
                        self._stream_id, H2ErrorCode.CANCEL, cbuf
                    )
                    core[].push_ctrl_buf(cbuf^)
            if self._owns_conn:
                _drop_owned_h2_conn_ref(core)
            _H2ClientCore.release_ptr(core)

    @inline(.always)
    def is_closed(self) -> Bool:
        return self._closed

    def write_bytes[
        I: Io
    ](
        mut self,
        mut io: I,
        var data: Bytes,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        """Writes an owned `Bytes` chunk as HTTP/2 `DATA` frame(s) with zero copy.
        """
        if self._closed:
            raise IoError.PIPE
        if stop_token.stop_requested():
            raise IoError.STOPPED
        if len(data) == 0:
            return
        if self._is_client:
            guard case .some(core) = self._client_core else:
                raise IoError.PIPE
            _h2_client_send_stream_data(
                io, core, self._stream_id, data^, False, timeout, stop_token
            )
            return
        if not self._sender:
            raise IoError.PIPE
        try:
            self._sender.value().send_data(
                io, data^, timeout=timeout, stop_token=stop_token
            )
        except err:
            raise _http_err_to_io_err(err)

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self.write_with(io, data)

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        var n = len(data)
        if n == 0:
            if stop_token.stop_requested():
                raise IoError.STOPPED
            return 0
        self.write_bytes(
            io,
            Bytes.copy_from(data),
            timeout=timeout,
            stop_token=stop_token,
        )
        return n

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        _ = self.write_with(io, data, timeout=timeout, stop_token=stop_token)

    @inline(.always)
    def flush[I: Io](mut self, mut io: I) raises IoError:
        _ = io

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        """Sends HTTP/2 `DATA(END_STREAM=true)` (client) or closes `BodySender` (server).
        """
        self.shutdown_write_with(io, None, StopToken())

    def shutdown_write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        """`shutdown_write` bounded by `timeout` / `stop_token` (waits for outbound queue space).
        """
        if self._closed:
            return
        self._closed = True
        if self._is_client:
            if case .some(core) = self._client_core:
                if not core[].closed and not Bool(core[].fatal_err):
                    var st = core[].codec.get_stream_state(self._stream_id)
                    if (
                        st == H2StreamState.OPEN
                        or st == H2StreamState.HALF_CLOSED_REMOTE
                    ):
                        _h2_client_send_stream_data(
                            io,
                            core,
                            self._stream_id,
                            Bytes(),
                            True,
                            timeout,
                            stop_token,
                        )
            return
        if self._sender:
            self._sender.value().close()

    def close[I: Io](deinit self, mut io: I) raises IoError:
        try:
            self.shutdown_write(io)
        except:
            pass
        if self._client_core:
            var core = self._client_core.unsafe_take()
            if self._owns_conn:
                _release_owned_h2_conn(io, core, abort=False)
            _H2ClientCore.release_ptr(core)

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        """Bounded `close`: `END_STREAM` within `timeout`, else abort (owned conn aborted too).
        """
        var graceful = True
        try:
            self.shutdown_write_with(io, timeout, stop_token)
        except:
            graceful = False
        if self._client_core:
            var core = self._client_core.unsafe_take()
            if self._owns_conn:
                _release_owned_h2_conn(io, core, abort=not graceful)
            _H2ClientCore.release_ptr(core)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_client:
            if self._client_core:
                var core = self._client_core.unsafe_take()
                if not core[].closed and not Bool(core[].fatal_err):
                    var st = core[].codec.get_stream_state(self._stream_id)
                    if (
                        st == H2StreamState.OPEN
                        or st == H2StreamState.HALF_CLOSED_REMOTE
                    ):
                        var cbuf = core[].outbound.acquire_ctrl_buf()
                        core[].codec.mark_local_rst_stream(
                            self._stream_id, H2ErrorCode.CANCEL, cbuf
                        )
                        core[].push_ctrl_buf(cbuf^)
                if self._owns_conn:
                    _release_owned_h2_conn(io, core, abort=True)
                _H2ClientCore.release_ptr(core)
        elif self._sender:
            self._sender.value().fail(
                HttpError.simple(HttpErrorCode.CANCEL, "H2 stream aborted")
            )


struct H2StreamIo(Deinitable, Movable):
    """Full-duplex bidirectional byte stream over an RFC 8441 HTTP/2 Extended CONNECT stream.

    Supports both client streams (returned by `H2ClientConn.open_extended_connect`)
    and server streams (constructed via `H2StreamIo.from_server_parts`), plus
    zero-vtable `into_split(io)` into independent `(H2StreamReadHalf, H2StreamWriteHalf)`.
    """

    var _write: H2StreamWriteHalf
    var _read: H2StreamReadHalf
    var _conn_info: Optional[ArcConnectionInfo]

    @doc_hidden
    def __init__(
        out self,
        var read_half: H2StreamReadHalf,
        var write_half: H2StreamWriteHalf,
        var conn_info: Optional[ArcConnectionInfo] = None,
    ):
        self._write = write_half^
        self._read = read_half^
        self._conn_info = conn_info^

    def __init__(out self, *, deinit move: Self):
        self._write = move._write^
        self._read = move._read^
        self._conn_info = move._conn_info^

    def __deinit__(deinit self):
        # Always drop read half (BodyStream) before write half (BodySender) so
        # server H2BodySlot refcounts release before the response fiber finishes.
        _ = self._read^
        _ = self._write^
        _ = self._conn_info^

    @staticmethod
    def from_server_parts(
        var body_stream: BodyStream,
        var body_sender: BodySender,
        var conn_info: Optional[ArcConnectionInfo] = None,
    ) -> Self:
        """Constructs a server-side `H2StreamIo` from request `BodyStream` and response `BodySender`.
        """
        return Self(
            H2StreamReadHalf(body_stream^),
            H2StreamWriteHalf(body_sender^),
            conn_info^,
        )

    @staticmethod
    @doc_hidden
    def _from_client_parts(
        core: MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin],
        stream_id: UInt32,
        var body_stream: BodyStream,
        var conn_info: Optional[ArcConnectionInfo] = None,
    ) -> Self:
        return Self(
            H2StreamReadHalf(body_stream^),
            H2StreamWriteHalf(core, stream_id),
            conn_info^,
        )

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return self._read.is_read_eof()

    @inline(.always)
    def connection_info(self) -> Optional[ArcConnectionInfo]:
        return self._conn_info.copy()

    @inline(.always)
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._read.read(io, buf)

    @inline(.always)
    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._read.read_with(
            io, buf, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._write.write(io, data)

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
        return self._write.write_with(
            io, data, timeout=timeout, stop_token=stop_token
        )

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
        self._write.write_all(io, data, timeout=timeout, stop_token=stop_token)

    @inline(.always)
    def write_bytes[
        I: Io
    ](
        mut self,
        mut io: I,
        var data: Bytes,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._write.write_bytes(
            io, data^, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def flush[I: Io](mut self, mut io: I) raises IoError:
        self._write.flush(io)

    @inline(.always)
    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        self._write.shutdown_write(io)

    @inline(.always)
    def shutdown_write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._write.shutdown_write_with(io, timeout, stop_token)

    def into_split[
        I: Io
    ](deinit self, mut io: I) -> Tuple[H2StreamReadHalf, H2StreamWriteHalf]:
        """Splits into independent `(H2StreamReadHalf, H2StreamWriteHalf)` for concurrent fibers.
        """
        _ = io
        var r = self._read^
        var w = self._write^
        _ = self._conn_info^
        return (r^, w^)

    def close[I: Io](deinit self, mut io: I) raises IoError:
        """Cleanly closes the HTTP/2 stream (sending `DATA(END_STREAM)` and releasing slots).
        """
        var r = self._read^
        var w = self._write^
        _ = self._conn_info^
        if w._is_client:
            try:
                w.shutdown_write(io)
            except:
                pass
            try:
                r^.close(io)
            except:
                pass
            w^.close(io)
        else:
            try:
                r^.close(io)
            except:
                pass
            w^.close(io)

    def close_with[
        I: Io
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        """Graceful close bounded by `timeout`.

        Sends `DATA(END_STREAM)`, then waits for the peer's `END_STREAM`, both
        within the deadline. `RST_STREAM(CANCEL)` is only sent if the deadline
        expires; an owned connection is then aborted instead of closed
        gracefully.
        """
        var r = self._read^
        var w = self._write^
        _ = self._conn_info^
        var deadline_ns: Optional[UInt64] = None
        if case .some(d) = timeout:
            var now = io.io_now_ns()
            var d_ns = d.as_ns()
            deadline_ns = Optional(
                now + d_ns if UInt64.max - now > d_ns else UInt64.max
            )
        var w_ok = True
        try:
            w.shutdown_write_with(io, timeout, stop_token)
        except:
            w_ok = False
        var rem: Optional[Duration] = timeout
        if case .some(dl) = deadline_ns:
            var now = io.io_now_ns()
            rem = Optional(Duration.ns(dl - now if dl > now else 0))
        if w_ok:
            try:
                r^.close_with(io, rem, stop_token)
            except:
                pass
            w^.close_with(io, rem, stop_token)
        else:
            r^.abort(io)
            w^.abort(io)

    def abort[I: Io](deinit self, mut io: I):
        var r = self._read^
        var w = self._write^
        _ = self._conn_info^
        r^.abort(io)
        w^.abort(io)
