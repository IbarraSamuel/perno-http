"""Layer-1 HTTP/2 multiplexed client connection driver (`H2ClientConn`).

Implements:
  - `MaybeTlsStream[TcpStream].into_split()` with dedicated reader & writer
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

from perno.bytes import BufChain, Bytes, BytesMut
from perno.core.combinators import WithStopToken, WithTimeout
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopSource, StopToken
from perno.core.waker import WaitNode
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf, TcpStream
from perno.io.traits import Io
from perno.sync.primitives import LocalNotify
from perno_http._compat import forget_deinit, rebind_var
from perno_http.body import (
    Body,
    BodyEvent,
    BodyStream,
    H2AbortFn,
    H2BodySlot,
    H2ConsumeFn,
)
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.h1_client import _build_conn_info
from perno_http.headers import HeaderId, HeaderMap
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
)
from perno_http.spi.h2_frame import (
    H2_DEFAULT_MAX_FRAME_SIZE,
    H2Flags,
    encode_data_frame_header,
    encode_goaway,
    encode_headers_and_continuations,
)
from perno_http.spi.hpack import HpackPseudoHeaders
from perno_http.status import StatusCode
from perno_http.version import Version
from perno_tls.maybe_tls import (
    MaybeTlsReadHalf,
    MaybeTlsStream,
    MaybeTlsWriteHalf,
)


comptime H2GoawayCallbackFn = def(
    MutOpaquePointer[MutUntrackedOrigin], MutOpaquePointer[MutUntrackedOrigin]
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
    var reader_bslot: Optional[MutPointer[H2BodySlot, MutUntrackedOrigin]]
    var caller_bslot: Optional[MutPointer[H2BodySlot, MutUntrackedOrigin]]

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
    def allocate() -> MutPointer[Self, MutUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()

        def _mk() -> _H2StreamSlot:
            return _H2StreamSlot()

        ptr.unsafe_write(init_with=_mk)
        return ptr

    @staticmethod
    def free_slot(ptr: MutPointer[Self, MutUntrackedOrigin]):
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


struct _H2BodySlotTag(Deinitable, not Movable):
    """Per-stream context attached to `H2BodySlot.ctx`."""

    var core: MutPointer[_H2ClientCore, MutUntrackedOrigin]
    var stream_id: UInt32
    var bslot: MutPointer[H2BodySlot, MutUntrackedOrigin]
    var stream_slot: Optional[MutPointer[_H2StreamSlot, MutUntrackedOrigin]]

    def __init__(
        out self,
        core: MutPointer[_H2ClientCore, MutUntrackedOrigin],
        stream_id: UInt32,
        bslot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        stream_slot: Optional[MutPointer[_H2StreamSlot, MutUntrackedOrigin]],
    ):
        self.core = core
        self.stream_id = stream_id
        self.bslot = bslot
        self.stream_slot = stream_slot

    @staticmethod
    def allocate(
        core: MutPointer[_H2ClientCore, MutUntrackedOrigin],
        stream_id: UInt32,
        bslot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        stream_slot: MutPointer[_H2StreamSlot, MutUntrackedOrigin],
    ) -> MutPointer[Self, MutUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()

        def _mk() {core, stream_id, bslot, stream_slot} -> _H2BodySlotTag:
            return _H2BodySlotTag(core, stream_id, bslot, Optional(stream_slot))

        ptr.unsafe_write(init_with=_mk)
        return ptr

    @staticmethod
    def free_tag(ptr: MutPointer[Self, MutUntrackedOrigin]):
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


def _h2_client_on_consume(
    ctx: MutOpaquePointer[MutUntrackedOrigin], consumed: Int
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


def _h2_client_on_abort(ctx: MutOpaquePointer[MutUntrackedOrigin]):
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


def _h2_client_free_body_slot(raw: MutOpaquePointer[MutUntrackedOrigin]):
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
        bslot[].ctx = MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling()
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
    var active_slots: List[MutPointer[_H2StreamSlot, MutUntrackedOrigin]]
    var active_slot_index: H2StreamIndexMap
    var free_slots: List[MutPointer[_H2StreamSlot, MutUntrackedOrigin]]
    var free_body_slots: List[MutPointer[H2BodySlot, MutUntrackedOrigin]]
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

    # Pool GOAWAY callback
    var pool_ctx: MutOpaquePointer[MutUntrackedOrigin]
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

        self.active_slots = List[MutPointer[_H2StreamSlot, MutUntrackedOrigin]](
            capacity=32
        )
        self.active_slot_index = H2StreamIndexMap(initial_buckets=256)
        self.free_slots = List[MutPointer[_H2StreamSlot, MutUntrackedOrigin]](
            capacity=32
        )
        self.free_body_slots = List[MutPointer[H2BodySlot, MutUntrackedOrigin]](
            capacity=32
        )
        self.shutting_down_slots = False

        self.slot_freed_notify = LocalNotify()
        self.window_notify = LocalNotify()

        self.closed = False
        self.fatal_err = None
        self.goaway_received = False
        self.goaway_last_stream_id = 0x7FFF_FFFF
        self.supervisor_exited = False

        self.pool_ctx = MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling()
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
            bs[].ctx = MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling()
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
    ) -> MutPointer[Self, MutUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()
        var s_ptr = Pointer(to=stream).unsafe_origin_cast[MutUntrackedOrigin]()
        var ci_ptr = Pointer(to=conn_info).unsafe_origin_cast[
            MutUntrackedOrigin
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
    def release_ptr(ptr: MutPointer[Self, MutUntrackedOrigin]):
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
        var p = Pointer(to=self).unsafe_origin_cast[MutUntrackedOrigin]()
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
        self_ptr: MutPointer[Self, MutUntrackedOrigin],
        stream_id: UInt32,
    ) -> MutPointer[_H2StreamSlot, MutUntrackedOrigin]:
        var slot: MutPointer[_H2StreamSlot, MutUntrackedOrigin]
        if len(self.free_slots) > 0:
            slot = self.free_slots.pop()
            slot[].reset_for_reuse()
        else:
            slot = _H2StreamSlot.allocate()

        var bslot: MutPointer[H2BodySlot, MutUntrackedOrigin]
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
                ctx=MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling(),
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
        mut self, slot: MutPointer[_H2StreamSlot, MutUntrackedOrigin]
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
](mut io: I, var core: MutPointer[_H2ClientCore, MutUntrackedOrigin],):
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


def _h2_reader_fiber[
    I: Io
](mut io: I, var core: MutPointer[_H2ClientCore, MutUntrackedOrigin],):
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
                if r.is_tls():
                    n = (
                        r[]
                        ._tls.unsafe_ptr()[]
                        .read_with(
                            io,
                            slab.writable_span(),
                            timeout=None,
                            stop_token=stop_tok,
                        )
                    )
                elif stop_tok.stop_possible():
                    var sp = slab.writable_span()
                    n = io.io_recv_stoppable(
                        r[]._plain.unsafe_ptr()[].fd,
                        sp.unsafe_ptr().unsafe_origin_cast[
                            MutUntrackedOrigin
                        ](),
                        len(sp),
                        stop_tok,
                    )
                else:
                    n = r.read(io, slab.writable_span())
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
    io_opaque: MutOpaquePointer[MutUntrackedOrigin],
    arg: MutOpaquePointer[MutUntrackedOrigin],
):
    ref io = io_opaque.unsafe_bitcast[I]()[]
    var core = arg.unsafe_bitcast[_H2ClientCore]()

    try:
        var stream = core[].init_stream.unsafe_take()
        var r_half: MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf]
        var w_half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]
        r_half, w_half = stream^.into_split()
        core[].init_r_half = Optional(r_half^)
        core[].init_w_half = Optional(w_half^)
    except err:
        core[].fatal_err = Optional(
            HttpError.from_tls_error(err, "H2 stream into_split failed")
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

    var _core: MutPointer[_H2ClientCore, MutUntrackedOrigin]

    @doc_hidden
    @inline(.always)
    def __init__(
        out self, *, _core: MutPointer[_H2ClientCore, MutUntrackedOrigin]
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
            MutUntrackedOrigin
        ]()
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
            _H2ClientCore.release_ptr(core)
            raise HttpError.from_io_error(
                rebind_var[IoError](err),
                "failed to spawn H2 client supervisor fiber",
            )
        return Self(_core=core)

    @inline(.always)
    def core_ptr(self) -> MutPointer[_H2ClientCore, MutUntrackedOrigin]:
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
    def set_goaway_callback(
        self,
        pool_ctx: MutOpaquePointer[MutUntrackedOrigin],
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
                        while True:
                            var chunk_opt = bstream.next_chunk(io)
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

    def close[I: Io](deinit self, mut io: I):
        var core = self._core
        forget_deinit(self^)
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
                ).unsafe_origin_cast[MutUntrackedOrigin]()
                io.io_await_wait_node(wn_ptr)
            except:
                pass
        _H2ClientCore.release_ptr(core)

    def abort[I: Io](deinit self, mut io: I):
        var core = self._core
        forget_deinit(self^)
        if not core[].closed:
            core[].closed = True
            core[].outbound.close()
            _ = core[].stop_src.request_stop(io.worker())
            _ = core[].writer_abort_src.request_stop(io.worker())
            try:
                var wn_ptr = Pointer(
                    to=core[].supervisor_wait_node
                ).unsafe_origin_cast[MutUntrackedOrigin]()
                io.io_await_wait_node(wn_ptr)
            except:
                pass
        _H2ClientCore.release_ptr(core)
