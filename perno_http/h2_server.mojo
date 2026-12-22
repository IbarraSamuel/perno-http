"""Layer-1 HTTP/2 server connection driver over `MaybeTlsStream[TcpStream].into_split(io)`.

Architecture:
  - Splits `MaybeTlsStream[TcpStream]` into `(MaybeTlsReadHalf, MaybeTlsWriteHalf)`
  - Dedicated writer fiber drains `_H2OutboundQueue` prioritizing control frames
    (`SETTINGS` ACK, `PING` ACK, `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`)
    strictly ahead of `HEADERS`/`DATA` frames
  - Reader fiber drives `H2Codec`, spawns per-stream handler fibers via `IoGroup`
    copying `svc: S` (`Service & Copyable`) with `size_of[StreamTaskBox] <= 4096`
  - Preallocated pooled `_H2StreamSlot` (`H2BodySlot` + HPACK/frame `BytesMut`
    scratches) for zero steady-state allocations (`alloc_spy == 0`)
  - Flow-control window release tied to `BodyStream` consumption & unread-body
    `RST_STREAM(NO_ERROR)` cleanup
  - H2 `CONNECT` (RFC 9113 §8.5) bidirectional `Body.Stream`
  - Two-phase `GOAWAY` graceful drain on `StopToken` and structured teardown of
    both halves and all fibers via `IoGroup.wait_all(io)`
"""

from std.collections import List, Span
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.sys import size_of

from perno import Duration, IoError, IoGroup, StopSource, StopToken, TcpStream
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import (
    Deadline,
    Io,
    LocalNotify,
    OwnedReadHalf,
    OwnedWriteHalf,
    with_stop_token,
)
from perno_tls import (
    MaybeTlsReadHalf,
    MaybeTlsStream,
    MaybeTlsWriteHalf,
)
from perno_http._compat import rebind_var
from perno_http.body import (
    Body,
    BodyEvent,
    BodyStream,
    H2BodySlot,
)
from perno_http.connection_info import ArcConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.experimental import HttpRuntimeStats
from perno_http.extensions import Extensions
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server_config import ServerConfig
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.spi.h2_codec import (
    H2Codec,
    H2Role,
    H2StepEvent,
    H2StepEventKind,
    H2StreamIndexMap,
    H2StreamState,
)
from perno_http.spi.h2_frame import (
    encode_data_frame_header,
    encode_goaway,
    encode_headers_and_continuations,
)
from perno_http.spi.hpack import H2ExtendedConnectProtocol, HpackPseudoHeaders
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_http.version import Version


# ===-----------------------------------------------------------------------===#
# Dual-Ring Priority Outbound Queue (`_H2OutboundQueue`)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _H2OutboundItem(Defaultable, Deinitable, Movable):
    var seg0: BytesMut
    var seg1: Bytes

    def __init__(out self):
        self.seg0 = BytesMut()
        self.seg1 = Bytes()


struct _H2OutboundQueue(Deinitable, not Movable):
    """Shard-local dual-ring queue prioritizing control frames ahead of `DATA`/`HEADERS`.

    Owns recycled `BytesMut` pools (`free_ctrl_bufs` and `free_frame_bufs`) so
    producers never mutate or clear a `BytesMut` while `_h2_writer_fiber` still
    holds a frozen `Bytes` reference in `wbuf.chain` (`refcount == 2`).
    """

    var ctrl_ring: List[BytesMut]
    var ctrl_cap: Int
    var ctrl_head: Int
    var ctrl_tail: Int
    var ctrl_len: Int

    var data_ring: List[_H2OutboundItem]
    var data_cap: Int
    var data_head: Int
    var data_tail: Int
    var data_len: Int

    var free_ctrl_bufs: List[BytesMut]
    var free_frame_bufs: List[BytesMut]

    var writer_notify: LocalNotify
    var space_notify: LocalNotify
    var window_notify: LocalNotify
    var closed: Bool
    var write_failed: Bool

    def __init__(out self, data_capacity: Int = 64):
        var cap = data_capacity if data_capacity > 0 else 64
        var ccap = 64
        self.ctrl_ring = List[BytesMut](capacity=ccap)
        for _ in range(ccap):
            self.ctrl_ring.append(BytesMut())
        self.ctrl_cap = ccap
        self.ctrl_head = 0
        self.ctrl_tail = 0
        self.ctrl_len = 0

        self.data_ring = List[_H2OutboundItem](capacity=cap)
        for _ in range(cap):
            self.data_ring.append(_H2OutboundItem())
        self.data_cap = cap
        self.data_head = 0
        self.data_tail = 0
        self.data_len = 0

        self.free_ctrl_bufs = List[BytesMut](capacity=64)
        for _ in range(16):
            self.free_ctrl_bufs.append(BytesMut(capacity=512))
        self.free_frame_bufs = List[BytesMut](capacity=64)
        for _ in range(16):
            self.free_frame_bufs.append(BytesMut(capacity=4096))

        self.writer_notify = LocalNotify()
        self.space_notify = LocalNotify()
        self.window_notify = LocalNotify()
        self.closed = False
        self.write_failed = False

    @inline(.always)
    def has_pending_ctrl(self) -> Bool:
        return self.ctrl_len > 0

    @inline(.always)
    def has_pending_data(self) -> Bool:
        return self.data_len > 0

    def borrow_ctrl_buf(mut self) -> BytesMut:
        if len(self.free_ctrl_bufs) > 0:
            var b = self.free_ctrl_bufs.pop()
            b.clear()
            return b^
        return BytesMut(capacity=512)

    def return_ctrl_buf(mut self, var buf: BytesMut):
        buf.clear()
        if buf.capacity() == 0:
            return
        if buf.capacity() < 512:
            buf.reserve(512)
        if len(self.free_ctrl_bufs) < 64:
            self.free_ctrl_bufs.append(buf^)

    def borrow_frame_buf(mut self) -> BytesMut:
        if len(self.free_frame_bufs) > 0:
            var b = self.free_frame_bufs.pop()
            b.clear()
            return b^
        return BytesMut(capacity=4096)

    def return_frame_buf(mut self, var buf: BytesMut):
        buf.clear()
        if buf.capacity() == 0:
            return
        if buf.capacity() < 4096:
            buf.reserve(4096)
        if len(self.free_frame_bufs) < 64:
            self.free_frame_bufs.append(buf^)

    def _grow_ctrl_ring(mut self):
        var new_cap = self.ctrl_cap * 2
        var new_ring = List[BytesMut](capacity=new_cap)
        for i in range(self.ctrl_len):
            var idx = (self.ctrl_head + i) % self.ctrl_cap
            var b = BytesMut()
            swap(b, self.ctrl_ring[idx])
            new_ring.append(b^)
        for _ in range(self.ctrl_len, new_cap):
            new_ring.append(BytesMut())
        self.ctrl_ring = new_ring^
        self.ctrl_head = 0
        self.ctrl_tail = self.ctrl_len
        self.ctrl_cap = new_cap

    def enqueue_ctrl_buf(mut self, var frame_buf: BytesMut):
        if len(frame_buf) == 0 or self.write_failed:
            self.return_ctrl_buf(frame_buf^)
            return
        if self.ctrl_len >= self.ctrl_cap:
            self._grow_ctrl_ring()
        swap(self.ctrl_ring[self.ctrl_tail], frame_buf)
        self.ctrl_tail += 1
        if self.ctrl_tail == self.ctrl_cap:
            self.ctrl_tail = 0
        self.ctrl_len += 1
        self.writer_notify.notify_one()

    def try_pop_ctrl_buf(mut self) -> Optional[BytesMut]:
        if self.ctrl_len == 0:
            return None
        var out = BytesMut()
        swap(out, self.ctrl_ring[self.ctrl_head])
        self.ctrl_head += 1
        if self.ctrl_head == self.ctrl_cap:
            self.ctrl_head = 0
        self.ctrl_len -= 1
        return Optional(out^)

    def enqueue_data_buf[
        I: Io
    ](
        mut self,
        mut io: I,
        var seg0: BytesMut,
        var seg1: Bytes,
        stop_token: StopToken,
    ) -> Bool:
        while self.data_len >= self.data_cap:
            if self.closed or self.write_failed:
                self.return_frame_buf(seg0^)
                return False
            try:
                if stop_token.stop_possible():
                    io.async_op(
                        self.space_notify.notified()
                        | with_stop_token(stop_token)
                    )
                else:
                    _ = io.async_op(self.space_notify.notified())
            except:
                self.return_frame_buf(seg0^)
                return False
        if self.closed or self.write_failed:
            self.return_frame_buf(seg0^)
            return False
        self.data_ring[self.data_tail] = _H2OutboundItem(seg0^, seg1^)
        self.data_tail += 1
        if self.data_tail == self.data_cap:
            self.data_tail = 0
        self.data_len += 1
        self.writer_notify.notify_one()
        return True

    def try_pop_data(mut self) -> Optional[_H2OutboundItem]:
        if self.data_len == 0:
            return None
        var item = _H2OutboundItem()
        swap(item, self.data_ring[self.data_head])
        self.data_head += 1
        if self.data_head == self.data_cap:
            self.data_head = 0
        self.data_len -= 1
        self.space_notify.notify_all()
        return Optional(item^)

    def mark_closed(mut self):
        self.closed = True
        self.writer_notify.notify_one()
        self.space_notify.notify_all()
        self.window_notify.notify_all()


# ===-----------------------------------------------------------------------===#
# Pooled Stream Slot (`H2BodySlot` + Reusable HPACK/Frame Scratches)
# ===-----------------------------------------------------------------------===#


struct _H2StreamSlot(Deinitable, not Movable):
    """Pooled per-stream slot (`body_slot` at offset 0 for zero-cost casts)."""

    var body_slot: H2BodySlot
    var stream_id: UInt32
    var conn_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var hpack_scratch: BytesMut
    var req_headers: HeaderMap
    var extended_protocol: Optional[Bytes]
    var pending_overflow: List[BodyEvent]
    var pool_next: Optional[MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]]
    var alloc_prev: Optional[
        MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ]
    var alloc_next: Optional[
        MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ]
    var detached_from_core: Bool
    var reader_open: Bool
    var abort_req_after_resp: Bool

    def __init__(
        out self,
        conn_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    ):
        self.body_slot = H2BodySlot(
            capacity=32,
            ctx=MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling(),
            on_consume_fn=_h2_slot_on_consume,
            on_abort_fn=_h2_slot_on_abort,
            free_slot_fn=_h2_slot_free,
        )
        self.stream_id = 0
        self.conn_ptr = conn_ptr
        self.hpack_scratch = BytesMut(capacity=4096)
        self.req_headers = HeaderMap()
        self.extended_protocol = None
        self.pending_overflow = List[BodyEvent]()
        self.pool_next = None
        self.alloc_prev = None
        self.alloc_next = None
        self.detached_from_core = False
        self.reader_open = False
        self.abort_req_after_resp = False

    def bind_self_ctx(mut self):
        self.body_slot.ctx = (
            Pointer(to=self)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )

    def push_body_event(mut self, var ev: BodyEvent):
        if len(self.pending_overflow) == 0:
            var rem_opt = self.body_slot.channel.try_send_or_return(ev^)
            if rem_opt:
                self.pending_overflow.append(rem_opt.unsafe_take())
        else:
            self.pending_overflow.append(ev^)

    def drain_overflow_into_channel(mut self):
        while len(self.pending_overflow) > 0:
            if self.body_slot.channel.is_full():
                break
            var ev = self.pending_overflow.pop(0)
            var rem_opt = self.body_slot.channel.try_send_or_return(ev^)
            if rem_opt:
                self.pending_overflow.insert(0, rem_opt.unsafe_take())
                break


@fieldwise_init
struct _H2ActiveStream(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var stream_id: UInt32
    var slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]

    def __init__(out self):
        self.stream_id = 0
        self.slot = MutPointer[
            _H2StreamSlot, MutUnsafeUntrackedOrigin
        ].unsafe_dangling()


struct _H2ConnCore(Deinitable, not Movable):
    """Non-generic shard-local connection core shared by reader, writer, and stream fibers.
    """

    var codec: H2Codec
    var queue: _H2OutboundQueue
    var ctrl_scratch: BytesMut
    var conn_info: Optional[ArcConnectionInfo]
    var date_cache: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var config: ServerConfig

    var active_streams: List[_H2ActiveStream]
    var active_index: H2StreamIndexMap
    var slot_free_list: Optional[
        MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ]
    var alloc_head: Optional[
        MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ]
    var tearing_down: Bool
    var teardown_stop: StopSource
    var stats: Optional[MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]]

    def __init__(
        out self,
        conn_info: Optional[ArcConnectionInfo],
        date_cache: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        config: ServerConfig,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self.codec = H2Codec(
            role=H2Role.SERVER, config=config.h2.to_h2_config()
        )
        self.queue = _H2OutboundQueue(
            data_capacity=config.h2.outbound_data_queue_capacity
        )
        self.ctrl_scratch = BytesMut(capacity=512)
        self.conn_info = conn_info.copy()
        self.date_cache = date_cache
        self.config = config.copy()
        self.active_streams = List[_H2ActiveStream](capacity=64)
        self.active_index = H2StreamIndexMap(initial_buckets=256)
        self.slot_free_list = None
        self.alloc_head = None
        self.tearing_down = False
        self.teardown_stop = StopSource()
        self.stats = stats

    def _unlink_alloc(
        mut self, sp: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    ):
        if case .some(prev) = sp[].alloc_prev:
            prev[].alloc_next = sp[].alloc_next
        else:
            self.alloc_head = sp[].alloc_next
        if case .some(nxt) = sp[].alloc_next:
            nxt[].alloc_prev = sp[].alloc_prev
        sp[].alloc_prev = None
        sp[].alloc_next = None

    def __deinit__(deinit self):
        while self.slot_free_list:
            var sp = self.slot_free_list.unsafe_take()
            self.slot_free_list = sp[].pool_next
            sp[].pool_next = None
            self._unlink_alloc(sp)
            sp.unsafe_deinit_pointee()
            dealloc(
                Allocation[_H2StreamSlot](
                    unsafe_owned_ptr=sp,
                    layout=Layout[_H2StreamSlot].single(),
                )
            )
        # Detach any slots still referenced externally (e.g. an RFC 8441
        # WebSocket fiber holding `BodyStream` after the H2 connection exits)
        # so its callbacks/release never touch this destroyed stack core and
        # `_h2_slot_free` deallocates the slot cleanly when its last ref drops.
        while self.alloc_head:
            var sp = self.alloc_head.unsafe_take()
            self.alloc_head = sp[].alloc_next
            sp[].alloc_prev = None
            sp[].alloc_next = None
            sp[].conn_ptr = MutOpaquePointer[
                MutUnsafeUntrackedOrigin
            ].unsafe_dangling()
            sp[].detached_from_core = True

    @inline(.always)
    def flush_ctrl(mut self):
        if len(self.ctrl_scratch) > 0:
            var to_send = self.queue.borrow_ctrl_buf()
            swap(to_send, self.ctrl_scratch)
            self.queue.enqueue_ctrl_buf(to_send^)

    def acquire_slot(
        mut self, stream_id: UInt32
    ) -> MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]:
        var sp: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
        if self.slot_free_list:
            var head = self.slot_free_list.unsafe_take()
            self.slot_free_list = head[].pool_next
            head[].pool_next = None
            sp = head
        else:
            var a = alloc(Layout[_H2StreamSlot].single())
            sp = a^.unsafe_leak()
            var core_opaque = (
                Pointer(to=self)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )

            def _mk_slot() {imm core_opaque} -> _H2StreamSlot:
                return _H2StreamSlot(core_opaque)

            sp.unsafe_write(init_with=_mk_slot)
            sp[].bind_self_ctx()
            sp[].alloc_next = self.alloc_head
            if case .some(old_head) = self.alloc_head:
                old_head[].alloc_prev = Optional(sp)
            self.alloc_head = Optional(sp)

        sp[].stream_id = stream_id
        sp[].body_slot.refcount = 1
        sp[].body_slot.aborted = False
        sp[].body_slot.eof = False
        sp[].reader_open = False
        sp[].abort_req_after_resp = False
        sp[].hpack_scratch.clear()
        sp[].req_headers.clear()
        sp[].extended_protocol = None
        return sp

    @inline(.always)
    def add_active(
        mut self,
        stream_id: UInt32,
        slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin],
    ):
        var idx = len(self.active_streams)
        self.active_streams.append(_H2ActiveStream(stream_id, slot))
        self.active_index.put(stream_id, idx)

    @inline(.always)
    def find_active_idx(self, stream_id: UInt32) -> Int:
        return self.active_index.get(stream_id)

    def remove_active_at(
        mut self, idx: Int
    ) -> MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]:
        var removed_sid = self.active_streams[idx].stream_id
        var sp = self.active_streams[idx].slot
        var last = len(self.active_streams) - 1
        if idx != last:
            var moved = self.active_streams[last]
            self.active_streams[idx] = moved
            self.active_index.update(moved.stream_id, idx)
        _ = self.active_streams.pop()
        self.active_index.remove(removed_sid)
        return sp


def _h2_slot_on_consume(
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], consumed_bytes: Int
):
    var sp = ctx.unsafe_bitcast[_H2StreamSlot]()
    sp[].drain_overflow_into_channel()
    if sp[].detached_from_core:
        return
    if sp[].conn_ptr.unsafe_bitcast[_H2ConnCore]()[].tearing_down:
        return
    var core = sp[].conn_ptr.unsafe_bitcast[_H2ConnCore]()
    core[].codec.release_recv_window(
        sp[].stream_id, consumed_bytes, core[].ctrl_scratch
    )
    core[].flush_ctrl()


def _h2_drain_slot_buffered(
    sp: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin],
    core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin],
):
    # Drain unconsumed buffered DATA bytes so connection recv window never leaks
    var unconsumed = 0
    while case .some(var ev) = sp[].body_slot.channel.try_recv():
        if ev.is_data():
            var d = ev.take_data()
            unconsumed += len(d)
            _ = d^
    for i in range(len(sp[].pending_overflow)):
        if sp[].pending_overflow[i].is_data():
            var d = sp[].pending_overflow[i].take_data()
            unconsumed += len(d)
            _ = d^
    sp[].pending_overflow.clear()

    if unconsumed > 0 and not core[].tearing_down:
        core[].codec.release_recv_window(
            UInt32(0), unconsumed, core[].ctrl_scratch
        )
        core[].flush_ctrl()


def _h2_slot_on_abort(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var sp = ctx.unsafe_bitcast[_H2StreamSlot]()
    if sp[].detached_from_core:
        while case .some(_) = sp[].body_slot.channel.try_recv():
            pass
        sp[].pending_overflow.clear()
        return
    var core = sp[].conn_ptr.unsafe_bitcast[_H2ConnCore]()

    _h2_drain_slot_buffered(sp, core)
    sp[].abort_req_after_resp = True

    # Detach from `active_streams` so late peer DATA falls into the unmapped
    # branch (releasing conn recv window without buffering) while keeping the
    # codec stream open until `_send_h2_response` sends headers/body.
    if sp[].reader_open:
        var aidx = core[].find_active_idx(sp[].stream_id)
        if aidx >= 0:
            var active_sp = core[].remove_active_at(aidx)
            active_sp[].reader_open = False
            H2BodySlot.release(
                Pointer(to=active_sp[].body_slot).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            )
        else:
            sp[].reader_open = False


def _h2_slot_free(slot_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var sp = slot_opaque.unsafe_bitcast[_H2StreamSlot]()
    while case .some(_) = sp[].body_slot.channel.try_recv():
        pass
    sp[].pending_overflow.clear()
    sp[].req_headers.clear()
    sp[].extended_protocol = None
    sp[].hpack_scratch.clear()
    sp[].reader_open = False
    sp[].abort_req_after_resp = False
    sp[].stream_id = 0

    if sp[].detached_from_core:
        sp.unsafe_deinit_pointee()
        dealloc(
            Allocation[_H2StreamSlot](
                unsafe_owned_ptr=sp,
                layout=Layout[_H2StreamSlot].single(),
            )
        )
        return

    var core = sp[].conn_ptr.unsafe_bitcast[_H2ConnCore]()
    if core[].tearing_down:
        core[]._unlink_alloc(sp)
        sp.unsafe_deinit_pointee()
        dealloc(
            Allocation[_H2StreamSlot](
                unsafe_owned_ptr=sp,
                layout=Layout[_H2StreamSlot].single(),
            )
        )
    else:
        sp[].pool_next = core[].slot_free_list
        core[].slot_free_list = Optional(sp)


# ===-----------------------------------------------------------------------===#
# Flow-Controlled H2 Response Sender
# ===-----------------------------------------------------------------------===#


def _send_h2_data_slice[
    I: Io
](
    mut io: I,
    core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin],
    slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin],
    stream_id: UInt32,
    var data: Bytes,
    end_stream: Bool,
    stop_token: StopToken,
) -> Bool:
    var total = len(data)
    if total == 0:
        if end_stream:
            var st = core[].codec.get_stream_state(stream_id)
            if (
                st == H2StreamState.CLOSED
                or st == H2StreamState.HALF_CLOSED_LOCAL
            ):
                return False
            var fbuf = core[].queue.borrow_frame_buf()
            encode_data_frame_header(fbuf, stream_id, 0, True)
            core[].codec.mark_local_end_stream(stream_id)
            return core[].queue.enqueue_data_buf(io, fbuf^, Bytes(), stop_token)
        return True

    var offset = 0
    while offset < total:
        var st = core[].codec.get_stream_state(stream_id)
        if (
            st == H2StreamState.CLOSED
            or st == H2StreamState.HALF_CLOSED_LOCAL
            or core[].codec.is_connection_closed()
            or core[].queue.closed
        ):
            return False

        var mfs = core[].codec.peer_max_frame_size
        if mfs <= 0:
            mfs = 16384
        var rem = total - offset
        var want = rem if rem <= mfs else mfs

        var sw_opt = core[].codec.get_stream_send_window(stream_id)
        if not sw_opt:
            return False
        var sw = sw_opt.value()
        var cw = core[].codec.conn_send_window
        var avail64 = cw if cw < sw else sw
        if avail64 <= 0:
            try:
                if stop_token.stop_possible():
                    io.async_op(
                        core[].queue.window_notify.notified()
                        | with_stop_token(stop_token)
                    )
                else:
                    _ = io.async_op(core[].queue.window_notify.notified())
            except:
                return False
            continue

        var chunk_len = want if Int64(want) <= avail64 else Int(avail64)
        if not core[].codec.consume_send_window(stream_id, chunk_len):
            return False

        var is_last = (offset + chunk_len) == total
        var flag_end = end_stream and is_last
        var fbuf = core[].queue.borrow_frame_buf()
        encode_data_frame_header(fbuf, stream_id, chunk_len, flag_end)
        var seg = data.copy() if (
            offset == 0 and chunk_len == total
        ) else data.slice(offset, offset + chunk_len)
        if flag_end:
            core[].codec.mark_local_end_stream(stream_id)
        if not core[].queue.enqueue_data_buf(io, fbuf^, seg^, stop_token):
            return False
        offset += chunk_len
    return True


def _send_h2_response[
    I: Io
](
    mut io: I,
    core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin],
    slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin],
    stream_id: UInt32,
    var resp: Response,
    is_head_req: Bool,
    is_connect_req: Bool,
    stop_token: StopToken,
):
    var st = core[].codec.get_stream_state(stream_id)
    if (
        st == H2StreamState.CLOSED
        or st == H2StreamState.HALF_CLOSED_LOCAL
        or core[].codec.is_connection_closed()
        or core[].queue.closed
    ):
        _ = resp^
        return

    var omit_body = is_head_req or resp.status.must_omit_body()
    var is_stream_resp = resp.body.is_stream() and not omit_body
    var auto_cl = not is_stream_resp and not (
        is_connect_req and resp.status.is_success()
    )

    var send_end_on_headers: Bool
    var static_or_full_body = Bytes()
    if is_stream_resp:
        send_end_on_headers = False
    elif omit_body:
        send_end_on_headers = True
    else:
        static_or_full_body = resp.body.as_bytes().or_else(Bytes())
        send_end_on_headers = len(static_or_full_body) == 0

    slot[].hpack_scratch.clear()
    if core[].config.inject_date_header:
        var dspan = core[].date_cache[].get_span(io)
        core[].codec.hpack_encoder.encode_response(
            resp,
            slot[].hpack_scratch,
            date_value=Optional(dspan),
            is_head_request=is_head_req,
            auto_content_length=auto_cl,
        )
    else:
        core[].codec.hpack_encoder.encode_response(
            resp,
            slot[].hpack_scratch,
            is_head_request=is_head_req,
            auto_content_length=auto_cl,
        )

    var fbuf = core[].queue.borrow_frame_buf()
    encode_headers_and_continuations(
        fbuf,
        stream_id,
        slot[].hpack_scratch.as_span(),
        end_stream=send_end_on_headers,
        max_frame_size=core[].codec.peer_max_frame_size,
    )
    slot[].hpack_scratch.clear()

    # Fast path: coalesce HEADERS + small/medium replayable DATA into ONE
    # outbound queue item & writev batch when flow-control window permits.
    if not is_stream_resp and not omit_body and len(static_or_full_body) > 0:
        var blen = len(static_or_full_body)
        var sw_opt = core[].codec.get_stream_send_window(stream_id)
        if (
            blen <= core[].codec.peer_max_frame_size
            and core[].codec.conn_send_window >= Int64(blen)
            and Bool(sw_opt)
            and sw_opt.unsafe_value() >= Int64(blen)
        ):
            encode_data_frame_header(fbuf, stream_id, blen, end_stream=True)
            _ = core[].codec.consume_send_window(stream_id, blen)
            core[].codec.mark_local_end_stream(stream_id)
            _ = core[].queue.enqueue_data_buf(
                io, fbuf^, static_or_full_body^, stop_token
            )
            _ = resp^
            return

    if send_end_on_headers:
        core[].codec.mark_local_end_stream(stream_id)

    if not core[].queue.enqueue_data_buf(io, fbuf^, Bytes(), stop_token):
        _ = resp^
        return

    if is_stream_resp:
        var bstream_opt = resp.body.take_stream()
        var bstream = bstream_opt.unsafe_take()
        _ = resp^
        while True:
            var chunk_opt: Optional[Bytes]
            try:
                chunk_opt = bstream.next_chunk(io, stop_token=stop_token)
            except:
                bstream.abort()
                var st2 = core[].codec.get_stream_state(stream_id)
                if st2 != H2StreamState.CLOSED:
                    core[].codec.mark_local_rst_stream(
                        stream_id,
                        H2ErrorCode.INTERNAL_ERROR,
                        core[].ctrl_scratch,
                    )
                    core[].flush_ctrl()
                    if case .some(stp) = core[].stats:
                        stp[].record_h2_stream_reset()
                return
            if not chunk_opt:
                break
            var chunk = chunk_opt.unsafe_take()
            if not _send_h2_data_slice(
                io, core, slot, stream_id, chunk^, False, stop_token
            ):
                bstream.abort()
                return

        var tr_opt = bstream.take_trailers()
        if case .some(ref trailers) = tr_opt:
            if len(trailers) > 0:
                var st_tr = core[].codec.get_stream_state(stream_id)
                if (
                    st_tr != H2StreamState.CLOSED
                    and st_tr != H2StreamState.HALF_CLOSED_LOCAL
                ):
                    slot[].hpack_scratch.clear()
                    core[].codec.hpack_encoder.encode_headers_map(
                        trailers, slot[].hpack_scratch
                    )
                    var tr_fbuf = core[].queue.borrow_frame_buf()
                    encode_headers_and_continuations(
                        tr_fbuf,
                        stream_id,
                        slot[].hpack_scratch.as_span(),
                        end_stream=True,
                        max_frame_size=core[].codec.peer_max_frame_size,
                    )
                    slot[].hpack_scratch.clear()
                    core[].codec.mark_local_end_stream(stream_id)
                    _ = core[].queue.enqueue_data_buf(
                        io, tr_fbuf^, Bytes(), stop_token
                    )
                return

        _ = _send_h2_data_slice(
            io, core, slot, stream_id, Bytes(), True, stop_token
        )
        return

    if not omit_body and len(static_or_full_body) > 0:
        _ = _send_h2_data_slice(
            io, core, slot, stream_id, static_or_full_body^, True, stop_token
        )
    else:
        var drop_body = resp.take_body()
        drop_body^.abort()
    _ = resp^


# ===-----------------------------------------------------------------------===#
# Stream Task Argument & Entry (`size_of[StreamTaskBox] <= 4096`)
# ===-----------------------------------------------------------------------===#


struct _H2StreamTaskArg[S: Service & Copyable & Deinitable](
    Deinitable, Movable
):
    var core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin]
    var slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin]
    var svc: Self.S
    var stream_id: UInt32
    var method: Method
    var uri: Uri
    var is_head: Bool
    var is_connect: Bool
    var has_body: Bool
    var stop_token: StopToken

    def __init__(
        out self,
        core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin],
        slot: MutPointer[_H2StreamSlot, MutUnsafeUntrackedOrigin],
        var svc: Self.S,
        stream_id: UInt32,
        var method: Method,
        var uri: Uri,
        is_head: Bool,
        is_connect: Bool,
        has_body: Bool,
        stop_token: StopToken,
    ):
        self.core = core
        self.slot = slot
        self.svc = svc^
        self.stream_id = stream_id
        self.method = method^
        self.uri = uri^
        self.is_head = is_head
        self.is_connect = is_connect
        self.has_body = has_body
        self.stop_token = stop_token.copy()

    def into_parts(
        deinit self,
    ) -> Tuple[Method, Uri, Self.S, StopToken]:
        return (self.method^, self.uri^, self.svc^, self.stop_token^)


def _h2_stream_fiber[
    I: Io, S: Service & Copyable & Deinitable
](mut io: I, var arg: _H2StreamTaskArg[S]) raises:
    comptime assert S.Request == Request, "Service.Request must be Request"
    comptime assert S.Response == Response, "Service.Response must be Response"
    comptime assert (
        size_of[_H2StreamTaskArg[S]]() <= 3072
    ), "StreamTaskBox must fit <= 4096B SlabAllocator threshold"

    var core = arg.core
    var slot = arg.slot
    var sid = arg.stream_id
    var is_head = arg.is_head
    var is_connect = arg.is_connect
    var has_body = arg.has_body
    var req_method, req_uri, mut_svc, req_stop = arg^.into_parts()

    var req_hdrs = HeaderMap()
    swap(req_hdrs, slot[].req_headers)

    var req_ext = Extensions()
    if slot[].extended_protocol:
        var proto = slot[].extended_protocol.unsafe_take()
        _ = req_ext.insert(H2ExtendedConnectProtocol(proto^))

    var body: Body
    if has_body:
        var bs = BodyStream.from_h2_slot(
            Pointer(to=slot[].body_slot).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            retain=True,
        )
        body = Body.stream(bs^)
    else:
        body = Body.empty()

    var req = Request(
        method=req_method^,
        uri=req_uri^,
        version=Version.HTTP_2_0,
        headers=req_hdrs^,
        body=body^,
        extensions=req_ext^,
        connection_info=core[].conn_info.copy(),
    )

    var resp: Response
    var call_failed = False
    var err_status = UInt16(500)
    try:
        var raw_resp = mut_svc.call(io, rebind_var[S.Request](req^), req_stop)
        resp = rebind_var[Response](raw_resp^)
    except svc_err:
        call_failed = True
        comptime if S.Error == HttpError:
            err_status = rebind[HttpError](svc_err).http_status_u16()
        var st_code = StatusCode.INTERNAL_SERVER_ERROR
        try:
            st_code = StatusCode.from_u16(err_status)
        except:
            pass
        resp = Response(status=st_code, version=Version.HTTP_2_0)

    _ = call_failed
    var resp_stop = core[].teardown_stop.token()
    _send_h2_response(
        io, core, slot, sid, resp^, is_head, is_connect, resp_stop
    )

    # Ensure unread remote request body triggers RST_STREAM(NO_ERROR) ONLY
    # after the response (`END_STREAM`) has been emitted.
    if slot[].abort_req_after_resp or slot[].reader_open:
        _h2_drain_slot_buffered(slot, core)
        if slot[].reader_open:
            var aidx = core[].find_active_idx(sid)
            if aidx >= 0:
                var active_sp = core[].remove_active_at(aidx)
                active_sp[].reader_open = False
                H2BodySlot.release(
                    Pointer(to=active_sp[].body_slot).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                )
            else:
                slot[].reader_open = False

    var st = core[].codec.get_stream_state(sid)
    if (
        not core[].tearing_down
        and not core[].codec.is_connection_closed()
        and (st == H2StreamState.OPEN or st == H2StreamState.HALF_CLOSED_LOCAL)
    ):
        var rst_fbuf = core[].queue.borrow_frame_buf()
        core[].codec.mark_local_rst_stream(sid, H2ErrorCode.NO_ERROR, rst_fbuf)
        _ = core[].queue.enqueue_data_buf(io, rst_fbuf^, Bytes(), StopToken())

    H2BodySlot.release(
        Pointer(to=slot[].body_slot).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
    )


# ===-----------------------------------------------------------------------===#
# Dedicated Writer Fiber
# ===-----------------------------------------------------------------------===#


struct _H2WriterArg(Deinitable, Movable):
    var w_half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]
    var core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var w_half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
        core: MutPointer[_H2ConnCore, MutUnsafeUntrackedOrigin],
    ):
        self.w_half = w_half^
        self.core = core

    def into_write_half(
        deinit self,
    ) -> MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]:
        return self.w_half^


def _h2_writer_fiber[I: Io](mut io: I, var arg: _H2WriterArg) raises:
    var core = arg.core
    var w_half = arg^.into_write_half()
    var wbuf = ConnWriteBuf(scratch_size=4096, chain_capacity=128)
    var in_batch_ctrl = List[BytesMut](capacity=64)
    var in_batch_frame = List[BytesMut](capacity=64)
    var force_abort = False

    while True:
        # 1. Control frames ALWAYS take strict priority ahead of DATA/HEADERS
        while len(in_batch_ctrl) < 64:
            var ctrl_opt = core[].queue.try_pop_ctrl_buf()
            if not ctrl_opt:
                break
            var bm = ctrl_opt.unsafe_take()
            var seg = bm.split().freeze()
            if len(seg) > 0:
                wbuf.push_bytes(seg^)
            in_batch_ctrl.append(bm^)

        # 2. Only pop DATA/HEADERS when no control frames were queued, or flush
        #    control frames immediately first
        if wbuf.total_len() == 0:
            var batch_items = 0
            while batch_items < 16 and wbuf.total_len() < 65536:
                if core[].queue.has_pending_ctrl():
                    break
                var item_opt = core[].queue.try_pop_data()
                if not item_opt:
                    break
                var item = item_opt.unsafe_take()
                var fbuf = BytesMut()
                swap(fbuf, item.seg0)
                var s0 = fbuf.split().freeze()
                if len(s0) > 0:
                    wbuf.push_bytes(s0^)
                in_batch_frame.append(fbuf^)
                var s1 = Bytes()
                swap(s1, item.seg1)
                if len(s1) > 0:
                    wbuf.push_bytes(s1^)
                batch_items += 1

        if wbuf.total_len() == 0:
            while len(in_batch_ctrl) > 0:
                core[].queue.return_ctrl_buf(in_batch_ctrl.pop())
            while len(in_batch_frame) > 0:
                core[].queue.return_frame_buf(in_batch_frame.pop())
            if core[].queue.closed:
                break
            try:
                _ = io.async_op(core[].queue.writer_notify.notified())
            except:
                break
            continue

        var written_len = wbuf.total_len()
        try:
            _ = w_half.write_chain(io, wbuf.chain)
        except:
            wbuf.reset_after_write()
            while len(in_batch_ctrl) > 0:
                core[].queue.return_ctrl_buf(in_batch_ctrl.pop())
            while len(in_batch_frame) > 0:
                core[].queue.return_frame_buf(in_batch_frame.pop())
            core[].queue.write_failed = True
            core[].queue.mark_closed()
            force_abort = True
            break
        if case .some(stp) = core[].stats:
            stp[].bytes_written += UInt64(written_len)
        wbuf.reset_after_write()
        while len(in_batch_ctrl) > 0:
            core[].queue.return_ctrl_buf(in_batch_ctrl.pop())
        while len(in_batch_frame) > 0:
            core[].queue.return_frame_buf(in_batch_frame.pop())

    if force_abort or w_half.is_poisoned():
        w_half^.abort(io)
    else:
        w_half.set_io_timeout(Optional(core[].config.graceful_shutdown_timeout))
        try:
            w_half.shutdown_write(io)
        except:
            pass
        try:
            w_half^.close(io)
        except:
            pass


# ===-----------------------------------------------------------------------===#
# Public H2 Server Driver Entrypoints
# ===-----------------------------------------------------------------------===#


def serve_h2_connection[
    I: Io,
    S: Service & Copyable & Deinitable,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    conn_info: Optional[ArcConnectionInfo],
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    var slab = ConnReadSlab(
        slab_size=config.limits.read_slab_size,
        min_read_chunk=config.limits.min_read_chunk,
    )
    serve_h2_connection_with_slab(
        io,
        stream^,
        conn_info,
        slab^,
        svc,
        date_cache,
        config,
        stop_token,
        stats,
    )


def serve_h2_connection_with_slab[
    I: Io,
    S: Service & Copyable & Deinitable,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    conn_info: Optional[ArcConnectionInfo],
    var initial_slab: ConnReadSlab,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    """Drives an HTTP/2 server connection over `MaybeTlsStream[TcpStream].into_split(io)`.
    """
    comptime assert S.Request == Request, "Service.Request must be Request"
    comptime assert S.Response == Response, "Service.Response must be Response"

    var r_half: MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf]
    var w_half: MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf]
    try:
        r_half, w_half = stream^.into_split(io)
    except err:
        raise err.to_error()

    var slab = initial_slab^
    var core = _H2ConnCore(
        conn_info,
        Pointer(to=date_cache).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        config,
        stats,
    )
    var core_ptr = Pointer(to=core).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    # Queue server initial SETTINGS + optional conn WINDOW_UPDATE
    core.codec.encode_local_initial_settings(core.ctrl_scratch)
    core.flush_ctrl()

    var grp = IoGroup.for_io(io)
    var writer_arg = _H2WriterArg(w_half^, core_ptr)
    try:
        grp.spawn(
            io,
            writer_arg^,
            _h2_writer_fiber[I],
            usable_stack_bytes=128 * 1024,
        )
    except spawn_err:
        r_half^.abort(io)
        core.queue.mark_closed()
        _ = grp^.wait_all(io)
        raise spawn_err.to_error()

    var pseudo = HpackPseudoHeaders()
    var headers = HeaderMap()
    var ev = H2StepEvent()
    var hit_eof = False
    var shutdown_initiated = False
    var drain_dl = Deadline.NEVER
    var read_abort = False

    while not core.codec.is_connection_closed() and not core.queue.write_failed:
        var now_ns = io.io_now_ns()
        if shutdown_initiated:
            core.codec.check_shutdown_timer(now_ns, core.ctrl_scratch)
            core.flush_ctrl()
            if (
                core.codec.shutdown_phase >= 2
                and core.codec.active_stream_count() == 0
                and len(core.active_streams) == 0
            ):
                break
            if not drain_dl.is_never() and drain_dl.is_expired(now_ns):
                break

        var stepped = core.codec.step(
            slab.buf, now_ns, pseudo, headers, ev, core.ctrl_scratch
        )
        core.flush_ctrl()

        if stepped:
            if ev.kind == H2StepEventKind.HEADERS:
                if ev.is_trailers:
                    var aidx = core.find_active_idx(ev.stream_id)
                    if aidx >= 0:
                        var sp = core.active_streams[aidx].slot
                        if len(headers) > 0:
                            sp[].push_body_event(BodyEvent.trailers(headers^))
                            headers = HeaderMap()
                        else:
                            headers.clear()
                        if ev.end_stream:
                            sp[].push_body_event(BodyEvent.end())
                            sp[].reader_open = False
                            _ = core.remove_active_at(aidx)
                            H2BodySlot.release(
                                Pointer(to=sp[].body_slot).unsafe_origin_cast[
                                    MutUnsafeUntrackedOrigin
                                ]()
                            )
                    else:
                        headers.clear()
                elif not ev.is_informational:
                    var method: Method
                    var uri: Uri
                    var extended_proto: Optional[Bytes] = None
                    var parse_ok = True
                    try:
                        var m_b = pseudo.method.unsafe_take()
                        method = Method.from_bytes(m_b^)
                        if ev.is_connect and ev.is_extended_connect:
                            var path_b = pseudo.path.unsafe_take()
                            uri = Uri.parse(path_b^, allow_fragment=False)
                            if uri.is_absolute() or uri.is_authority():
                                parse_ok = False
                            if case .some(ref auth_b) = pseudo.authority:
                                if not headers.contains(HeaderId.HOST):
                                    headers.append_validated(
                                        HeaderId.HOST, Bytes(), auth_b.copy()
                                    )
                            extended_proto = Optional(
                                pseudo.protocol.unsafe_take()
                            )
                        elif ev.is_connect:
                            var auth_b = pseudo.authority.unsafe_take()
                            uri = Uri.parse(auth_b^, allow_fragment=False)
                        else:
                            var path_b = pseudo.path.unsafe_take()
                            uri = Uri.parse(path_b^, allow_fragment=False)
                            if uri.is_absolute() or uri.is_authority():
                                parse_ok = False
                            if case .some(ref auth_b) = pseudo.authority:
                                if not headers.contains(HeaderId.HOST):
                                    headers.append_validated(
                                        HeaderId.HOST, Bytes(), auth_b.copy()
                                    )
                    except:
                        method = Method.GET
                        uri = Uri()
                        extended_proto = None
                        parse_ok = False
                    pseudo.clear()

                    if not parse_ok:
                        headers.clear()
                        core.codec.mark_local_rst_stream(
                            ev.stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            core.ctrl_scratch,
                        )
                        core.flush_ctrl()
                        if case .some(stp) = stats:
                            stp[].record_h2_stream_reset()
                        continue

                    if case .some(stp) = stats:
                        stp[].record_h2_stream_open()

                    var sp = core.acquire_slot(ev.stream_id)
                    sp[].req_headers = headers^
                    sp[].extended_protocol = extended_proto^
                    headers = HeaderMap()
                    var has_body = not ev.end_stream
                    if has_body:
                        sp[].reader_open = True
                        H2BodySlot.retain(
                            Pointer(to=sp[].body_slot).unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ]()
                        )
                        core.add_active(ev.stream_id, sp)
                    else:
                        # If stream has no body, release reader's initial ref only
                        # after stream task takes ownership (refcount stays 1)
                        pass

                    var is_head = method == Method.HEAD
                    var task_arg = _H2StreamTaskArg[S](
                        core=core_ptr,
                        slot=sp,
                        svc=svc.copy(),
                        stream_id=ev.stream_id,
                        method=method^,
                        uri=uri^,
                        is_head=is_head,
                        is_connect=ev.is_connect,
                        has_body=has_body,
                        stop_token=stop_token,
                    )
                    try:
                        grp.spawn(
                            io,
                            task_arg^,
                            _h2_stream_fiber[I, S],
                            usable_stack_bytes=256 * 1024,
                        )
                    except:
                        if has_body:
                            var aidx2 = core.find_active_idx(ev.stream_id)
                            if aidx2 >= 0:
                                var active_sp2 = core.remove_active_at(aidx2)
                                active_sp2[].reader_open = False
                                H2BodySlot.release(
                                    Pointer(
                                        to=active_sp2[].body_slot
                                    ).unsafe_origin_cast[
                                        MutUnsafeUntrackedOrigin
                                    ]()
                                )
                            elif sp[].reader_open:
                                sp[].reader_open = False
                                H2BodySlot.release(
                                    Pointer(
                                        to=sp[].body_slot
                                    ).unsafe_origin_cast[
                                        MutUnsafeUntrackedOrigin
                                    ]()
                                )
                        # Release the unspawned stream task's initial ref
                        H2BodySlot.release(
                            Pointer(to=sp[].body_slot).unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ]()
                        )
                        core.codec.mark_local_rst_stream(
                            ev.stream_id,
                            H2ErrorCode.INTERNAL_ERROR,
                            core.ctrl_scratch,
                        )
                        core.flush_ctrl()
                else:
                    headers.clear()
                    pseudo.clear()

            elif ev.kind == H2StepEventKind.DATA:
                var aidx = core.find_active_idx(ev.stream_id)
                if aidx >= 0:
                    var sp = core.active_streams[aidx].slot
                    var d = Bytes()
                    swap(d, ev.data)
                    if len(d) > 0:
                        sp[].push_body_event(BodyEvent.data(d^))
                    else:
                        _ = d^
                    if ev.end_stream:
                        sp[].push_body_event(BodyEvent.end())
                        sp[].reader_open = False
                        _ = core.remove_active_at(aidx)
                        H2BodySlot.release(
                            Pointer(to=sp[].body_slot).unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ]()
                        )
                else:
                    # Unmapped stream DATA: release connection recv window
                    if len(ev.data) > 0:
                        core.codec.release_recv_window(
                            UInt32(0), len(ev.data), core.ctrl_scratch
                        )
                        core.flush_ctrl()

            elif (
                ev.kind == H2StepEventKind.RST_STREAM
                or ev.kind == H2StepEventKind.STREAM_ERROR
            ):
                var aidx = core.find_active_idx(ev.stream_id)
                if aidx >= 0:
                    var sp = core.active_streams[aidx].slot
                    sp[].body_slot.aborted = True
                    sp[].push_body_event(
                        BodyEvent.err(
                            HttpError.from_h2_error(
                                ev.error_code, "peer reset HTTP/2 stream"
                            )
                        )
                    )
                    sp[].reader_open = False
                    _ = core.remove_active_at(aidx)
                    H2BodySlot.release(
                        Pointer(to=sp[].body_slot).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ]()
                    )
                core.queue.window_notify.notify_all()

            elif (
                ev.kind == H2StepEventKind.SETTINGS_RECEIVED
                or ev.kind == H2StepEventKind.PING_ACK
            ):
                core.queue.window_notify.notify_all()
                if (
                    shutdown_initiated
                    and core.codec.shutdown_phase >= 2
                    and core.codec.active_stream_count() == 0
                    and len(core.active_streams) == 0
                ):
                    break

            elif ev.kind == H2StepEventKind.GOAWAY_RECEIVED:
                # RFC 9113 §6.8: accept peer GOAWAY without closing before
                # processing subsequent frames (e.g. PING) or EOF.
                core.queue.window_notify.notify_all()

            elif ev.kind == H2StepEventKind.CONNECTION_ERROR:
                core.queue.window_notify.notify_all()
                break

            elif (
                ev.kind == H2StepEventKind.NONE
                or ev.kind == H2StepEventKind.SETTINGS_ACK
            ):
                core.queue.window_notify.notify_all()

            ev.clear()
            continue

        # Need more bytes from r_half
        if hit_eof:
            break

        if not shutdown_initiated and stop_token.stop_requested():
            shutdown_initiated = True
            drain_dl = Deadline.after(io, config.graceful_shutdown_timeout)
            if (
                core.codec.active_stream_count() == 0
                and len(core.active_streams) == 0
            ):
                encode_goaway(
                    core.ctrl_scratch,
                    core.codec.last_peer_stream_id,
                    H2ErrorCode.NO_ERROR,
                )
                core.flush_ctrl()
                break
            core.codec.initiate_graceful_shutdown(
                io.io_now_ns(), core.ctrl_scratch
            )
            core.flush_ctrl()

        var read_timeout: Optional[Duration] = None
        var active_stop = stop_token.copy()
        if shutdown_initiated:
            active_stop = StopToken()
            var rem_ns = drain_dl.remaining_ns(io)
            if rem_ns == 0:
                break
            var step_ns = (
                rem_ns if rem_ns
                <= core.codec.config.goaway_grace_ns else core.codec.config.goaway_grace_ns
            )
            if step_ns == 0:
                step_ns = 1
            read_timeout = Optional(Duration.ns(step_ns))
        elif (
            not core.codec.is_preface_verified()
            or core.codec.active_stream_count() == 0
        ):
            read_timeout = (
                config.idle_keepalive_timeout if core.codec.is_preface_verified() else config.header_read_timeout
            )

        slab.prepare_read()
        var n: Int
        try:
            n = r_half.read_with(
                io, slab.writable_span(), read_timeout, active_stop
            )
        except io_err:
            if io_err == IoError.STOPPED and not shutdown_initiated:
                shutdown_initiated = True
                drain_dl = Deadline.after(io, config.graceful_shutdown_timeout)
                if (
                    core.codec.active_stream_count() == 0
                    and len(core.active_streams) == 0
                ):
                    encode_goaway(
                        core.ctrl_scratch,
                        core.codec.last_peer_stream_id,
                        H2ErrorCode.NO_ERROR,
                    )
                    core.flush_ctrl()
                    break
                core.codec.initiate_graceful_shutdown(
                    io.io_now_ns(), core.ctrl_scratch
                )
                core.flush_ctrl()
                continue
            if io_err == IoError.TIMED_OUT:
                if shutdown_initiated:
                    core.codec.check_shutdown_timer(
                        io.io_now_ns(), core.ctrl_scratch
                    )
                    core.flush_ctrl()
                    if drain_dl.is_expired(io):
                        break
                    continue
                if core.codec.active_stream_count() == 0:
                    encode_goaway(
                        core.ctrl_scratch,
                        core.codec.last_peer_stream_id,
                        H2ErrorCode.NO_ERROR,
                    )
                    core.flush_ctrl()
                    break
                continue
            if io_err != IoError.EOF and io_err != IoError.CANCELED:
                read_abort = True
            break

        if n == 0:
            hit_eof = True
        else:
            if case .some(stp) = stats:
                stp[].bytes_read += UInt64(n)
            slab.commit_read(n)

    # Structured teardown: fail any still-open active request bodies, signal writer,
    # wait for all stream fibers + writer fiber, then close/abort r_half.
    core.tearing_down = True
    _ = core.teardown_stop.request_stop(io.worker())
    while len(core.active_streams) > 0:
        var sp = core.remove_active_at(len(core.active_streams) - 1)
        sp[].body_slot.aborted = True
        sp[].push_body_event(
            BodyEvent.err(
                HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED, "HTTP/2 connection closed"
                )
            )
        )
        sp[].reader_open = False
        H2BodySlot.release(
            Pointer(to=sp[].body_slot).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
        )

    core.queue.mark_closed()
    _ = grp^.wait_all(io)

    # RFC 9113 §6.8 / RFC 9112 §9.6 graceful half-close linger:
    # After the writer fiber flushes final DATA/GOAWAY and calls shutdown_write
    # (FIN + TLS close_notify), absorb any in-flight client WINDOW_UPDATE /
    # close_notify frames until peer EOF (bounded by 50ms / 16 KiB) so closing
    # r_half does not trigger TCP RST / EPIPE while the peer drains the tail.
    if (
        not read_abort
        and not hit_eof
        and not core.queue.write_failed
        and not r_half.is_poisoned()
        and not r_half.is_read_eof()
    ):
        var linger_dl = Deadline.after(io, Duration.ms(50))
        var linger_rem_bytes = 16384
        while linger_rem_bytes > 0:
            var rem_ns = linger_dl.remaining_ns(io)
            if rem_ns == 0:
                break
            slab.clear()
            slab.prepare_read()
            try:
                var ln = r_half.read_with(
                    io,
                    slab.writable_span(),
                    Optional(Duration.ns(rem_ns)),
                    StopToken(),
                )
                if ln <= 0:
                    break
                linger_rem_bytes -= ln
            except:
                break

    if read_abort or r_half.is_poisoned():
        r_half^.abort(io)
    else:
        try:
            r_half^.close(io)
        except:
            pass
    _ = core^
