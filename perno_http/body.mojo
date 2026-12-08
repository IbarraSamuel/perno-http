"""HTTP payload `Body` (`Empty | Static | Full | Stream`), `BodyStream`, `BodyEvent`, and `LinearBody`."""

from std.collections import Span
from std.memory import (
    Allocation,
    ImmPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)

from perno.bytes import Bytes, BytesMut
from perno.core.error import IoError
from perno.io.tcp import TcpStream
from perno.io.traits import Io
from perno.sync.primitives import LocalBoundedChannel
from perno_tls.maybe_tls import MaybeTlsStream
from perno_http._compat import forget_deinit
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderMap
from perno_http.slab import ConnReadSlab


# ===-----------------------------------------------------------------------===#
# BodyEvent
# ===-----------------------------------------------------------------------===#


comptime _EVENT_DATA: UInt8 = 0
comptime _EVENT_TRAILERS: UInt8 = 1
comptime _EVENT_END: UInt8 = 2
comptime _EVENT_ERR: UInt8 = 3


struct BodyEvent(Deinitable, Movable):
    """Stream chunk, optional trailing headers, end-of-stream, or terminal error.
    """

    var _kind: UInt8
    var _data: Bytes
    var _trailers: Optional[MutPointer[HeaderMap, MutUntrackedOrigin]]
    var _err: Optional[HttpError]

    @inline(.always)
    def __init__(out self):
        self._kind = _EVENT_END
        self._data = Bytes()
        self._trailers = None
        self._err = None

    @doc_hidden
    def __init__(
        out self,
        *,
        _kind: UInt8,
        var _data: Bytes,
        _trailers: Optional[MutPointer[HeaderMap, MutUntrackedOrigin]],
        var _err: Optional[HttpError],
    ):
        self._kind = _kind
        self._data = _data^
        self._trailers = _trailers
        self._err = _err^

    def __init__(out self, *, deinit move: Self):
        self._kind = move._kind
        self._data = move._data^
        self._trailers = move._trailers
        self._err = move._err^

    def __deinit__(deinit self):
        if case .some(tp) = self._trailers:
            _ = tp.unsafe_take_pointee()
            dealloc(
                Allocation[HeaderMap](
                    unsafe_owned_ptr=tp,
                    layout=Layout[HeaderMap].single(),
                )
            )

    @staticmethod
    @inline(.always)
    def data(var b: Bytes) -> Self:
        return Self(
            _kind=_EVENT_DATA,
            _data=b^,
            _trailers=None,
            _err=None,
        )

    @staticmethod
    def trailers(var h: HeaderMap) -> Self:
        var a = alloc(Layout[HeaderMap].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(h^)
        return Self(
            _kind=_EVENT_TRAILERS,
            _data=Bytes(),
            _trailers=Optional(ptr),
            _err=None,
        )

    @staticmethod
    @inline(.always)
    def end() -> Self:
        return Self()

    @staticmethod
    @inline(.always)
    def err(var e: HttpError) -> Self:
        return Self(
            _kind=_EVENT_ERR,
            _data=Bytes(),
            _trailers=None,
            _err=Optional(e^),
        )

    @inline(.always)
    def is_data(self) -> Bool:
        return self._kind == _EVENT_DATA

    @inline(.always)
    def is_trailers(self) -> Bool:
        return self._kind == _EVENT_TRAILERS

    @inline(.always)
    def is_end(self) -> Bool:
        return self._kind == _EVENT_END

    @inline(.always)
    def is_err(self) -> Bool:
        return self._kind == _EVENT_ERR

    @inline(.always)
    def take_data(mut self) -> Bytes:
        var out = self._data.copy()
        self._data = Bytes()
        return out^

    def take_trailers(mut self) -> HeaderMap:
        if self._trailers:
            var tp = self._trailers.unsafe_take()
            var h = tp.unsafe_take_pointee()
            dealloc(
                Allocation[HeaderMap](
                    unsafe_owned_ptr=tp,
                    layout=Layout[HeaderMap].single(),
                )
            )
            return h^
        return HeaderMap()

    def take_err(mut self) -> HttpError:
        if case .some(ref e) = self._err:
            var out = e.copy()
            self._err = None
            return out^
        return HttpError.simple(HttpErrorCode.INTERNAL_ERROR)


# ===-----------------------------------------------------------------------===#
# Mode A: H2BodySlot (Shard-Local Channel Slot for HTTP/2 Streams)
# ===-----------------------------------------------------------------------===#


comptime H2ConsumeFn = def(
    MutOpaquePointer[MutUntrackedOrigin], Int
) thin -> None
comptime H2AbortFn = def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None


struct H2BodySlot(Deinitable, not Movable):
    """Preallocated or boxed shard-local stream slot backing Mode A (`H2Stream`).
    """

    var channel: LocalBoundedChannel[BodyEvent]
    var refcount: Int
    var aborted: Bool
    var eof: Bool
    var ctx: MutOpaquePointer[MutUntrackedOrigin]
    var on_consume_fn: Optional[H2ConsumeFn]
    var on_abort_fn: Optional[H2AbortFn]
    var free_slot_fn: Optional[H2AbortFn]

    def __init__(
        out self,
        capacity: Int = 16,
        ctx: MutOpaquePointer[MutUntrackedOrigin] = MutOpaquePointer[
            MutUntrackedOrigin
        ].unsafe_dangling(),
        on_consume_fn: Optional[H2ConsumeFn] = None,
        on_abort_fn: Optional[H2AbortFn] = None,
        free_slot_fn: Optional[H2AbortFn] = None,
    ):
        self.channel = LocalBoundedChannel[BodyEvent](capacity)
        self.refcount = 1
        self.aborted = False
        self.eof = False
        self.ctx = ctx
        self.on_consume_fn = on_consume_fn
        self.on_abort_fn = on_abort_fn
        self.free_slot_fn = free_slot_fn

    @staticmethod
    def allocate(
        capacity: Int = 16,
        ctx: MutOpaquePointer[MutUntrackedOrigin] = MutOpaquePointer[
            MutUntrackedOrigin
        ].unsafe_dangling(),
        on_consume_fn: Optional[H2ConsumeFn] = None,
        on_abort_fn: Optional[H2AbortFn] = None,
    ) -> MutPointer[H2BodySlot, MutUntrackedOrigin]:
        var a = alloc(Layout[H2BodySlot].single())
        var ptr = a^.unsafe_leak()

        def _init_slot() {
            capacity, ctx, on_consume_fn, on_abort_fn
        } -> H2BodySlot:
            return H2BodySlot(
                capacity=capacity,
                ctx=ctx,
                on_consume_fn=on_consume_fn,
                on_abort_fn=on_abort_fn,
                free_slot_fn=None,
            )

        ptr.unsafe_write(init_with=_init_slot)
        return ptr

    @staticmethod
    @inline(.always)
    def retain(slot: MutPointer[H2BodySlot, MutUntrackedOrigin]):
        slot[].refcount += 1

    @staticmethod
    def release(slot: MutPointer[H2BodySlot, MutUntrackedOrigin]):
        slot[].refcount -= 1
        if slot[].refcount <= 0:
            if case .some(free_fn) = slot[].free_slot_fn:
                free_fn(slot.unsafe_bitcast[NoneType]())
            else:
                slot.unsafe_deinit_pointee()
                dealloc(
                    Allocation[H2BodySlot](
                        unsafe_owned_ptr=slot,
                        layout=Layout[H2BodySlot].single(),
                    )
                )


# ===-----------------------------------------------------------------------===#
# Mode B / C Callbacks (Sans-I/O H1 Body Stepper)
# ===-----------------------------------------------------------------------===#

comptime H1BodyStepReturn = Int32
comptime H1_STEP_EVENT: Int32 = 0
comptime H1_STEP_NEED_MORE: Int32 = 1
comptime H1_STEP_EOF: Int32 = 2

comptime H1BodyStepFn = def(
    MutOpaquePointer[MutUntrackedOrigin],
    MutPointer[ConnReadSlab, MutUntrackedOrigin],
    Bool,
    mut Optional[BodyEvent],
) thin -> Int32
comptime H1ServerAbortFn = def(
    MutOpaquePointer[MutUntrackedOrigin]
) thin -> None
comptime H1ClientEofFn = def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None
comptime H1ClientDropFn = def(
    MutOpaquePointer[MutUntrackedOrigin], Bool
) thin -> None


# ===-----------------------------------------------------------------------===#
# BodyStream (3 Non-Deadlocking Backends)
# ===-----------------------------------------------------------------------===#

comptime _STREAM_MODE_H2: UInt8 = 0
comptime _STREAM_MODE_H1_SERVER: UInt8 = 1
comptime _STREAM_MODE_H1_CLIENT: UInt8 = 2
comptime _STREAM_MODE_INMEM: UInt8 = 3


struct _InMemBodyState(Deinitable, Movable):
    var chunks: List[Bytes]
    var idx: Int
    var trailers: Optional[HeaderMap]
    var sent_trailers: Bool

    def __init__(
        out self,
        var chunks: List[Bytes],
        var trailers: Optional[HeaderMap] = None,
    ):
        self.chunks = chunks^
        self.idx = 0
        self.trailers = trailers^
        self.sent_trailers = False


struct BodyStream(not Copyable, Deinitable, Movable):
    """Pull-based async HTTP body stream (`H2Stream`, `H1ServerStream`, or `H1ClientStream`).
    """

    var _mode: UInt8
    var _eof: Bool
    var _aborted: Bool
    var _detached: Bool
    var _trailers: Optional[HeaderMap]

    # Mode A (H2)
    var _h2_slot: Optional[MutPointer[H2BodySlot, MutUntrackedOrigin]]

    # Mode B & C (H1 Server / H1 Client)
    var _h1_stream: Optional[
        MutPointer[MaybeTlsStream[TcpStream], MutUntrackedOrigin]
    ]
    var _h1_slab: Optional[MutPointer[ConnReadSlab, MutUntrackedOrigin]]
    var _h1_state: MutOpaquePointer[MutUntrackedOrigin]
    var _h1_step_fn: Optional[H1BodyStepFn]
    var _h1_server_abort_fn: Optional[H1ServerAbortFn]
    var _h1_client_eof_fn: Optional[H1ClientEofFn]
    var _h1_client_drop_fn: Optional[H1ClientDropFn]

    @doc_hidden
    def __init__(
        out self,
        *,
        _mode: UInt8,
        _h2_slot: Optional[MutPointer[H2BodySlot, MutUntrackedOrigin]],
        _h1_stream: Optional[
            MutPointer[MaybeTlsStream[TcpStream], MutUntrackedOrigin]
        ],
        _h1_slab: Optional[MutPointer[ConnReadSlab, MutUntrackedOrigin]],
        _h1_state: MutOpaquePointer[MutUntrackedOrigin],
        _h1_step_fn: Optional[H1BodyStepFn],
        _h1_server_abort_fn: Optional[H1ServerAbortFn],
        _h1_client_eof_fn: Optional[H1ClientEofFn],
        _h1_client_drop_fn: Optional[H1ClientDropFn],
    ):
        self._mode = _mode
        self._eof = False
        self._aborted = False
        self._detached = False
        self._trailers = None
        self._h2_slot = _h2_slot
        self._h1_stream = _h1_stream
        self._h1_slab = _h1_slab
        self._h1_state = _h1_state
        self._h1_step_fn = _h1_step_fn
        self._h1_server_abort_fn = _h1_server_abort_fn
        self._h1_client_eof_fn = _h1_client_eof_fn
        self._h1_client_drop_fn = _h1_client_drop_fn

    def __init__(out self, *, deinit move: Self):
        self._mode = move._mode
        self._eof = move._eof
        self._aborted = move._aborted
        self._detached = move._detached
        self._trailers = move._trailers^
        self._h2_slot = move._h2_slot
        self._h1_stream = move._h1_stream
        self._h1_slab = move._h1_slab
        self._h1_state = move._h1_state
        self._h1_step_fn = move._h1_step_fn
        self._h1_server_abort_fn = move._h1_server_abort_fn
        self._h1_client_eof_fn = move._h1_client_eof_fn
        self._h1_client_drop_fn = move._h1_client_drop_fn

    def __deinit__(deinit self):
        if self._detached:
            return
        if self._mode == _STREAM_MODE_H2:
            if case .some(slot) = self._h2_slot:
                if not self._eof and not self._aborted and not slot[].aborted:
                    slot[].aborted = True
                    if case .some(abort_fn) = slot[].on_abort_fn:
                        abort_fn(slot[].ctx)
                H2BodySlot.release(slot)
        elif self._mode == _STREAM_MODE_H1_SERVER:
            if not self._eof and not self._aborted:
                if case .some(abort_fn) = self._h1_server_abort_fn:
                    abort_fn(self._h1_state)
        elif self._mode == _STREAM_MODE_H1_CLIENT:
            if case .some(drop_fn) = self._h1_client_drop_fn:
                drop_fn(self._h1_state, self._eof)
        elif self._mode == _STREAM_MODE_INMEM:
            var st = self._h1_state.unsafe_bitcast[_InMemBodyState]()
            _ = st.unsafe_take_pointee()
            dealloc(
                Allocation[_InMemBodyState](
                    unsafe_owned_ptr=st,
                    layout=Layout[_InMemBodyState].single(),
                )
            )

    @staticmethod
    def from_h2_slot(
        slot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        retain: Bool = True,
    ) -> Self:
        if retain:
            H2BodySlot.retain(slot)
        return Self(
            _mode=_STREAM_MODE_H2,
            _h2_slot=Optional(slot),
            _h1_stream=None,
            _h1_slab=None,
            _h1_state=MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling(),
            _h1_step_fn=None,
            _h1_server_abort_fn=None,
            _h1_client_eof_fn=None,
            _h1_client_drop_fn=None,
        )

    @staticmethod
    def from_h1_server(
        stream_ptr: MutPointer[MaybeTlsStream[TcpStream], MutUntrackedOrigin],
        slab_ptr: MutPointer[ConnReadSlab, MutUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUntrackedOrigin],
        step_fn: H1BodyStepFn,
        abort_fn: Optional[H1ServerAbortFn] = None,
    ) -> Self:
        return Self(
            _mode=_STREAM_MODE_H1_SERVER,
            _h2_slot=None,
            _h1_stream=Optional(stream_ptr),
            _h1_slab=Optional(slab_ptr),
            _h1_state=state_ptr,
            _h1_step_fn=Optional(step_fn),
            _h1_server_abort_fn=abort_fn,
            _h1_client_eof_fn=None,
            _h1_client_drop_fn=None,
        )

    @staticmethod
    def from_h1_client(
        stream_ptr: MutPointer[MaybeTlsStream[TcpStream], MutUntrackedOrigin],
        slab_ptr: MutPointer[ConnReadSlab, MutUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUntrackedOrigin],
        step_fn: H1BodyStepFn,
        on_eof_fn: Optional[H1ClientEofFn],
        on_drop_fn: H1ClientDropFn,
    ) -> Self:
        return Self(
            _mode=_STREAM_MODE_H1_CLIENT,
            _h2_slot=None,
            _h1_stream=Optional(stream_ptr),
            _h1_slab=Optional(slab_ptr),
            _h1_state=state_ptr,
            _h1_step_fn=Optional(step_fn),
            _h1_server_abort_fn=None,
            _h1_client_eof_fn=on_eof_fn,
            _h1_client_drop_fn=Optional(on_drop_fn),
        )

    @staticmethod
    def from_chunks(
        var chunks: List[Bytes],
        var trailers: Optional[HeaderMap] = None,
    ) -> Self:
        """Creates an in-memory `BodyStream` from prebuilt chunks and optional trailers.
        """
        var a = alloc(Layout[_InMemBodyState].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(_InMemBodyState(chunks^, trailers^))
        return Self(
            _mode=_STREAM_MODE_INMEM,
            _h2_slot=None,
            _h1_stream=None,
            _h1_slab=None,
            _h1_state=ptr.unsafe_bitcast[NoneType](),
            _h1_step_fn=None,
            _h1_server_abort_fn=None,
            _h1_client_eof_fn=None,
            _h1_client_drop_fn=None,
        )

    @inline(.always)
    def is_eof(self) -> Bool:
        return self._eof

    @inline(.always)
    def is_aborted(self) -> Bool:
        return self._aborted

    @inline(.always)
    def trailers(
        ref self,
    ) -> Optional[ImmPointer[HeaderMap, ImmOrigin(origin_of(self))]]:
        if case .some(ref tr) = self._trailers:
            return Optional(
                Pointer(to=tr)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
            )
        return None

    @inline(.always)
    def take_trailers(mut self) -> Optional[HeaderMap]:
        if self._trailers:
            return Optional(self._trailers.unsafe_take())
        return None

    def abort(mut self):
        """Marks the stream aborted and triggers backend cancellation (`RST_STREAM` / abort).
        """
        if self._aborted or self._eof:
            return
        self._aborted = True
        if self._mode == _STREAM_MODE_H2:
            if case .some(slot) = self._h2_slot:
                if not slot[].aborted:
                    slot[].aborted = True
                    if case .some(abort_fn) = slot[].on_abort_fn:
                        abort_fn(slot[].ctx)
        elif self._mode == _STREAM_MODE_H1_SERVER:
            if case .some(abort_fn) = self._h1_server_abort_fn:
                abort_fn(self._h1_state)

    def _merge_trailers(mut self, var incoming: HeaderMap):
        if self._trailers:
            ref existing = self._trailers.value()
            var existing_ptr = Pointer(to=existing).unsafe_mut_cast[True]()
            for i in range(len(incoming)):
                var entry = incoming.entry_at(i)
                existing_ptr[].append_validated(
                    entry.id, entry.name.copy(), entry.value.copy()
                )
        else:
            self._trailers = Optional(incoming^)

    def _finish_client_eof(mut self):
        self._eof = True
        if self._mode == _STREAM_MODE_H1_CLIENT:
            if case .some(eof_fn) = self._h1_client_eof_fn:
                eof_fn(self._h1_state)
                self._h1_client_eof_fn = None

    def next_chunk[
        I: Io
    ](mut self, mut io: I) raises HttpError -> Optional[Bytes]:
        """Reads the next non-empty data chunk, capturing trailers before returning `None` on EOF.
        """
        if self._eof or self._aborted:
            return None

        if self._mode == _STREAM_MODE_INMEM:
            var st = self._h1_state.unsafe_bitcast[_InMemBodyState]()
            while st[].idx < len(st[].chunks):
                var c = st[].chunks[st[].idx].copy()
                st[].chunks[st[].idx] = Bytes()
                st[].idx += 1
                if len(c) > 0:
                    return Optional(c^)
            if not st[].sent_trailers:
                st[].sent_trailers = True
                if st[].trailers:
                    self._trailers = Optional(st[].trailers.unsafe_take())
            self._eof = True
            return None

        if self._mode == _STREAM_MODE_H2:
            if not self._h2_slot:
                self._eof = True
                return None
            var slot = self._h2_slot.value()
            while True:
                var ev: BodyEvent
                try:
                    ev = io.async_op(slot[].channel.recv())
                except err:
                    self._eof = True
                    if err == IoError.EOF:
                        return None
                    raise HttpError.from_io_error(err, "h2 body recv failed")
                if ev.is_data():
                    var data = ev.take_data()
                    var dlen = len(data)
                    if dlen > 0:
                        if case .some(consume_fn) = slot[].on_consume_fn:
                            consume_fn(slot[].ctx, dlen)
                        return Optional(data^)
                    continue
                if ev.is_trailers():
                    self._merge_trailers(ev.take_trailers())
                    continue
                if ev.is_end():
                    self._eof = True
                    slot[].eof = True
                    return None
                if ev.is_err():
                    self._eof = True
                    raise ev.take_err()

        # Mode B (H1ServerStream) or Mode C (H1ClientStream)
        if not self._h1_stream:
            self._eof = True
            return None
        var stream_ptr = self._h1_stream.value()
        if not self._h1_slab:
            self._eof = True
            return None
        var slab_ptr = self._h1_slab.value()
        if not self._h1_step_fn:
            self._eof = True
            return None
        var step_fn = self._h1_step_fn.value()

        var hit_eof = False
        while True:
            var ev_opt: Optional[BodyEvent] = None
            var rc = step_fn(
                self._h1_state,
                slab_ptr,
                hit_eof,
                ev_opt,
            )
            if rc == H1_STEP_EVENT:
                if ev_opt:
                    var ev = ev_opt.unsafe_take()
                    if ev.is_data():
                        var data = ev.take_data()
                        if len(data) > 0:
                            return Optional(data^)
                        continue
                    if ev.is_trailers():
                        self._merge_trailers(ev.take_trailers())
                        continue
                    if ev.is_end():
                        self._finish_client_eof()
                        return None
                    if ev.is_err():
                        self._eof = True
                        raise ev.take_err()
                continue
            if rc == H1_STEP_EOF:
                self._finish_client_eof()
                return None
            # H1_STEP_NEED_MORE
            if hit_eof:
                self._eof = True
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED,
                    "unexpected EOF while reading HTTP/1.1 body",
                )
            slab_ptr[].prepare_read()
            var n: Int
            try:
                n = stream_ptr[].read(io, slab_ptr[].writable_span())
            except err:
                self._eof = True
                raise HttpError.from_io_error(
                    err, "transport read error while reading body"
                )
            if n == 0:
                hit_eof = True
            else:
                slab_ptr[].commit_read(n)

    def collect_bytes[
        I: Io
    ](
        mut self, mut io: I, max_bytes: Int = 16 * 1024 * 1024
    ) raises HttpError -> Bytes:
        """Reads and concatenates all chunks up to `max_bytes`."""
        var first: Optional[Bytes] = None
        var bm = BytesMut()
        var total = 0
        while True:
            var chunk_opt = self.next_chunk(io)
            if not chunk_opt:
                break
            var chunk = chunk_opt.unsafe_take()
            var clen = len(chunk)
            if total + clen > max_bytes:
                self.abort()
                raise HttpError.simple(
                    HttpErrorCode.BODY_TOO_LARGE,
                    "body exceeds collect_bytes limit",
                )
            total += clen
            if not first and len(bm) == 0:
                first = Optional(chunk^)
            else:
                if case .some(f) = first:
                    bm.reserve(total)
                    bm.extend(f)
                    first = None
                bm.extend(chunk)
        if case .some(ref f) = first:
            return f.copy()
        if len(bm) == 0:
            return Bytes()
        return bm^.freeze()

    def drain[
        I: Io
    ](mut self, mut io: I, max_bytes: Int = 65536) raises HttpError -> Bool:
        """Boundedly drains remaining chunks up to `max_bytes`.

        Returns `True` if EOF was reached within `max_bytes`, or `False` if
        `max_bytes` was exceeded (calling `abort()`).
        """
        var drained = 0
        while not self._eof:
            var chunk_opt = self.next_chunk(io)
            if not chunk_opt:
                return True
            var chunk = chunk_opt.unsafe_take()
            drained += len(chunk)
            if drained > max_bytes:
                self.abort()
                return False
        return True


# ===-----------------------------------------------------------------------===#
# Body Union (`Empty | Static | Full(Bytes) | Stream(BodyStream)`)
# ===-----------------------------------------------------------------------===#

comptime _BODY_EMPTY: UInt8 = 0
comptime _BODY_STATIC: UInt8 = 1
comptime _BODY_FULL: UInt8 = 2
comptime _BODY_STREAM: UInt8 = 3


struct Body(Defaultable, Deinitable, Movable):
    """Zero-vtable HTTP body union (`Empty | Static | Full(Bytes) | Stream(BodyStream)`).
    """

    var _kind: UInt8
    var _bytes: Bytes
    var _stream: Optional[BodyStream]

    @inline(.always)
    def __init__(out self):
        self._kind = _BODY_EMPTY
        self._bytes = Bytes()
        self._stream = None

    @doc_hidden
    @inline(.always)
    def __init__(
        out self,
        *,
        _kind: UInt8,
        var _bytes: Bytes,
        var _stream: Optional[BodyStream],
    ):
        self._kind = _kind
        self._bytes = _bytes^
        self._stream = _stream^

    @staticmethod
    @inline(.always)
    def empty() -> Self:
        return Self()

    @staticmethod
    @inline(.always)
    def from_static(s: StaticString) -> Self:
        if s.byte_length() == 0:
            return Self()
        return Self(
            _kind=_BODY_STATIC, _bytes=Bytes.from_static(s), _stream=None
        )

    @staticmethod
    @inline(.always)
    def full(var b: Bytes) -> Self:
        if len(b) == 0:
            return Self()
        return Self(_kind=_BODY_FULL, _bytes=b^, _stream=None)

    @staticmethod
    @inline(.always)
    def full(s: StringSpan) -> Self:
        if s.byte_length() == 0:
            return Self()
        return Self(_kind=_BODY_FULL, _bytes=Bytes.copy_from(s), _stream=None)

    @staticmethod
    @inline(.always)
    def stream(var s: BodyStream) -> Self:
        return Self(_kind=_BODY_STREAM, _bytes=Bytes(), _stream=Optional(s^))

    @inline(.always)
    def is_empty(self) -> Bool:
        return self._kind == _BODY_EMPTY

    @inline(.always)
    def is_static(self) -> Bool:
        return self._kind == _BODY_STATIC

    @inline(.always)
    def is_full(self) -> Bool:
        return self._kind == _BODY_FULL

    @inline(.always)
    def is_stream(self) -> Bool:
        return self._kind == _BODY_STREAM

    @inline(.always)
    def is_replayable(self) -> Bool:
        return self._kind != _BODY_STREAM

    @inline(.always)
    def known_len(self) -> Optional[Int]:
        if self._kind == _BODY_EMPTY:
            return Optional(0)
        if self._kind == _BODY_STATIC or self._kind == _BODY_FULL:
            return Optional(len(self._bytes))
        return None

    def try_clone(self) -> Optional[Self]:
        """Clones replayable bodies (`Empty | Static | Full`) in O(1); returns `None` for `Stream`.
        """
        if self._kind == _BODY_STREAM:
            return None
        return Optional(
            Self(_kind=self._kind, _bytes=self._bytes.copy(), _stream=None)
        )

    @inline(.always)
    def as_bytes(self) -> Optional[Bytes]:
        if self._kind == _BODY_EMPTY:
            return Optional(Bytes())
        if self._kind == _BODY_STATIC or self._kind == _BODY_FULL:
            return Optional(self._bytes.copy())
        return None

    @inline(.always)
    def take_stream(mut self) -> Optional[BodyStream]:
        if self._kind != _BODY_STREAM:
            return None
        self._kind = _BODY_EMPTY
        return self._stream.unsafe_take()

    @inline(.always)
    def stream_mut(
        mut self,
    ) -> Optional[MutPointer[BodyStream, origin_of(self)]]:
        if self._stream:
            return Optional(
                Pointer(to=self._stream.value()).unsafe_origin_cast[
                    origin_of(self)
                ]()
            )
        return None

    def collect[
        I: Io
    ](
        deinit self, mut io: I, max_bytes: Int = 16 * 1024 * 1024
    ) raises HttpError -> Bytes:
        if self._kind == _BODY_EMPTY:
            return Bytes()
        if self._kind == _BODY_STATIC or self._kind == _BODY_FULL:
            if len(self._bytes) > max_bytes:
                raise HttpError.simple(
                    HttpErrorCode.BODY_TOO_LARGE,
                    "body exceeds collect limit",
                )
            return self._bytes^
        if self._stream:
            var s = self._stream.unsafe_take()
            return s.collect_bytes(io, max_bytes=max_bytes)
        return Bytes()

    def drain[
        I: Io
    ](deinit self, mut io: I, max_bytes: Int = 65536) raises HttpError -> Bool:
        if self._kind != _BODY_STREAM:
            return True
        if self._stream:
            var s = self._stream.unsafe_take()
            return s.drain(io, max_bytes=max_bytes)
        return True

    def abort(deinit self):
        if self._stream:
            var s = self._stream.unsafe_take()
            s.abort()

    @inline(.always)
    def into_linear(deinit self) -> LinearBody:
        """Wraps `self` in an opt-in linear guard (`not Deinitable`)."""
        return LinearBody(self^)


# ===-----------------------------------------------------------------------===#
# Opt-in LinearBody Guard
# ===-----------------------------------------------------------------------===#


struct LinearBody(
    not Deinitable else (
        "LinearBody must be consumed via .collect(io), .drain(io),"
        " .into_body(), or .abort()"
    ),
    Movable,
):
    """Opt-in linear (`not Deinitable`) body wrapper enforcing explicit consumption.
    """

    var _inner: Body

    @inline(.always)
    def __init__(out self, var inner: Body):
        self._inner = inner^

    @inline(.always)
    def into_body(deinit self) -> Body:
        return self._inner^

    def collect[
        I: Io
    ](
        deinit self, mut io: I, max_bytes: Int = 16 * 1024 * 1024
    ) raises HttpError -> Bytes:
        return self._inner^.collect(io, max_bytes=max_bytes)

    def drain[
        I: Io
    ](deinit self, mut io: I, max_bytes: Int = 65536) raises HttpError -> Bool:
        return self._inner^.drain(io, max_bytes=max_bytes)

    def abort(deinit self):
        self._inner^.abort()
