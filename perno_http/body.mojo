"""HTTP payload `Body` (`Empty | Static | Full | Stream`), `BodyStream`, `BodyEvent`, `BodyChannel`, and `LinearBody`."""

from std.collections import List, Span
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

from perno import Duration, IoError, StopSource, StopToken, TcpStream
from perno.bytes import Bytes, BytesMut
from perno.spi import (
    Deadline,
    Io,
    LocalBoundedChannel,
    StopCallbackNode,
    WithStopToken,
    WithTimeout,
    WorkerHandle,
)
from perno_tls import MaybeTlsStream
from perno_http._compat import forget_deinit
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderMap
from perno_http.slab import ConnReadSlab


# ===-----------------------------------------------------------------------===#
# Heap-Boxed HeaderMap Helpers (Keep Body & BodyStream Compact)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _box_header_map(
    var h: HeaderMap,
) -> MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]:
    var a = alloc(Layout[HeaderMap].single())
    var ptr = a^.unsafe_leak()
    ptr.unsafe_write(h^)
    return ptr


@inline(.always)
def _unbox_header_map(
    ptr: MutPointer[HeaderMap, MutUnsafeUntrackedOrigin],
) -> HeaderMap:
    var h = ptr.unsafe_take_pointee()
    dealloc(
        Allocation[HeaderMap](
            unsafe_owned_ptr=ptr,
            layout=Layout[HeaderMap].single(),
        )
    )
    return h^


@inline(.always)
def _free_boxed_header_map(
    ptr: MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]
):
    ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[HeaderMap](
            unsafe_owned_ptr=ptr,
            layout=Layout[HeaderMap].single(),
        )
    )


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
    var _trailers: Optional[MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]]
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
        _trailers: Optional[MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]],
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
            _free_boxed_header_map(tp)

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
        return Self(
            _kind=_EVENT_TRAILERS,
            _data=Bytes(),
            _trailers=Optional(_box_header_map(h^)),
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
        """Moves the data chunk out with zero atomic refcount overhead."""
        var ptr = Pointer(to=self._data)
        var out = ptr.unsafe_take_pointee()
        ptr.unsafe_write(Bytes())
        return out^

    @inline(.always)
    def into_data(deinit self) -> Bytes:
        """Consumes `self` and moves out the data chunk with zero refcount overhead.
        """
        return self._data^

    def take_trailers(mut self) -> HeaderMap:
        if self._trailers:
            var tp = self._trailers.unsafe_take()
            return _unbox_header_map(tp)
        return HeaderMap()

    def take_err(mut self) -> HttpError:
        if case .some(ref e) = self._err:
            var out = e.copy()
            self._err = None
            return out^
        return HttpError.simple(HttpErrorCode.INTERNAL_ERROR)


# ===-----------------------------------------------------------------------===#
# Mode A: H2BodySlot (Shard-Local Channel Slot for HTTP/2 & BodyChannel)
# ===-----------------------------------------------------------------------===#


comptime H2ConsumeFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin], Int
) thin -> None
comptime H2AbortFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> None


struct H2BodySlot(Deinitable, not Movable):
    """Preallocated or boxed shard-local stream slot backing Mode A (`H2Stream` / `BodyChannel`).
    """

    var channel: LocalBoundedChannel[BodyEvent]
    var refcount: Int
    var aborted: Bool
    var eof: Bool
    var ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var on_consume_fn: Optional[H2ConsumeFn]
    var on_abort_fn: Optional[H2AbortFn]
    var free_slot_fn: Optional[H2AbortFn]
    var terminal_err: Optional[HttpError]

    def __init__(
        out self,
        capacity: Int = 16,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin] = MutOpaquePointer[
            MutUnsafeUntrackedOrigin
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
        self.terminal_err = None

    @staticmethod
    def allocate(
        capacity: Int = 16,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin] = MutOpaquePointer[
            MutUnsafeUntrackedOrigin
        ].unsafe_dangling(),
        on_consume_fn: Optional[H2ConsumeFn] = None,
        on_abort_fn: Optional[H2AbortFn] = None,
    ) -> MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]:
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
    def retain(slot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]):
        slot[].refcount += 1

    @staticmethod
    def release(slot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]):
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
# Mode B / C Callbacks & Connection-Scoped H1 Server Body Lease
# ===-----------------------------------------------------------------------===#

comptime H1BodyStepReturn = Int32
comptime H1_STEP_EVENT: Int32 = 0
comptime H1_STEP_NEED_MORE: Int32 = 1
comptime H1_STEP_EOF: Int32 = 2

comptime H1BodyStepFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
    Bool,
    mut Optional[BodyEvent],
) thin -> Int32
comptime H1ServerAbortFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> None
comptime H1ClientEofFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> None
comptime H1ClientDropFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin], Bool
) thin -> None


struct H1ServerBodyLease(Deinitable, not Movable):
    """Shard-local refcounted generation lease protecting `BodyStream.from_h1_server`.

    Allocated once per HTTP/1.1 connection (`alloc_spy == 0` per request).
    Invalidated immediately when `svc.call()` returns so an escaped `BodyStream`
    moved into a background fiber can never dereference dead connection stack
    locals (`stream`, `slab`, `body_state`) — cleanly failing with
    `HttpErrorCode.CONNECTION_CLOSED` instead of UAF. Also carries deferred
    `Expect: 100-continue` state and connection default read timeout/`StopToken`.
    """

    var refcount: Int
    var active_gen: UInt64
    var live: Bool
    var pending_100_continue: Bool
    var io_errored: Bool
    var read_timeout: Optional[Duration]
    var stop_token: StopToken
    var stream_ptr: MutPointer[
        MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
    ]
    var slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin]
    var state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        stream_ptr: MutPointer[
            MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
        ],
        slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    ):
        self.refcount = 1
        self.active_gen = 0
        self.live = False
        self.pending_100_continue = False
        self.io_errored = False
        self.read_timeout = None
        self.stop_token = StopToken()
        self.stream_ptr = stream_ptr
        self.slab_ptr = slab_ptr
        self.state_ptr = state_ptr

    @staticmethod
    def allocate(
        stream_ptr: MutPointer[
            MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
        ],
        slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    ) -> MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]:
        var a = alloc(Layout[H1ServerBodyLease].single())
        var ptr = a^.unsafe_leak()

        def _init_lease() {
            stream_ptr, slab_ptr, state_ptr
        } -> H1ServerBodyLease:
            return H1ServerBodyLease(stream_ptr, slab_ptr, state_ptr)

        ptr.unsafe_write(init_with=_init_lease)
        return ptr

    @staticmethod
    @inline(.always)
    def retain(lease: MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]):
        lease[].refcount += 1

    @staticmethod
    def release(lease: MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]):
        lease[].refcount -= 1
        if lease[].refcount <= 0:
            lease.unsafe_deinit_pointee()
            dealloc(
                Allocation[H1ServerBodyLease](
                    unsafe_owned_ptr=lease,
                    layout=Layout[H1ServerBodyLease].single(),
                )
            )

    @inline(.always)
    def begin_request(
        mut self,
        pending_100_continue: Bool,
        read_timeout: Optional[Duration],
        stop_token: StopToken,
    ) -> UInt64:
        self.active_gen += 1
        self.live = True
        self.pending_100_continue = pending_100_continue
        self.io_errored = False
        self.read_timeout = read_timeout
        self.stop_token = stop_token.copy()
        return self.active_gen

    @inline(.always)
    def end_request(mut self):
        self.live = False
        self.active_gen += 1
        self.stop_token = StopToken()

    @inline(.always)
    def is_valid(self, gen: UInt64) -> Bool:
        return self.live and self.active_gen == gen


# ===-----------------------------------------------------------------------===#
# BodyStream (3 Non-Deadlocking Backends, Boxed Trailers)
# ===-----------------------------------------------------------------------===#

comptime _STREAM_MODE_H2: UInt8 = 0
comptime _STREAM_MODE_H1_SERVER: UInt8 = 1
comptime _STREAM_MODE_H1_CLIENT: UInt8 = 2
comptime _STREAM_MODE_INMEM: UInt8 = 3

comptime TRY_CHUNK_DATA: UInt8 = 0
comptime TRY_CHUNK_EOF: UInt8 = 1
comptime TRY_CHUNK_WOULD_BLOCK: UInt8 = 2

comptime _CONTINUE_100_BYTES: StaticString = "HTTP/1.1 100 Continue\r\n\r\n"


struct _InMemBodyState(Deinitable, Movable):
    var chunks: List[Bytes]
    var idx: Int
    var trailers: Optional[MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]]
    var sent_trailers: Bool

    def __init__(
        out self,
        var chunks: List[Bytes],
        var trailers: Optional[HeaderMap] = None,
    ):
        self.chunks = chunks^
        self.idx = 0
        if trailers:
            self.trailers = Optional(_box_header_map(trailers.unsafe_take()))
        else:
            self.trailers = None
        self.sent_trailers = False

    def __init__(out self, *, deinit move: Self):
        self.chunks = move.chunks^
        self.idx = move.idx
        self.trailers = move.trailers
        self.sent_trailers = move.sent_trailers

    def __deinit__(deinit self):
        if case .some(tp) = self.trailers:
            _free_boxed_header_map(tp)


struct BodyStream(not Copyable, Deinitable, Movable):
    """Pull-based async HTTP body stream (`H2Stream`/`BodyChannel`, `H1ServerStream`, or `H1ClientStream`).
    """

    var _mode: UInt8
    var _eof: Bool
    var _aborted: Bool
    var _detached: Bool
    var _trailers: Optional[MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]]

    # Mode A (H2 / BodyChannel)
    var _h2_slot: Optional[MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]]

    # Mode B & C (H1 Server / H1 Client)
    var _h1_lease: Optional[
        MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]
    ]
    var _h1_lease_gen: UInt64
    var _h1_stream: Optional[
        MutPointer[MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin]
    ]
    var _h1_slab: Optional[MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin]]
    var _h1_state: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var _h1_step_fn: Optional[H1BodyStepFn]
    var _h1_server_abort_fn: Optional[H1ServerAbortFn]
    var _h1_client_eof_fn: Optional[H1ClientEofFn]
    var _h1_client_drop_fn: Optional[H1ClientDropFn]

    @doc_hidden
    def __init__(
        out self,
        *,
        _mode: UInt8,
        _h2_slot: Optional[MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin]],
        _h1_lease: Optional[
            MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]
        ] = None,
        _h1_lease_gen: UInt64 = 0,
        _h1_stream: Optional[
            MutPointer[MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin]
        ] = None,
        _h1_slab: Optional[
            MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin]
        ] = None,
        _h1_state: MutOpaquePointer[
            MutUnsafeUntrackedOrigin
        ] = MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling(),
        _h1_step_fn: Optional[H1BodyStepFn] = None,
        _h1_server_abort_fn: Optional[H1ServerAbortFn] = None,
        _h1_client_eof_fn: Optional[H1ClientEofFn] = None,
        _h1_client_drop_fn: Optional[H1ClientDropFn] = None,
    ):
        self._mode = _mode
        self._eof = False
        self._aborted = False
        self._detached = False
        self._trailers = None
        self._h2_slot = _h2_slot
        self._h1_lease = _h1_lease
        self._h1_lease_gen = _h1_lease_gen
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
        self._trailers = move._trailers
        self._h2_slot = move._h2_slot
        self._h1_lease = move._h1_lease
        self._h1_lease_gen = move._h1_lease_gen
        self._h1_stream = move._h1_stream
        self._h1_slab = move._h1_slab
        self._h1_state = move._h1_state
        self._h1_step_fn = move._h1_step_fn
        self._h1_server_abort_fn = move._h1_server_abort_fn
        self._h1_client_eof_fn = move._h1_client_eof_fn
        self._h1_client_drop_fn = move._h1_client_drop_fn

    def __deinit__(deinit self):
        if case .some(tp) = self._trailers:
            _free_boxed_header_map(tp)
        if self._detached:
            if case .some(lease) = self._h1_lease:
                H1ServerBodyLease.release(lease)
            return
        if self._mode == _STREAM_MODE_H2:
            if case .some(slot) = self._h2_slot:
                if not self._eof and not self._aborted and not slot[].aborted:
                    slot[].aborted = True
                    if case .some(abort_fn) = slot[].on_abort_fn:
                        abort_fn(slot[].ctx)
                H2BodySlot.release(slot)
        elif self._mode == _STREAM_MODE_H1_SERVER:
            if case .some(lease) = self._h1_lease:
                if (
                    not self._eof
                    and not self._aborted
                    and lease[].is_valid(self._h1_lease_gen)
                ):
                    if case .some(abort_fn) = self._h1_server_abort_fn:
                        abort_fn(lease[].state_ptr)
                H1ServerBodyLease.release(lease)
            elif not self._eof and not self._aborted:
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
        slot: MutPointer[H2BodySlot, MutUnsafeUntrackedOrigin],
        retain: Bool = True,
    ) -> Self:
        if retain:
            H2BodySlot.retain(slot)
        return Self(
            _mode=_STREAM_MODE_H2,
            _h2_slot=Optional(slot),
        )

    @staticmethod
    def from_h1_server(
        stream_ptr: MutPointer[
            MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
        ],
        slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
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
        )

    @staticmethod
    def from_h1_server_leased(
        lease: MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin],
        gen: UInt64,
        step_fn: H1BodyStepFn,
        abort_fn: Optional[H1ServerAbortFn] = None,
    ) -> Self:
        """Creates a generation-guarded H1 server `BodyStream` safe against escaping handler scope.
        """
        H1ServerBodyLease.retain(lease)
        return Self(
            _mode=_STREAM_MODE_H1_SERVER,
            _h2_slot=None,
            _h1_lease=Optional(lease),
            _h1_lease_gen=gen,
            _h1_step_fn=Optional(step_fn),
            _h1_server_abort_fn=abort_fn,
        )

    @staticmethod
    def from_h1_client(
        stream_ptr: MutPointer[
            MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
        ],
        slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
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
            _h1_state=ptr.unsafe_bitcast[NoneType](),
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
        if case .some(tp) = self._trailers:
            return Optional(
                tp.unsafe_mut_cast[False]().unsafe_origin_cast[
                    ImmOrigin(origin_of(self))
                ]()
            )
        return None

    @inline(.always)
    def take_trailers(mut self) -> Optional[HeaderMap]:
        if self._trailers:
            var tp = self._trailers.unsafe_take()
            return Optional(_unbox_header_map(tp))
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
            if case .some(lease) = self._h1_lease:
                if lease[].is_valid(self._h1_lease_gen):
                    if case .some(abort_fn) = self._h1_server_abort_fn:
                        abort_fn(lease[].state_ptr)
            elif case .some(abort_fn) = self._h1_server_abort_fn:
                abort_fn(self._h1_state)

    def _merge_trailers(mut self, var incoming: HeaderMap):
        if case .some(tp) = self._trailers:
            for i in range(len(incoming)):
                var entry = incoming.entry_at(i)
                tp[].append_validated(
                    entry.id, entry.name.copy(), entry.value.copy()
                )
        else:
            self._trailers = Optional(_box_header_map(incoming^))

    def _merge_boxed_trailers(
        mut self, ptr: MutPointer[HeaderMap, MutUnsafeUntrackedOrigin]
    ):
        if self._trailers:
            self._merge_trailers(_unbox_header_map(ptr))
        else:
            self._trailers = Optional(ptr)

    def _finish_client_eof(mut self):
        self._eof = True
        if self._mode == _STREAM_MODE_H1_CLIENT:
            if case .some(eof_fn) = self._h1_client_eof_fn:
                eof_fn(self._h1_state)
                self._h1_client_eof_fn = None

    def try_next_chunk(
        mut self,
    ) raises HttpError -> Tuple[UInt8, Optional[Bytes]]:
        """Non-blocking chunk poll for outbound write coalescing (zero latency on interactive streams).

        Returns:
          - `(TRY_CHUNK_DATA, Some(chunk))` when an already-buffered chunk is immediately ready.
          - `(TRY_CHUNK_EOF, None)` when EOF is reached (after capturing any trailers).
          - `(TRY_CHUNK_WOULD_BLOCK, None)` when blocking I/O / wait is needed via `next_chunk(io)`.
        """
        if self._eof or self._aborted:
            return (TRY_CHUNK_EOF, None)

        if self._mode == _STREAM_MODE_INMEM:
            var st = self._h1_state.unsafe_bitcast[_InMemBodyState]()
            while st[].idx < len(st[].chunks):
                var c_ptr = Pointer(to=st[].chunks[st[].idx])
                var c = c_ptr.unsafe_take_pointee()
                c_ptr.unsafe_write(Bytes())
                st[].idx += 1
                if len(c) > 0:
                    return (TRY_CHUNK_DATA, Optional(c^))
            if not st[].sent_trailers:
                st[].sent_trailers = True
                if st[].trailers:
                    self._merge_boxed_trailers(st[].trailers.unsafe_take())
            self._eof = True
            return (TRY_CHUNK_EOF, None)

        if self._mode == _STREAM_MODE_H2:
            if not self._h2_slot:
                self._eof = True
                return (TRY_CHUNK_EOF, None)
            var slot = self._h2_slot.value()
            while True:
                var ev_opt = slot[].channel.try_recv()
                if not ev_opt:
                    if slot[].channel.is_closed():
                        self._eof = True
                        if case .some(ref terr) = slot[].terminal_err:
                            raise terr.copy()
                        return (TRY_CHUNK_EOF, None)
                    return (TRY_CHUNK_WOULD_BLOCK, None)
                var ev = ev_opt.unsafe_take()
                if ev.is_data():
                    var data = ev.take_data()
                    var dlen = len(data)
                    if dlen > 0:
                        if case .some(consume_fn) = slot[].on_consume_fn:
                            consume_fn(slot[].ctx, dlen)
                        return (TRY_CHUNK_DATA, Optional(data^))
                    continue
                if ev.is_trailers():
                    self._merge_trailers(ev.take_trailers())
                    continue
                if ev.is_end():
                    self._eof = True
                    slot[].eof = True
                    return (TRY_CHUNK_EOF, None)
                if ev.is_err():
                    self._eof = True
                    raise ev.take_err()

        return (TRY_CHUNK_WOULD_BLOCK, None)

    def next_chunk[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        abort_on_timeout: Bool = True,
    ) raises HttpError -> Optional[Bytes]:
        """Reads the next non-empty data chunk, capturing trailers before returning `None` on EOF.

        Honors optional per-read `timeout` and `stop_token` across both H1 and
        H2/`BodyChannel` backends. When `abort_on_timeout=False`, a read timeout
        or per-call `stop_token` raises `HttpErrorCode.TIMEOUT`/`STOPPED` without
        aborting the underlying stream (required by long-lived `H2StreamIo`
        heartbeat reads). For HTTP/1.1 requests carrying `Expect: 100-continue`,
        lazily emits `HTTP/1.1 100 Continue` on first body read.
        """
        if self._eof or self._aborted:
            return None
        if stop_token.stop_requested():
            if abort_on_timeout:
                self.abort()
            raise HttpError.simple(
                HttpErrorCode.STOPPED, "body stream read stopped"
            )

        if self._mode == _STREAM_MODE_INMEM:
            var st = self._h1_state.unsafe_bitcast[_InMemBodyState]()
            while st[].idx < len(st[].chunks):
                var c_ptr = Pointer(to=st[].chunks[st[].idx])
                var c = c_ptr.unsafe_take_pointee()
                c_ptr.unsafe_write(Bytes())
                st[].idx += 1
                if len(c) > 0:
                    return Optional(c^)
            if not st[].sent_trailers:
                st[].sent_trailers = True
                if st[].trailers:
                    self._merge_boxed_trailers(st[].trailers.unsafe_take())
            self._eof = True
            return None

        if self._mode == _STREAM_MODE_H2:
            if not self._h2_slot:
                self._eof = True
                return None
            var slot = self._h2_slot.value()
            var has_dl = Bool(timeout)
            var dl = Deadline.NEVER
            if case .some(t) = timeout:
                dl = Deadline.after(io, t)
            while True:
                var rem_ns: UInt64 = 0
                if has_dl:
                    rem_ns = dl.remaining_ns(io)
                    if rem_ns == 0:
                        if abort_on_timeout:
                            self.abort()
                        raise HttpError.simple(
                            HttpErrorCode.TIMEOUT,
                            "body stream read timed out",
                        )
                var ev: BodyEvent
                try:
                    if has_dl:
                        if stop_token.stop_possible():
                            ev = io.async_op(
                                WithStopToken(
                                    WithTimeout(slot[].channel.recv(), rem_ns),
                                    stop_token,
                                )
                            )
                        else:
                            ev = io.async_op(
                                WithTimeout(slot[].channel.recv(), rem_ns)
                            )
                    elif stop_token.stop_possible():
                        ev = io.async_op(
                            WithStopToken(slot[].channel.recv(), stop_token)
                        )
                    else:
                        ev = io.async_op(slot[].channel.recv())
                except err:
                    if err == IoError.EOF:
                        self._eof = True
                        if case .some(ref terr) = slot[].terminal_err:
                            raise terr.copy()
                        return None
                    if not abort_on_timeout and (
                        err == IoError.TIMED_OUT or err == IoError.STOPPED
                    ):
                        raise HttpError.from_io_error(
                            err, "h2 body recv timed out or stopped"
                        )
                    self.abort()
                    self._eof = True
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
        var stream_ptr: MutPointer[
            MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
        ]
        var slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin]
        var state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]
        var eff_timeout = timeout
        var eff_stop = stop_token.copy()

        if self._mode == _STREAM_MODE_H1_SERVER and Bool(self._h1_lease):
            var lease = self._h1_lease.unsafe_value()
            if not lease[].is_valid(self._h1_lease_gen):
                self._eof = True
                self._aborted = True
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED,
                    "HTTP/1.1 request body outlived its handler scope",
                )
            stream_ptr = lease[].stream_ptr
            slab_ptr = lease[].slab_ptr
            state_ptr = lease[].state_ptr
            if not eff_timeout:
                eff_timeout = lease[].read_timeout
            if not eff_stop.stop_possible():
                eff_stop = lease[].stop_token.copy()
            elif lease[].stop_token.stop_requested():
                lease[].io_errored = True
                self.abort()
                self._eof = True
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "body stream read stopped"
                )
            # Deferred `Expect: 100-continue`: emit interim response on first body read
            if lease[].pending_100_continue:
                lease[].pending_100_continue = False
                if slab_ptr[].readable_len() == 0:
                    try:
                        stream_ptr[].write_all(
                            io,
                            _CONTINUE_100_BYTES.as_bytes(),
                            timeout=eff_timeout,
                            stop_token=eff_stop,
                        )
                    except err:
                        lease[].io_errored = True
                        self.abort()
                        self._eof = True
                        raise HttpError.from_io_error(
                            err, "failed sending deferred 100 Continue"
                        )
        else:
            if not self._h1_stream:
                self._eof = True
                return None
            stream_ptr = self._h1_stream.value()
            if not self._h1_slab:
                self._eof = True
                return None
            slab_ptr = self._h1_slab.value()
            state_ptr = self._h1_state

        if not self._h1_step_fn:
            self._eof = True
            return None
        var step_fn = self._h1_step_fn.value()

        var has_h1_dl = Bool(eff_timeout)
        var h1_dl = Deadline.NEVER
        if case .some(t) = eff_timeout:
            h1_dl = Deadline.after(io, t)

        var hit_eof = False
        while True:
            if self._mode == _STREAM_MODE_H1_SERVER and Bool(self._h1_lease):
                if not self._h1_lease.unsafe_value()[].is_valid(
                    self._h1_lease_gen
                ):
                    self._eof = True
                    self._aborted = True
                    raise HttpError.simple(
                        HttpErrorCode.CONNECTION_CLOSED,
                        "HTTP/1.1 request body outlived its handler scope",
                    )

            var ev_opt: Optional[BodyEvent] = None
            var rc = step_fn(
                state_ptr,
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
                if self._mode == _STREAM_MODE_H1_SERVER and Bool(
                    self._h1_lease
                ):
                    self._h1_lease.unsafe_value()[].io_errored = True
                self.abort()
                self._eof = True
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED,
                    "unexpected EOF while reading HTTP/1.1 body",
                )
            if self._mode == _STREAM_MODE_H1_SERVER and Bool(self._h1_lease):
                if self._h1_lease.unsafe_value()[].stop_token.stop_requested():
                    self._h1_lease.unsafe_value()[].io_errored = True
                    self.abort()
                    self._eof = True
                    raise HttpError.simple(
                        HttpErrorCode.STOPPED, "HTTP/1.1 body read stopped"
                    )
            var step_timeout: Optional[Duration] = None
            if has_h1_dl:
                var rem_ns = h1_dl.remaining_ns(io)
                if rem_ns == 0:
                    if self._mode == _STREAM_MODE_H1_SERVER and Bool(
                        self._h1_lease
                    ):
                        self._h1_lease.unsafe_value()[].io_errored = True
                    self.abort()
                    self._eof = True
                    raise HttpError.simple(
                        HttpErrorCode.TIMEOUT,
                        "HTTP/1.1 body read timed out",
                    )
                step_timeout = Optional(Duration.ns(rem_ns))
            slab_ptr[].prepare_read()
            var n: Int
            try:
                n = stream_ptr[].read_with(
                    io,
                    slab_ptr[].writable_span(),
                    step_timeout,
                    eff_stop,
                )
            except err:
                if self._mode == _STREAM_MODE_H1_SERVER and Bool(
                    self._h1_lease
                ):
                    self._h1_lease.unsafe_value()[].io_errored = True
                self.abort()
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
        mut self,
        mut io: I,
        max_bytes: Int = 16 * 1024 * 1024,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bytes:
        """Reads and concatenates all chunks up to `max_bytes`."""
        var has_dl = Bool(timeout)
        var dl = Deadline.NEVER
        if case .some(t) = timeout:
            dl = Deadline.after(io, t)

        var first: Optional[Bytes] = None
        var bm = BytesMut()
        var total = 0
        while True:
            var step_to: Optional[Duration] = None
            if has_dl:
                var rem_ns = dl.remaining_ns(io)
                if rem_ns == 0:
                    self.abort()
                    raise HttpError.simple(
                        HttpErrorCode.TIMEOUT, "collect_bytes timed out"
                    )
                step_to = Optional(Duration.ns(rem_ns))
            var chunk_opt = self.next_chunk(
                io, timeout=step_to, stop_token=stop_token
            )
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
    ](
        mut self,
        mut io: I,
        max_bytes: Int = 65536,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bool:
        """Boundedly drains remaining chunks up to `max_bytes`.

        Returns `True` if EOF was reached within `max_bytes`, or `False` if
        `max_bytes` was exceeded (calling `abort()`).
        """
        var has_dl = Bool(timeout)
        var dl = Deadline.NEVER
        if case .some(t) = timeout:
            dl = Deadline.after(io, t)

        var drained = 0
        while not self._eof:
            var step_to: Optional[Duration] = None
            if has_dl:
                var rem_ns = dl.remaining_ns(io)
                if rem_ns == 0:
                    self.abort()
                    raise HttpError.simple(
                        HttpErrorCode.TIMEOUT, "body drain timed out"
                    )
                step_to = Optional(Duration.ns(rem_ns))
            var chunk_opt = self.next_chunk(
                io, timeout=step_to, stop_token=stop_token
            )
            if not chunk_opt:
                return True
            var chunk = chunk_opt.unsafe_take()
            drained += len(chunk)
            if drained > max_bytes:
                self.abort()
                return False
        return True


# ===-----------------------------------------------------------------------===#
# Tier-1 BodyChannel (`(BodySender, Body)`) — Backpressure & Peer Cancellation
# ===-----------------------------------------------------------------------===#


struct _BodyChannelState(Deinitable, not Movable):
    """Single-allocation shard-local state backing `BodyChannel` (`(BodySender, Body)`).
    """

    var slot: H2BodySlot
    var peer_stop: StopSource
    var worker: WorkerHandle
    var dummy_now: UInt64
    var parent_stop_node: StopCallbackNode
    var parent_stop_token: StopToken
    var parent_stop_armed: Bool
    var finished: Bool

    def __init__(
        out self,
        capacity: Int,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        worker_opt: Optional[WorkerHandle],
    ):
        self.slot = H2BodySlot(
            capacity=capacity if capacity > 0 else 1,
            ctx=ctx,
            on_consume_fn=None,
            on_abort_fn=Optional[H2AbortFn](_body_channel_on_abort),
            free_slot_fn=Optional[H2AbortFn](_body_channel_free_slot),
        )
        self.slot.refcount = 2  # 1 for BodySender, 1 for BodyStream
        self.peer_stop = StopSource()
        self.dummy_now = 0
        if case .some(w) = worker_opt:
            self.worker = w
        else:
            self.worker = WorkerHandle.standalone(
                Pointer(to=self.dummy_now)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
        self.parent_stop_node = StopCallbackNode()
        self.parent_stop_token = StopToken()
        self.parent_stop_armed = False
        self.finished = False

    def arm_parent_stop(mut self, tok: StopToken):
        if not tok.stop_possible():
            return
        self.parent_stop_token = tok.copy()
        var self_opaque = (
            Pointer(to=self)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        self.parent_stop_node.reset(_body_channel_parent_stop_cb, self_opaque)
        var node_ptr = Pointer(to=self.parent_stop_node).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        self.parent_stop_armed = True
        if not self.parent_stop_token.register_callback(node_ptr, self.worker):
            self.parent_stop_armed = False

    def __deinit__(deinit self):
        if self.parent_stop_armed:
            var np = Pointer(to=self.parent_stop_node).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            self.parent_stop_token.unregister_callback(np)


def _body_channel_on_abort(raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var st = raw_ctx.unsafe_bitcast[_BodyChannelState]()
    st[].slot.aborted = True
    _ = st[].peer_stop.request_stop(st[].worker)
    st[].slot.channel.close()


def _body_channel_parent_stop_cb(
    raw_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    var st = raw_ctx.unsafe_bitcast[_BodyChannelState]()
    st[].parent_stop_armed = False
    st[].slot.aborted = True
    _ = st[].peer_stop.request_stop(worker)
    st[].slot.channel.close()


def _body_channel_free_slot(
    raw_slot: MutOpaquePointer[MutUnsafeUntrackedOrigin],
):
    var slot = raw_slot.unsafe_bitcast[H2BodySlot]()
    var st = slot[].ctx.unsafe_bitcast[_BodyChannelState]()
    st.unsafe_deinit_pointee()
    dealloc(
        Allocation[_BodyChannelState](
            unsafe_owned_ptr=st,
            layout=Layout[_BodyChannelState].single(),
        )
    )


struct BodySender(not Copyable, Deinitable, Movable):
    """Producer half of `BodyChannel` with bounded backpressure and peer-disconnect cancellation.
    """

    var _state: Optional[
        MutPointer[_BodyChannelState, MutUnsafeUntrackedOrigin]
    ]

    @doc_hidden
    def __init__(
        out self,
        state: MutPointer[_BodyChannelState, MutUnsafeUntrackedOrigin],
    ):
        self._state = Optional(state)

    def __init__(out self, *, deinit move: Self):
        self._state = move._state

    def __deinit__(deinit self):
        if case .some(st) = self._state:
            if not st[].finished and not st[].slot.aborted:
                st[].finished = True
                _ = st[].slot.channel.try_send(BodyEvent.end())
                st[].slot.channel.close()
            var slot_ptr = Pointer(to=st[].slot).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            H2BodySlot.release(slot_ptr)

    @inline(.always)
    def is_closed(self) -> Bool:
        """Returns `True` if the consumer disconnected/aborted or sender finished.
        """
        if case .some(st) = self._state:
            return (
                st[].finished
                or st[].slot.aborted
                or st[].slot.channel.is_closed()
            )
        return True

    @inline(.always)
    def peer_stop_token(mut self) -> StopToken:
        """Returns a `StopToken` that fires when the peer drops/aborts the `Body` (or parent stop fires).

        The returned token borrows the channel's internal `StopSource` and
        remains valid while `self` (or the paired `Body`) is alive.
        """
        if case .some(st) = self._state:
            return st[].peer_stop.token()
        return StopToken()

    def try_send_data(mut self, var chunk: Bytes) raises HttpError -> Bool:
        """Non-blocking send. Returns `True` if queued, `False` if channel is full.

        Raises `HttpErrorCode.CONNECTION_CLOSED` if the consumer dropped or aborted.
        """
        if not self._state:
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED, "BodySender already closed"
            )
        var st = self._state.unsafe_value()
        if st[].finished or st[].slot.aborted or st[].slot.channel.is_closed():
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED,
                "BodyChannel consumer disconnected",
            )
        if len(chunk) == 0:
            return True
        if st[].slot.channel.try_send(BodyEvent.data(chunk^)):
            return True
        if st[].slot.aborted or st[].slot.channel.is_closed():
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED,
                "BodyChannel consumer disconnected",
            )
        return False

    def _send_event[
        I: Io
    ](
        mut self,
        mut io: I,
        var ev: BodyEvent,
        timeout: Optional[Duration],
        stop_token: StopToken,
    ) raises HttpError:
        if not self._state:
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED, "BodySender already closed"
            )
        var st = self._state.unsafe_value()
        if st[].finished or st[].slot.aborted or st[].slot.channel.is_closed():
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED,
                "BodyChannel consumer disconnected",
            )
        if stop_token.stop_requested():
            raise HttpError.simple(
                HttpErrorCode.STOPPED, "BodyChannel send stopped"
            )
        try:
            if case .some(t) = timeout:
                var ns = t.as_ns()
                if ns == 0:
                    ns = 1
                if stop_token.stop_possible():
                    io.async_op(
                        WithStopToken(
                            WithTimeout(st[].slot.channel.send(ev^), ns),
                            stop_token,
                        )
                    )
                else:
                    io.async_op(WithTimeout(st[].slot.channel.send(ev^), ns))
            elif stop_token.stop_possible():
                io.async_op(
                    WithStopToken(st[].slot.channel.send(ev^), stop_token)
                )
            else:
                io.async_op(st[].slot.channel.send(ev^))
        except err:
            if err == IoError.TIMED_OUT:
                raise HttpError.simple(
                    HttpErrorCode.TIMEOUT, "BodyChannel send timed out"
                )
            if err == IoError.STOPPED:
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "BodyChannel send stopped"
                )
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED,
                "BodyChannel consumer disconnected",
            )

    def send_data[
        I: Io
    ](
        mut self,
        mut io: I,
        var chunk: Bytes,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError:
        """Queues a data chunk with bounded backpressure; fails immediately if peer disconnects.
        """
        if len(chunk) == 0:
            if self.is_closed():
                raise HttpError.simple(
                    HttpErrorCode.CONNECTION_CLOSED,
                    "BodyChannel consumer disconnected",
                )
            return
        self._send_event(io, BodyEvent.data(chunk^), timeout, stop_token)

    def send_trailers[
        I: Io
    ](
        mut self,
        mut io: I,
        var trailers: HeaderMap,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError:
        """Queues trailing headers with bounded backpressure."""
        self._send_event(io, BodyEvent.trailers(trailers^), timeout, stop_token)

    def send_error[
        I: Io
    ](
        mut self,
        mut io: I,
        var err: HttpError,
        stop_token: StopToken = StopToken(),
    ):
        """Delivers a terminal `HttpError` to the consumer and closes the channel.
        """
        if not self._state:
            return
        var st = self._state.unsafe_value()
        if st[].finished:
            return
        st[].finished = True
        if st[].slot.aborted or st[].slot.channel.is_closed():
            return
        if st[].slot.channel.try_send(BodyEvent.err(err.copy())):
            st[].slot.channel.close()
            return
        st[].slot.terminal_err = Optional(err.copy())
        try:
            if stop_token.stop_possible():
                io.async_op(
                    WithStopToken(
                        st[].slot.channel.send(BodyEvent.err(err^)), stop_token
                    )
                )
            else:
                io.async_op(st[].slot.channel.send(BodyEvent.err(err^)))
            st[].slot.terminal_err = None
        except:
            pass
        st[].slot.channel.close()

    def fail(mut self, var err: HttpError):
        """Non-blocking terminal error delivery (lossless even when queue is full).
        """
        if not self._state:
            return
        var st = self._state.unsafe_value()
        if st[].finished:
            return
        st[].finished = True
        if not st[].slot.channel.try_send(BodyEvent.err(err.copy())):
            st[].slot.terminal_err = Optional(err^)
        st[].slot.channel.close()

    def close(mut self):
        """Cleanly ends the body stream (`EOF`) without blocking."""
        if not self._state:
            return
        var st = self._state.unsafe_value()
        if not st[].finished:
            st[].finished = True
            if not st[].slot.aborted:
                _ = st[].slot.channel.try_send(BodyEvent.end())
            st[].slot.channel.close()


struct BodyChannel(TrivialRegisterPassable):
    """Tier-1 factory for bounded streaming HTTP bodies `(BodySender, Body)`.

    Provides bounded backpressure and automatic peer-disconnect cancellation via
    `BodySender.peer_stop_token()` without exposing internal `H2BodySlot` plumbing.
    """

    comptime Sender = BodySender

    @staticmethod
    def _allocate(
        capacity: Int,
        worker_opt: Optional[WorkerHandle],
        stop_token: StopToken,
    ) -> Tuple[BodySender, Body]:
        var a = alloc(Layout[_BodyChannelState].single())
        var ptr = a^.unsafe_leak()
        var ctx = ptr.unsafe_bitcast[NoneType]()

        def _init_state() {capacity, ctx, worker_opt} -> _BodyChannelState:
            return _BodyChannelState(capacity, ctx, worker_opt)

        ptr.unsafe_write(init_with=_init_state)
        if not worker_opt:
            ptr[].worker = WorkerHandle.standalone(
                Pointer(to=ptr[].dummy_now)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
        if stop_token.stop_possible():
            ptr[].arm_parent_stop(stop_token)
        var slot_ptr = Pointer(to=ptr[].slot).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var bstream = BodyStream.from_h2_slot(slot_ptr, retain=False)
        return (BodySender(ptr), Body.stream(bstream^))

    @staticmethod
    def open[
        I: Io
    ](
        mut io: I,
        capacity: Int = 16,
        stop_token: StopToken = StopToken(),
    ) -> Tuple[BodySender, Body]:
        """Creates a bounded `(BodySender, Body)` bound to `io`'s shard worker.
        """
        return Self._allocate(capacity, Optional(io.worker()), stop_token)

    @staticmethod
    def create(
        capacity: Int = 16,
        stop_token: StopToken = StopToken(),
    ) -> Tuple[BodySender, Body]:
        """Creates a bounded `(BodySender, Body)` with a standalone `WorkerHandle`.
        """
        return Self._allocate(capacity, None, stop_token)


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

    @staticmethod
    @inline(.always)
    def channel[
        I: Io
    ](
        mut io: I,
        capacity: Int = 16,
        stop_token: StopToken = StopToken(),
    ) -> Tuple[BodySender, Self]:
        """Convenience alias for `BodyChannel.open(io, capacity, stop_token)`.
        """
        return BodyChannel.open(io, capacity=capacity, stop_token=stop_token)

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
        deinit self,
        mut io: I,
        max_bytes: Int = 16 * 1024 * 1024,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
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
            return s.collect_bytes(
                io, max_bytes=max_bytes, timeout=timeout, stop_token=stop_token
            )
        return Bytes()

    def drain[
        I: Io
    ](
        deinit self,
        mut io: I,
        max_bytes: Int = 65536,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bool:
        if self._kind != _BODY_STREAM:
            return True
        if self._stream:
            var s = self._stream.unsafe_take()
            return s.drain(
                io, max_bytes=max_bytes, timeout=timeout, stop_token=stop_token
            )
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
        deinit self,
        mut io: I,
        max_bytes: Int = 16 * 1024 * 1024,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bytes:
        return self._inner^.collect(
            io, max_bytes=max_bytes, timeout=timeout, stop_token=stop_token
        )

    def drain[
        I: Io
    ](
        deinit self,
        mut io: I,
        max_bytes: Int = 65536,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bool:
        return self._inner^.drain(
            io, max_bytes=max_bytes, timeout=timeout, stop_token=stop_token
        )

    def abort(deinit self):
        self._inner^.abort()
