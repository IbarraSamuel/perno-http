"""HTTP client transparent response decompression middleware (`DecompressionClientLayer`).

Wraps any `perno.service.Service` over `(perno_http.Request -> perno_http.Response, HttpError)`
including linear `HttpClient` and `ClientConnection`:
  - Injects `Accept-Encoding: zstd, br, gzip, deflate` (configurable) when the
    request does not already specify an `Accept-Encoding` header.
  - Transparently decompresses `zstd`, `br`, `gzip`, `deflate` (including
    stacked layers up to `limits.max_encoding_layers`, default 2).
  - Streams response bodies over `BodyChannel` (and fast-paths `Body.full` /
    `Body.from_static`) enforcing `DecompressionLimits` incrementally on every chunk.
  - Strips `Content-Encoding` and `Content-Length` from decompressed responses.
"""

from std.atomic import Atomic, Ordering
from std.collections import List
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
from std.sys import inlined_assembly

from perno import IoError, StopSource, StopToken
from perno.bytes import Bytes, BytesMut
from perno.service import Layer, Service
from perno.spi import (
    AnyIo,
    Io,
    LocalNotify,
    Send,
    StopCallbackNode,
    Sync,
    WaitNode,
    WorkerHandle,
    cpu_relax,
)
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpErrorCode,
    Method,
    Request,
    Response,
    StatusCode,
)
from perno_http.spi import BodySender
from perno_compress._compat import downcast, forget_deinit, rebind_var
from perno_compress.codec import (
    ContentEncoding,
    StreamDecoder,
    parse_content_encodings,
)
from perno_compress.error import CompressError, DecompressionLimits
from perno_compress.ffi.brotli import (
    BROTLI_DEFAULT_DEC_ARENA_BYTES,
    BrotliLib,
)
from perno_compress.ffi.zstd import ZstdLib


comptime _DECOMP_FIBER_STACK_BYTES: Int = 256 * 1024
comptime _DECODER_POOL_MAX_PER_CODEC: Int = 4
comptime _BROTLI_DECODER_POOL_MAX: Int = 1


def _build_accept_encoding_header(
    accept_zstd: Bool,
    accept_brotli: Bool,
    accept_gzip: Bool,
    accept_deflate: Bool,
) -> Bytes:
    if accept_zstd and accept_brotli and accept_gzip and accept_deflate:
        return Bytes.from_static("zstd, br, gzip, deflate")
    var bm = BytesMut(capacity=32)
    var first = True
    if accept_zstd:
        bm.extend("zstd".as_bytes())
        first = False
    if accept_brotli:
        if not first:
            bm.extend(", ".as_bytes())
        bm.extend("br".as_bytes())
        first = False
    if accept_gzip:
        if not first:
            bm.extend(", ".as_bytes())
        bm.extend("gzip".as_bytes())
        first = False
    if accept_deflate:
        if not first:
            bm.extend(", ".as_bytes())
        bm.extend("deflate".as_bytes())
    return bm^.freeze()


# ===-----------------------------------------------------------------------===#
# Streaming Response Decompression Fiber Plumbing (`BodyChannel` + `AnyIo`)
# ===-----------------------------------------------------------------------===#


struct _BoxedDecoder(Deinitable, Movable):
    """Heap-boxed `StreamDecoder` keeping fiber stack frames small and pool moves O(1).
    """

    var _ptr: MutPointer[StreamDecoder, MutUnsafeUntrackedOrigin]

    @inline(.never)
    def __init__(
        out self,
        encoding: ContentEncoding,
        limits: DecompressionLimits,
        brotli_arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ) raises CompressError:
        var a = alloc(Layout[StreamDecoder].single())
        var p = a^.unsafe_leak()
        try:
            p.unsafe_write(
                StreamDecoder(
                    encoding,
                    limits,
                    brotli_arena_bytes=brotli_arena_bytes,
                )
            )
        except err:
            dealloc(
                Allocation[StreamDecoder](
                    unsafe_owned_ptr=p,
                    layout=Layout[StreamDecoder].single(),
                )
            )
            raise err^
        self._ptr = p

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        self._ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[StreamDecoder](
                unsafe_owned_ptr=self._ptr,
                layout=Layout[StreamDecoder].single(),
            )
        )

    @inline(.always)
    def encoding(self) -> ContentEncoding:
        return self._ptr[].encoding()

    @inline(.always)
    def set_limits(mut self, limits: DecompressionLimits):
        self._ptr[].set_limits(limits)

    @inline(.always)
    def reset(mut self) raises CompressError:
        self._ptr[].reset()

    @inline(.always)
    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        compressed_basis: Int = -1,
    ) raises CompressError:
        self._ptr[].write(chunk, out, compressed_basis=compressed_basis)

    @inline(.always)
    def finish(
        mut self, mut out: BytesMut, compressed_basis: Int = -1
    ) raises CompressError:
        self._ptr[].finish(out, compressed_basis=compressed_basis)

    @inline(.always)
    def decode_into(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        compressed_basis: Int = -1,
    ) raises CompressError:
        self._ptr[].decode_into(data, out, compressed_basis=compressed_basis)


struct _DecompStreamTrackerInner(Deinitable, not Movable):
    var refcount: Atomic[Int]
    var active: Atomic[Int]
    var shutdown_stop: StopSource
    var wait_notify: Atomic[UInt64]
    var pool_lock: Atomic[UInt8]
    var max_pool_per_codec: Int
    var max_brotli_pool: Int
    var brotli_arena_bytes: Int
    var pool_zstd: List[_BoxedDecoder]
    var pool_brotli: List[_BoxedDecoder]
    var pool_gzip: List[_BoxedDecoder]
    var pool_deflate: List[_BoxedDecoder]

    def __init__(
        out self,
        max_pool_per_codec: Int = _DECODER_POOL_MAX_PER_CODEC,
        max_brotli_pool: Int = _BROTLI_DECODER_POOL_MAX,
        brotli_arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ):
        self.refcount = Atomic[Int](1)
        self.active = Atomic[Int](0)
        self.shutdown_stop = StopSource()
        self.wait_notify = Atomic[UInt64](0)
        self.pool_lock = Atomic[UInt8](0)
        self.max_pool_per_codec = (
            max_pool_per_codec if max_pool_per_codec >= 0 else 0
        )
        self.max_brotli_pool = max_brotli_pool if max_brotli_pool >= 0 else 0
        self.brotli_arena_bytes = (
            brotli_arena_bytes if brotli_arena_bytes
            > 0 else BROTLI_DEFAULT_DEC_ARENA_BYTES
        )
        self.pool_zstd = List[_BoxedDecoder]()
        self.pool_brotli = List[_BoxedDecoder]()
        self.pool_gzip = List[_BoxedDecoder]()
        self.pool_deflate = List[_BoxedDecoder]()

    @inline(.always)
    def acquire_pool_lock(mut self):
        while True:
            var expected: UInt8 = 0
            if self.pool_lock.compare_exchange[
                success_ordering=Ordering.acquire,
                failure_ordering=Ordering.relaxed,
            ](expected, UInt8(1)):
                return
            cpu_relax()

    @inline(.always)
    def release_pool_lock(mut self):
        self.pool_lock.store[ordering=Ordering.release](UInt8(0))


struct _DecompStreamTracker(Copyable, Deinitable, Movable, Send):
    var _ptr: MutPointer[_DecompStreamTrackerInner, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        max_pool_per_codec: Int = _DECODER_POOL_MAX_PER_CODEC,
        max_brotli_pool: Int = _BROTLI_DECODER_POOL_MAX,
        brotli_arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ):
        var a = alloc(Layout[_DecompStreamTrackerInner].single())
        var p = a^.unsafe_leak()

        def _mk() {
            max_pool_per_codec, max_brotli_pool, brotli_arena_bytes
        } -> _DecompStreamTrackerInner:
            return _DecompStreamTrackerInner(
                max_pool_per_codec=max_pool_per_codec,
                max_brotli_pool=max_brotli_pool,
                brotli_arena_bytes=brotli_arena_bytes,
            )

        p.unsafe_write(init_with=_mk)
        self._ptr = p

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._ptr[].refcount.fetch_add[ordering=Ordering.relaxed](1)
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        var prev = self._ptr[].refcount.fetch_sub(1)
        if prev == 1:
            self._ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_DecompStreamTrackerInner](
                    unsafe_owned_ptr=self._ptr,
                    layout=Layout[_DecompStreamTrackerInner].single(),
                )
            )

    @inline(.always)
    def stop_token(self) -> StopToken:
        return self._ptr[].shutdown_stop.token()

    @inline(.always)
    def begin_producer(self):
        _ = self._ptr[].active.fetch_add(1)

    @inline(.always)
    def end_producer(self):
        ref inner = self._ptr[]
        var prev = inner.active.fetch_sub(1)
        if prev == 1:
            var addr = inner.wait_notify.load[ordering=Ordering.acquire]()
            if addr != 0:
                var nptr = MutPointer[LocalNotify, MutUnsafeUntrackedOrigin](
                    unsafe_from_address=Int(addr)
                )
                nptr[].notify_all()

    @inline(.always)
    def request_shutdown(self, mut worker: WorkerHandle):
        _ = self._ptr[].shutdown_stop.request_stop(worker)

    def wait_all[I: Io](self, mut io: I):
        ref inner = self._ptr[]
        _ = inner.shutdown_stop.request_stop(io.worker())
        if inner.active.load[ordering=Ordering.acquire]() <= 0:
            return
        var notify = LocalNotify()
        inner.wait_notify.store[ordering=Ordering.release](
            UInt64(Int(Pointer(to=notify)))
        )
        while inner.active.load[ordering=Ordering.acquire]() > 0:
            try:
                io.async_op(notify.notified())
            except:
                break
        inner.wait_notify.store[ordering=Ordering.release](0)

    def acquire_decoder(
        self, encoding: ContentEncoding, limits: DecompressionLimits
    ) raises CompressError -> _BoxedDecoder:
        ref inner = self._ptr[]
        if encoding == ContentEncoding.IDENTITY:
            return _BoxedDecoder(
                encoding, limits, brotli_arena_bytes=inner.brotli_arena_bytes
            )
        inner.acquire_pool_lock()
        var dec_opt: Optional[_BoxedDecoder] = None
        if encoding == ContentEncoding.ZSTD and len(inner.pool_zstd) > 0:
            dec_opt = Optional(inner.pool_zstd.pop())
        elif encoding == ContentEncoding.BROTLI and len(inner.pool_brotli) > 0:
            dec_opt = Optional(inner.pool_brotli.pop())
        elif encoding == ContentEncoding.GZIP and len(inner.pool_gzip) > 0:
            dec_opt = Optional(inner.pool_gzip.pop())
        elif (
            encoding == ContentEncoding.DEFLATE and len(inner.pool_deflate) > 0
        ):
            dec_opt = Optional(inner.pool_deflate.pop())
        inner.release_pool_lock()
        if dec_opt:
            var dec = dec_opt.unsafe_take()
            dec.set_limits(limits)
            return dec^
        return _BoxedDecoder(
            encoding, limits, brotli_arena_bytes=inner.brotli_arena_bytes
        )

    def release_decoder(self, var dec: _BoxedDecoder):
        var enc = dec.encoding()
        if enc == ContentEncoding.IDENTITY:
            return
        try:
            dec.reset()
        except:
            return
        ref inner = self._ptr[]
        inner.acquire_pool_lock()
        if (
            enc == ContentEncoding.ZSTD
            and len(inner.pool_zstd) < inner.max_pool_per_codec
        ):
            inner.pool_zstd.append(dec^)
        elif (
            enc == ContentEncoding.BROTLI
            and len(inner.pool_brotli) < inner.max_brotli_pool
        ):
            inner.pool_brotli.append(dec^)
        elif (
            enc == ContentEncoding.GZIP
            and len(inner.pool_gzip) < inner.max_pool_per_codec
        ):
            inner.pool_gzip.append(dec^)
        elif (
            enc == ContentEncoding.DEFLATE
            and len(inner.pool_deflate) < inner.max_pool_per_codec
        ):
            inner.pool_deflate.append(dec^)
        inner.release_pool_lock()

    def pooled_count(self, encoding: ContentEncoding) -> Int:
        ref inner = self._ptr[]
        inner.acquire_pool_lock()
        var count = 0
        if encoding == ContentEncoding.ZSTD:
            count = len(inner.pool_zstd)
        elif encoding == ContentEncoding.BROTLI:
            count = len(inner.pool_brotli)
        elif encoding == ContentEncoding.GZIP:
            count = len(inner.pool_gzip)
        elif encoding == ContentEncoding.DEFLATE:
            count = len(inner.pool_deflate)
        inner.release_pool_lock()
        return count


struct _DualStopGuard(Defaultable, not Movable):
    """Stack-pinned helper chaining two `StopToken`s into one child `StopSource`.
    """

    var _child: StopSource
    var _tok_a: StopToken
    var _tok_b: StopToken
    var _node_a: StopCallbackNode
    var _node_b: StopCallbackNode
    var _armed: Bool

    @inline(.always)
    def __init__(out self):
        self._child = StopSource()
        self._tok_a = StopToken()
        self._tok_b = StopToken()
        self._node_a = StopCallbackNode()
        self._node_b = StopCallbackNode()
        self._armed = False

    @staticmethod
    def _on_parent_stop(
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        mut worker: WorkerHandle,
    ):
        var gp = ctx.unsafe_bitcast[Self]()
        _ = gp[]._child.request_stop(worker)

    @inline(.always)
    def arm(
        mut self,
        mut worker: WorkerHandle,
        tok_a: StopToken,
        tok_b: StopToken,
    ) -> Bool:
        """Arms callbacks on both tokens; returns `False` if either is already stopped.
        """
        self._tok_a = tok_a.copy()
        self._tok_b = tok_b.copy()
        self._armed = True
        var gp = Pointer(to=self).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](gp)
        if tok_a.stop_requested() or tok_b.stop_requested():
            _ = gp[]._child.request_stop(worker)
            self._armed = False
            return False
        if tok_a.stop_possible():
            var na = Pointer(to=gp[]._node_a).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            na[].reset(Self._on_parent_stop, gp.unsafe_bitcast[NoneType]())
            if not tok_a.register_callback(na, worker):
                self._armed = False
                return False
        if tok_b.stop_possible():
            var nb = Pointer(to=gp[]._node_b).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            nb[].reset(Self._on_parent_stop, gp.unsafe_bitcast[NoneType]())
            if not tok_b.register_callback(nb, worker):
                if tok_a.stop_possible():
                    var na = Pointer(to=gp[]._node_a).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                    tok_a.unregister_callback(na)
                self._armed = False
                return False
        return True

    @inline(.always)
    def disarm(mut self):
        var gp = Pointer(to=self).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        if gp[]._armed:
            gp[]._armed = False
            if gp[]._tok_a.stop_possible():
                gp[]._tok_a.unregister_callback(
                    Pointer(to=gp[]._node_a).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                )
            if gp[]._tok_b.stop_possible():
                gp[]._tok_b.unregister_callback(
                    Pointer(to=gp[]._node_b).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                )
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](gp)

    @inline(.always)
    def token(mut self) -> StopToken:
        return self._child.token()


struct _DecompStreamTaskBox(Deinitable, not Movable):
    var done_node: WaitNode
    var has_payload: Bool
    var sender: MaybeUninit[BodySender]
    var in_stream: MaybeUninit[BodyStream]
    var layers: List[ContentEncoding]
    var limits: DecompressionLimits
    var extra_stop: StopToken
    var tracker: _DecompStreamTracker

    def __init__(
        out self,
        var sender: BodySender,
        var in_stream: BodyStream,
        var layers: List[ContentEncoding],
        limits: DecompressionLimits,
        extra_stop: StopToken,
        var tracker: _DecompStreamTracker,
    ):
        self.done_node = WaitNode()
        self.has_payload = True
        self.sender = MaybeUninit[BodySender](sender^)
        self.in_stream = MaybeUninit[BodyStream](in_stream^)
        self.layers = layers^
        self.limits = limits
        self.extra_stop = extra_stop.copy()
        self.tracker = tracker^

    def __deinit__(deinit self):
        if self.has_payload:
            self.sender.unsafe_ptr().unsafe_deinit_pointee()
            self.in_stream.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.sender^)
        forget_deinit(self.in_stream^)


def _on_decomp_done_node(
    node_ptr: MutPointer[WaitNode, MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box_ptr = node_ptr.unsafe_bitcast[_DecompStreamTaskBox]()
    var tracker = box_ptr[].tracker.copy()
    box_ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[_DecompStreamTaskBox](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[_DecompStreamTaskBox].single(),
        )
    )
    tracker.end_producer()


def _release_stacked_decoders(
    tracker: _DecompStreamTracker, var decs: List[_BoxedDecoder]
):
    """Returns stacked pooled decoders to the per-service pool."""
    while len(decs) > 0:
        tracker.release_decoder(decs.pop())


def _init_stacked_decoders(
    tracker: _DecompStreamTracker,
    layers: List[ContentEncoding],
    limits: DecompressionLimits,
) raises CompressError -> List[_BoxedDecoder]:
    """Acquires stacked pooled decoders from `tracker` in decode order (outermost first).
    """
    var decs = List[_BoxedDecoder](capacity=len(layers))
    var idx = len(layers) - 1
    while idx >= 0:
        try:
            decs.append(tracker.acquire_decoder(layers[idx], limits))
        except err:
            _release_stacked_decoders(tracker, decs^)
            raise err^
        idx -= 1
    return decs^


def _feed_stacked_chunk(
    mut decs: List[_BoxedDecoder],
    chunk: Span[UInt8, _],
    wire_total: Int,
    mut buf_a: BytesMut,
    mut buf_b: BytesMut,
) raises CompressError -> Bytes:
    """Feeds one compressed chunk through `decs[0..k)` using reusable ping-pong buffers.
    """
    var n_layers = len(decs)
    buf_a.clear()
    decs[0].write(chunk, buf_a, compressed_basis=wire_total)
    if n_layers == 1:
        if len(buf_a) == 0:
            return Bytes()
        var out = buf_a.split().freeze()
        _ = buf_a.reclaim_if_unique()
        return out^

    var use_a_as_src = True
    for i in range(1, n_layers):
        if use_a_as_src:
            buf_b.clear()
            if len(buf_a) > 0:
                decs[i].write(
                    buf_a.as_span(), buf_b, compressed_basis=wire_total
                )
            use_a_as_src = False
        else:
            buf_a.clear()
            if len(buf_b) > 0:
                decs[i].write(
                    buf_b.as_span(), buf_a, compressed_basis=wire_total
                )
            use_a_as_src = True

    if use_a_as_src:
        if len(buf_a) == 0:
            return Bytes()
        var out = buf_a.split().freeze()
        _ = buf_a.reclaim_if_unique()
        return out^
    if len(buf_b) == 0:
        return Bytes()
    var out = buf_b.split().freeze()
    _ = buf_b.reclaim_if_unique()
    return out^


def _finish_stacked(
    mut decs: List[_BoxedDecoder],
    wire_total: Int,
    mut buf_a: BytesMut,
    mut buf_b: BytesMut,
) raises CompressError -> Bytes:
    """Finishes each stacked decoder stage in order, flushing tail bytes downstream.
    """
    var n_layers = len(decs)
    buf_a.clear()
    decs[0].finish(buf_a, compressed_basis=wire_total)
    if n_layers == 1:
        if len(buf_a) == 0:
            return Bytes()
        var out = buf_a.split().freeze()
        _ = buf_a.reclaim_if_unique()
        return out^

    var use_a_as_src = True
    for i in range(1, n_layers):
        if use_a_as_src:
            buf_b.clear()
            if len(buf_a) > 0:
                decs[i].write(
                    buf_a.as_span(), buf_b, compressed_basis=wire_total
                )
            decs[i].finish(buf_b, compressed_basis=wire_total)
            use_a_as_src = False
        else:
            buf_a.clear()
            if len(buf_b) > 0:
                decs[i].write(
                    buf_b.as_span(), buf_a, compressed_basis=wire_total
                )
            decs[i].finish(buf_a, compressed_basis=wire_total)
            use_a_as_src = True

    if use_a_as_src:
        if len(buf_a) == 0:
            return Bytes()
        var out = buf_a.split().freeze()
        _ = buf_a.reclaim_if_unique()
        return out^
    if len(buf_b) == 0:
        return Bytes()
    var out = buf_b.split().freeze()
    _ = buf_b.reclaim_if_unique()
    return out^


def _decompress_stream_producer(
    mut aio: AnyIo, raw_arg: MutOpaquePointer[MutUnsafeUntrackedOrigin]
):
    var box = raw_arg.unsafe_bitcast[_DecompStreamTaskBox]()
    var sender = box[].sender.unsafe_ptr().unsafe_take_pointee()
    var in_stream = box[].in_stream.unsafe_ptr().unsafe_take_pointee()
    var layers = box[].layers.copy()
    var limits = box[].limits
    var extra_stop = box[].extra_stop.copy()
    var tracker = box[].tracker.copy()
    box[].has_payload = False

    var peer_stop = sender.peer_stop_token()
    if (
        sender.is_closed()
        or peer_stop.stop_requested()
        or extra_stop.stop_requested()
    ):
        in_stream.abort()
        sender.fail(
            HttpError.simple(
                HttpErrorCode.STOPPED, "decompression stream cancelled"
            )
        )
        return

    var decs: List[_BoxedDecoder]
    try:
        decs = _init_stacked_decoders(tracker, layers, limits)
    except cerr:
        in_stream.abort()
        sender.fail(cerr.to_http_error())
        return

    var buf_a = BytesMut(capacity=16384)
    var buf_b = BytesMut(capacity=16384 if len(decs) > 1 else 0)
    var wire_total = 0
    var aborted = False
    var failed_err: Optional[HttpError] = None

    var dual_stop = _DualStopGuard()
    if not dual_stop.arm(aio.worker(), peer_stop, extra_stop):
        aborted = True

    while not aborted:
        if (
            sender.is_closed()
            or peer_stop.stop_requested()
            or extra_stop.stop_requested()
        ):
            aborted = True
            break

        var chunk_opt: Optional[Bytes]
        try:
            chunk_opt = in_stream.next_chunk(aio, stop_token=dual_stop.token())
        except err:
            if (
                sender.is_closed()
                or peer_stop.stop_requested()
                or extra_stop.stop_requested()
            ):
                aborted = True
            else:
                failed_err = Optional(err^)
            break

        if not chunk_opt:
            break

        var chunk = chunk_opt.unsafe_take()
        var sp = chunk.as_span()
        if len(sp) == 0:
            continue

        wire_total += len(sp)
        if (
            limits.max_compressed_bytes >= 0
            and wire_total > limits.max_compressed_bytes
        ):
            failed_err = Optional(
                CompressError.input_too_large(
                    "compressed response exceeds max_compressed_bytes"
                ).to_http_error()
            )
            break

        var produced: Bytes
        try:
            produced = _feed_stacked_chunk(decs, sp, wire_total, buf_a, buf_b)
        except cerr:
            failed_err = Optional(cerr.to_http_error())
            break

        if len(produced) > 0:
            try:
                sender.send_data(aio, produced^, stop_token=extra_stop)
            except:
                aborted = True
                break

    dual_stop.disarm()

    if aborted:
        in_stream.abort()
        sender.fail(
            HttpError.simple(
                HttpErrorCode.STOPPED, "decompression stream cancelled"
            )
        )
        _release_stacked_decoders(tracker, decs^)
        return

    if failed_err:
        in_stream.abort()
        sender.fail(failed_err.unsafe_take())
        _release_stacked_decoders(tracker, decs^)
        return

    var tail_bytes = Bytes()
    if wire_total > 0:
        var fin_err: Optional[CompressError] = None
        try:
            tail_bytes = _finish_stacked(decs, wire_total, buf_a, buf_b)
        except cerr:
            fin_err = Optional(cerr^)
        if fin_err:
            in_stream.abort()
            sender.fail(fin_err.unsafe_take().to_http_error())
            _release_stacked_decoders(tracker, decs^)
            return
    _release_stacked_decoders(tracker, decs^)

    var pending_trailers = in_stream.take_trailers()
    if extra_stop.stop_requested():
        sender.fail(
            HttpError.simple(
                HttpErrorCode.STOPPED, "decompression stream cancelled"
            )
        )
        return
    if len(tail_bytes) > 0:
        try:
            sender.send_data(aio, tail_bytes^, stop_token=extra_stop)
        except:
            sender.fail(
                HttpError.simple(
                    HttpErrorCode.STOPPED, "decompression stream cancelled"
                )
            )
            return
    if pending_trailers:
        try:
            sender.send_trailers(
                aio, pending_trailers.unsafe_take(), stop_token=extra_stop
            )
        except:
            sender.fail(
                HttpError.simple(
                    HttpErrorCode.STOPPED, "decompression stream cancelled"
                )
            )
            return
    sender.close()


def _decompress_stream_eager[
    I: Io
](
    mut io: I,
    tracker: _DecompStreamTracker,
    var in_stream: BodyStream,
    layers: List[ContentEncoding],
    limits: DecompressionLimits,
    tok: StopToken,
) raises HttpError -> Body:
    var decs: List[_BoxedDecoder]
    try:
        decs = _init_stacked_decoders(tracker, layers, limits)
    except cerr:
        in_stream.abort()
        raise cerr.to_http_error()

    var buf_a = BytesMut(capacity=16384)
    var buf_b = BytesMut(capacity=16384 if len(decs) > 1 else 0)
    var out_chunks = List[Bytes]()
    var wire_total = 0
    var failed_err: Optional[HttpError] = None

    while True:
        var chunk_opt: Optional[Bytes]
        try:
            chunk_opt = in_stream.next_chunk(io, stop_token=tok)
        except err:
            failed_err = Optional(err^)
            break
        if not chunk_opt:
            break
        var chunk = chunk_opt.unsafe_take()
        var sp = chunk.as_span()
        if len(sp) == 0:
            continue
        wire_total += len(sp)
        if (
            limits.max_compressed_bytes >= 0
            and wire_total > limits.max_compressed_bytes
        ):
            failed_err = Optional(
                CompressError.input_too_large(
                    "compressed response exceeds max_compressed_bytes"
                ).to_http_error()
            )
            break
        try:
            var produced = _feed_stacked_chunk(
                decs, sp, wire_total, buf_a, buf_b
            )
            if len(produced) > 0:
                out_chunks.append(produced^)
        except cerr:
            failed_err = Optional(cerr.to_http_error())
            break

    if not failed_err and wire_total > 0:
        try:
            var tail = _finish_stacked(decs, wire_total, buf_a, buf_b)
            if len(tail) > 0:
                out_chunks.append(tail^)
        except cerr:
            failed_err = Optional(cerr.to_http_error())

    _release_stacked_decoders(tracker, decs^)

    if failed_err:
        in_stream.abort()
        raise failed_err.unsafe_take()

    var trailers = in_stream.take_trailers()
    return Body.stream(BodyStream.from_chunks(out_chunks^, trailers^))


# ===-----------------------------------------------------------------------===#
# DecompressionClientService & DecompressionClientLayer
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _call_inner_http[
    S: Service
](
    mut inner: S, mut io: Some[Io], var req: Request, tok: StopToken
) raises HttpError -> Response:
    comptime assert S.Request == Request, (
        "DecompressionClientService inner Service.Request must be"
        " perno_http.Request"
    )
    comptime assert S.Response == Response, (
        "DecompressionClientService inner Service.Response must be"
        " perno_http.Response"
    )
    comptime assert S.Error == HttpError, (
        "DecompressionClientService inner Service.Error must be"
        " perno_http.HttpError"
    )
    try:
        var raw = inner.call(io, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](raw^)
    except err:
        raise rebind_var[HttpError](err^)


struct DecompressionClientService[S: Service](
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Client `Service` wrapper injecting `Accept-Encoding` and transparently
    decompressing `zstd`/`br`/`gzip`/`deflate` responses (including stacked
    encodings over streaming `BodyChannel`) with strict `DecompressionLimits`
    and per-service pooled decoders (`ZSTD_DCtx` and Brotli arena reuse).

    Lifecycle:
        `wait_streams()` (and `on_shard_shutdown()`) permanently stop the
        service's stream tracker and cancel any in-flight decompression fibers
        with `HttpErrorCode.STOPPED`. The service is terminal for streamed
        responses after `wait_streams()` has been called.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _limits: DecompressionLimits
    var _accept_header: Bytes
    var _channel_capacity: Int
    var _tracker: _DecompStreamTracker

    def __init__(
        out self,
        var inner: Self.S,
        limits: DecompressionLimits,
        var accept_header: Bytes,
        channel_capacity: Int = 8,
        max_pooled_decoders_per_codec: Int = _DECODER_POOL_MAX_PER_CODEC,
        max_pooled_brotli_decoders: Int = _BROTLI_DECODER_POOL_MAX,
        brotli_decoder_arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ):
        self._inner = inner^
        self._limits = limits
        self._accept_header = accept_header^
        self._channel_capacity = channel_capacity if channel_capacity > 0 else 8
        self._tracker = _DecompStreamTracker(
            max_pool_per_codec=max_pooled_decoders_per_codec,
            max_brotli_pool=max_pooled_brotli_decoders,
            brotli_arena_bytes=brotli_decoder_arena_bytes,
        )

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._limits = copy._limits
        self._accept_header = copy._accept_header.copy()
        self._channel_capacity = copy._channel_capacity
        self._tracker = copy._tracker.copy()

    @inline(.always)
    def into_inner(deinit self) -> Self.S:
        """Unwraps and returns the inner `Service` (required for linear `HttpClient` teardown).
        """
        return self._inner^

    @inline(.always)
    def inner_mut(mut self) -> ref[self] Self.S:
        return self._inner

    @inline(.always)
    def pooled_decoder_count(self, encoding: ContentEncoding) -> Int:
        """Returns the number of cached decoders currently pooled for `encoding`.
        """
        return self._tracker.pooled_count(encoding)

    def wait_streams[I: Io](mut self, mut io: I):
        """Cancels and drains any active streaming response decompression fibers.

        Terminal operation: permanently stops the service's stream tracker so
        any subsequent streamed decompression fails with `HttpErrorCode.STOPPED`.
        In-flight consumers receive `HttpErrorCode.STOPPED` rather than clean EOF.
        """
        self._tracker.wait_all(io)

    def _decompress_full_body(
        self,
        mut resp: Response,
        layers: List[ContentEncoding],
    ) raises HttpError:
        var raw_opt = resp.body.as_bytes()
        if not raw_opt:
            return
        var cur = raw_opt.unsafe_take()
        var wire_len = len(cur)
        if (
            self._limits.max_compressed_bytes >= 0
            and wire_len > self._limits.max_compressed_bytes
        ):
            raise CompressError.input_too_large(
                "compressed response exceeds max_compressed_bytes"
            ).to_http_error()

        var idx = len(layers) - 1
        while idx >= 0:
            var dec: _BoxedDecoder
            try:
                dec = self._tracker.acquire_decoder(layers[idx], self._limits)
            except cerr:
                raise cerr.to_http_error()
            var dec_err: Optional[CompressError] = None
            try:
                var est = len(cur) * 2
                if est > 65536:
                    est = 65536
                if est < 64:
                    est = 64
                var out = BytesMut(capacity=est)
                dec.decode_into(cur.as_span(), out, compressed_basis=wire_len)
                cur = out^.freeze()
            except cerr:
                dec_err = Optional(cerr^)
            self._tracker.release_decoder(dec^)
            if dec_err:
                raise dec_err.unsafe_take().to_http_error()
            idx -= 1

        _ = resp.headers.remove(HeaderId.CONTENT_ENCODING)
        _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
        resp.body = Body.full(cur^)

    def _decompress_stream_body[
        I: Io
    ](
        mut self,
        mut io: I,
        mut resp: Response,
        var layers: List[ContentEncoding],
        tok: StopToken,
    ) raises HttpError:
        var in_stream_opt = resp.body.take_stream()
        if not in_stream_opt:
            return
        var in_stream = in_stream_opt.unsafe_take()

        if tok.stop_requested():
            in_stream.abort()
            raise HttpError.simple(
                HttpErrorCode.STOPPED,
                "decompression cancelled by stop token",
            )

        var shutdown_tok = self._tracker.stop_token()
        if shutdown_tok.stop_requested():
            in_stream.abort()
            raise HttpError.simple(
                HttpErrorCode.STOPPED,
                "decompression service shut down",
            )

        if not io.supports_concurrency():
            var decoded_body = _decompress_stream_eager(
                io, self._tracker, in_stream^, layers, self._limits, tok
            )
            _ = resp.headers.remove(HeaderId.CONTENT_ENCODING)
            _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
            resp.body = decoded_body^
            return
        # Never bind request-scoped `tok` into `BodyChannel` since `out_body`
        # outlives `Service.call()`.
        var tx, out_body = BodyChannel.open(io, capacity=self._channel_capacity)

        var box_alloc = alloc(Layout[_DecompStreamTaskBox].single())
        var box_ptr = box_alloc^.unsafe_leak()
        var s_holder = MaybeUninit[BodySender](tx^)
        var i_holder = MaybeUninit[BodyStream](in_stream^)
        var sp = s_holder.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var ip = i_holder.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var layers_holder = MaybeUninit[List[ContentEncoding]](layers^)
        var lp = layers_holder.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var limits = self._limits
        var tr_copy = self._tracker.copy()

        def _mk_box() {
            imm sp,
            imm ip,
            imm lp,
            limits,
            shutdown_tok,
            tr_copy,
        } -> _DecompStreamTaskBox:
            return _DecompStreamTaskBox(
                sp.unsafe_take_pointee(),
                ip.unsafe_take_pointee(),
                lp.unsafe_take_pointee(),
                limits,
                shutdown_tok,
                tr_copy.copy(),
            )

        box_ptr.unsafe_write(init_with=_mk_box)
        forget_deinit(s_holder^)
        forget_deinit(i_holder^)
        forget_deinit(layers_holder^)

        box_ptr[].done_node.reset(resume_fn=_on_decomp_done_node)
        var dn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        self._tracker.begin_producer()

        var aio = AnyIo.from_io(io)
        try:
            aio.spawn_task(
                _decompress_stream_producer,
                box_ptr.unsafe_bitcast[NoneType](),
                dn_ptr,
                usable_stack_bytes=_DECOMP_FIBER_STACK_BYTES,
            )
        except IoError as err:
            self._tracker.end_producer()
            if box_ptr[].has_payload:
                var s_drop = box_ptr[].sender.unsafe_ptr().unsafe_take_pointee()
                var i_drop = (
                    box_ptr[].in_stream.unsafe_ptr().unsafe_take_pointee()
                )
                box_ptr[].has_payload = False
                s_drop.close()
                i_drop.abort()
            box_ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_DecompStreamTaskBox](
                    unsafe_owned_ptr=box_ptr,
                    layout=Layout[_DecompStreamTaskBox].single(),
                )
            )
            out_body^.abort()
            raise HttpError.from_io_error(
                err, "failed to spawn decompression stream fiber"
            )

        _ = resp.headers.remove(HeaderId.CONTENT_ENCODING)
        _ = resp.headers.remove(HeaderId.CONTENT_LENGTH)
        resp.body = out_body^

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken = StopToken()
    ) raises HttpError -> Response:
        var is_head = req.method == Method.HEAD
        var has_range = req.headers.contains(HeaderId.RANGE)
        if (
            not has_range
            and len(self._accept_header) > 0
            and not req.headers.contains(HeaderId.ACCEPT_ENCODING)
        ):
            req.headers.append_validated(
                HeaderId.ACCEPT_ENCODING,
                Bytes(),
                self._accept_header.copy(),
            )

        var resp = _call_inner_http(self._inner, io, req^, tok)

        if is_head or has_range or resp.status == StatusCode.PARTIAL_CONTENT:
            return resp^
        if resp.status.must_omit_body():
            return resp^
        if not resp.headers.contains(HeaderId.CONTENT_ENCODING):
            return resp^
        if resp.body.is_empty():
            return resp^

        var layers: List[ContentEncoding]
        try:
            layers = parse_content_encodings(
                resp.headers, self._limits.max_encoding_layers
            )
        except cerr:
            resp.take_body().abort()
            raise cerr.to_http_error()

        if len(layers) == 0:
            return resp^

        if resp.body.is_stream():
            self._decompress_stream_body(io, resp, layers^, tok)
            return resp^

        self._decompress_full_body(resp, layers)
        return resp^

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._tracker.request_shutdown(io.worker())
        self._inner.on_shard_shutdown(io)
        self._tracker.wait_all(io)


struct DecompressionClientLayer(
    Copyable, Defaultable, Deinitable, Layer, Movable, Send, Sync
):
    """Composable `perno.service.Layer` adding transparent HTTP response decompression
    (`zstd`, `br`, `gzip`, `deflate`) and `Accept-Encoding` injection to `HttpClient` /
    `ClientConnection` services.
    """

    comptime Wrapped[S: Service] = DecompressionClientService[S]

    var limits: DecompressionLimits
    var accept_zstd: Bool
    var accept_brotli: Bool
    var accept_gzip: Bool
    var accept_deflate: Bool
    var channel_capacity: Int
    var max_pooled_decoders_per_codec: Int
    var max_pooled_brotli_decoders: Int
    var brotli_decoder_arena_bytes: Int

    def __init__(out self):
        self.limits = DecompressionLimits()
        self.accept_zstd = True
        self.accept_brotli = True
        self.accept_gzip = True
        self.accept_deflate = True
        self.channel_capacity = 8
        self.max_pooled_decoders_per_codec = _DECODER_POOL_MAX_PER_CODEC
        self.max_pooled_brotli_decoders = _BROTLI_DECODER_POOL_MAX
        self.brotli_decoder_arena_bytes = BROTLI_DEFAULT_DEC_ARENA_BYTES

    def __init__(
        out self,
        limits: DecompressionLimits,
        *,
        accept_zstd: Bool = True,
        accept_brotli: Bool = True,
        accept_gzip: Bool = True,
        accept_deflate: Bool = True,
        channel_capacity: Int = 8,
        max_pooled_decoders_per_codec: Int = _DECODER_POOL_MAX_PER_CODEC,
        max_pooled_brotli_decoders: Int = _BROTLI_DECODER_POOL_MAX,
        brotli_decoder_arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ):
        self.limits = limits
        self.accept_zstd = accept_zstd
        self.accept_brotli = accept_brotli
        self.accept_gzip = accept_gzip
        self.accept_deflate = accept_deflate
        self.channel_capacity = channel_capacity if channel_capacity > 0 else 8
        self.max_pooled_decoders_per_codec = (
            max_pooled_decoders_per_codec if max_pooled_decoders_per_codec
            >= 0 else 0
        )
        self.max_pooled_brotli_decoders = (
            max_pooled_brotli_decoders if max_pooled_brotli_decoders >= 0 else 0
        )
        self.brotli_decoder_arena_bytes = (
            brotli_decoder_arena_bytes if brotli_decoder_arena_bytes
            > 0 else BROTLI_DEFAULT_DEC_ARENA_BYTES
        )

    def layer[
        S: Service
    ](deinit self, var inner: S) -> DecompressionClientService[S]:
        var accept_zstd = self.accept_zstd and ZstdLib.is_available()
        var accept_brotli = self.accept_brotli and BrotliLib.is_available()
        var accept_hdr = _build_accept_encoding_header(
            accept_zstd,
            accept_brotli,
            self.accept_gzip,
            self.accept_deflate,
        )
        return DecompressionClientService[S](
            inner^,
            self.limits,
            accept_hdr^,
            self.channel_capacity,
            self.max_pooled_decoders_per_codec,
            self.max_pooled_brotli_decoders,
            self.brotli_decoder_arena_bytes,
        )
