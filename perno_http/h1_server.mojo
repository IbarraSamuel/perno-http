"""Layer-1 HTTP/1.1 server connection driver over `MaybeTlsStream[TcpStream]`.

Features:
  - Zero steady-state heap allocations via reused `ConnReadSlab`, `ConnWriteBuf`
    (`BufChain.clear()` + `BytesMut`), `H1Parser`, `HeaderMap`, and `DateCache`
  - Pipelined batch-flush capped by `max_pipelined_requests` and
    `max_outbound_batch_bytes`
  - Stops pipelining on `Connection: close`, HTTP/1.0 non-keepalive,
    `Upgrade`/`CONNECT`, `Body.Stream` response, or parse errors
  - `Expect: 100-continue` (or `417` / `413`), `HEAD` body omission
  - Bounded unread-body auto-drain keeping keep-alive if drained within
    `max_unread_body_drain_bytes`, else `Connection: close`
  - `Body.Stream` auto-chunked framing with trailers & mid-stream abort on error
  - Slowloris header-read deadline and idle keep-alive timeout
"""

from std.collections import Span
from std.memory import MutOpaquePointer, MutPointer, Pointer

from perno import Duration, IoError, StopToken, TcpStream
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import Deadline, Io
from perno_tls import MaybeTlsStream
from perno_http._compat import rebind_var
from perno_http.body import (
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
    TRY_CHUNK_DATA,
    TRY_CHUNK_EOF,
    Body,
    BodyEvent,
    BodyStream,
    H1ServerAbortFn,
    H1ServerBodyLease,
)
from perno_http.connection_info import ArcConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.error import HttpError, HttpErrorCode
from perno_http.experimental import HttpRuntimeStats
from perno_http.extensions import Extensions, _ExtensionsUpgradeCapture
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server_config import (
    NoopUpgradeHandler,
    ServerConfig,
    UpgradeHandler,
)
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.spi.h1_codec import H1Encoder, H1Head, H1Parser
from perno_http.spi.simd_scan import ascii_eq_ignore_case_simd
from perno_http.status import StatusCode
from perno_http.upgrade import UpgradedIo
from perno_http.version import Version


# ===-----------------------------------------------------------------------===#
# Connection-Scoped Body Lease Guard
# ===-----------------------------------------------------------------------===#


struct _H1LeaseGuard(Deinitable, Movable):
    """RAII holder for lazily allocated per-connection `H1ServerBodyLease`."""

    var lease: Optional[MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]]

    @inline(.always)
    def __init__(out self):
        self.lease = None

    @inline(.always)
    def get_or_alloc(
        mut self,
        stream_ptr: MutPointer[
            MaybeTlsStream[TcpStream], MutUnsafeUntrackedOrigin
        ],
        slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
        state_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    ) -> MutPointer[H1ServerBodyLease, MutUnsafeUntrackedOrigin]:
        if case .some(ptr) = self.lease:
            return ptr
        var ptr = H1ServerBodyLease.allocate(stream_ptr, slab_ptr, state_ptr)
        self.lease = Optional(ptr)
        return ptr

    @inline(.always)
    def end_active(mut self) -> Tuple[Bool, Bool]:
        """Invalidates any active request lease; returns `(unused_100_continue, io_errored)`.
        """
        if case .some(ptr) = self.lease:
            var unused_100 = ptr[].pending_100_continue
            var io_err = ptr[].io_errored
            ptr[].pending_100_continue = False
            ptr[].io_errored = False
            ptr[].end_request()
            return (unused_100, io_err)
        return (False, False)

    def __deinit__(deinit self):
        if case .some(ptr) = self.lease:
            ptr[].end_request()
            H1ServerBodyLease.release(ptr)


# ===-----------------------------------------------------------------------===#
# Mode B (`H1ServerStream`) Callbacks
# ===-----------------------------------------------------------------------===#


struct _H1ServerBodyState(Defaultable, Deinitable, Movable):
    var parser: MutPointer[H1Parser, MutUnsafeUntrackedOrigin]
    var aborted: Bool
    var had_error: Bool

    def __init__(out self):
        self.parser = MutPointer[
            H1Parser, MutUnsafeUntrackedOrigin
        ].unsafe_dangling()
        self.aborted = False
        self.had_error = False

    def __init__(
        out self, parser: MutPointer[H1Parser, MutUnsafeUntrackedOrigin]
    ):
        self.parser = parser
        self.aborted = False
        self.had_error = False


def _h1_server_body_step(
    state_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    slab_ptr: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
    is_eof: Bool,
    mut out_event: Optional[BodyEvent],
) -> Int32:
    var st = state_opaque.unsafe_bitcast[_H1ServerBodyState]()
    try:
        return st[].parser[].step_body(slab_ptr[], is_eof, out_event)
    except err:
        st[].had_error = True
        out_event = Optional(BodyEvent.err(err^))
        return H1_STEP_EVENT


def _h1_server_body_abort(
    state_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
):
    var st = state_opaque.unsafe_bitcast[_H1ServerBodyState]()
    st[].aborted = True


# ===-----------------------------------------------------------------------===#
# Helper Predicates & Error Response Writers
# ===-----------------------------------------------------------------------===#


def _header_has_token(val: Span[UInt8, _], token: StaticString) -> Bool:
    var n = len(val)
    var tok_sp = token.as_bytes()
    var pos = 0
    while pos <= n:
        var comma = -1
        for i in range(pos, n):
            if val[i] == UInt8(ord(",")):
                comma = i
                break
        var end = comma if comma >= 0 else n
        var s = pos
        while s < end and (val[s] == UInt8(0x20) or val[s] == UInt8(0x09)):
            s += 1
        while end > s and (
            val[end - 1] == UInt8(0x20) or val[end - 1] == UInt8(0x09)
        ):
            end -= 1
        if end > s:
            if ascii_eq_ignore_case_simd(
                val.unsafe_subspan(offset=s, length=end - s), tok_sp
            ):
                return True
        if comma < 0:
            break
        pos = comma + 1
    return False


def _response_wants_close(resp: Response) -> Bool:
    if case .some(conn_sp) = resp.headers.get_span(HeaderId.CONNECTION):
        return _header_has_token(conn_sp, "close")
    return False


def _response_is_chunked(resp: Response) -> Bool:
    if resp.headers.contains(HeaderId.CONTENT_LENGTH):
        return False
    if case .some(te_sp) = resp.headers.get_span(HeaderId.TRANSFER_ENCODING):
        return _header_has_token(te_sp, "chunked")
    return True


def _close_or_abort_stream[
    I: Io
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    force_abort: Bool,
    close_timeout: Optional[Duration] = Optional(Duration.secs(2)),
):
    if force_abort or stream.is_poisoned():
        stream^.abort(io)
    else:
        stream.set_io_timeout(close_timeout)
        try:
            stream.shutdown_write(io)
        except:
            pass
        try:
            stream^.close(io, close_timeout)
        except:
            pass


def _flush_write_buf[
    I: Io
](
    mut io: I,
    mut stream: MaybeTlsStream[TcpStream],
    mut wbuf: ConnWriteBuf,
    timeout: Optional[Duration] = None,
    stop_token: StopToken = StopToken(),
) raises IoError:
    if wbuf.total_len() > 0:
        _ = stream.write_chain(
            io, wbuf.chain, timeout=timeout, stop_token=stop_token
        )
    wbuf.reset_after_write()


@inline(.always)
def _drain_flush_timeout(
    config: ServerConfig, stop_token: StopToken
) -> Optional[Duration]:
    if stop_token.stop_requested():
        return Optional(config.graceful_shutdown_timeout)
    return None


def _send_simple_error_and_close[
    I: Io
](
    mut io: I,
    mut stream: MaybeTlsStream[TcpStream],
    mut wbuf: ConnWriteBuf,
    mut date_cache: DateCache,
    config: ServerConfig,
    status_u16: UInt16,
    is_head: Bool = False,
):
    var st: StatusCode
    try:
        st = StatusCode.from_u16(status_u16)
    except:
        st = StatusCode.INTERNAL_SERVER_ERROR
    var err_resp = Response(status=st, version=Version.HTTP_1_1)
    if config.inject_date_header:
        var dspan = date_cache.get_span(io)
        H1Encoder.encode_response(
            wbuf,
            err_resp,
            date_value=Optional(dspan),
            is_head_request=is_head,
            force_close=True,
        )
    else:
        H1Encoder.encode_response(
            wbuf,
            err_resp,
            is_head_request=is_head,
            force_close=True,
        )
    _ = err_resp^
    try:
        _flush_write_buf(io, stream, wbuf)
    except:
        wbuf.reset_after_write()


def _drain_unread_h1_body[
    I: Io
](
    mut io: I,
    mut stream: MaybeTlsStream[TcpStream],
    mut slab: ConnReadSlab,
    mut parser: H1Parser,
    mut hit_eof: Bool,
    max_drain_bytes: Int,
    drain_timeout: Optional[Duration],
    stop_token: StopToken,
) -> Bool:
    """Boundedly drains remaining HTTP/1.1 request body up to `max_drain_bytes`.

    Returns `True` if EOF was reached cleanly within budget (keep-alive OK),
    or `False` if budget exceeded, timeout/EOF/parse error occurred (`Connection: close`).
    """
    if parser.is_done():
        return True
    if case .some(rem) = parser.body_remaining():
        if rem > max_drain_bytes:
            return False

    var dl = Deadline.NEVER
    if case .some(t) = drain_timeout:
        dl = Deadline.after(io, t)

    var drained = 0
    while not parser.is_done():
        var ev_opt: Optional[BodyEvent] = None
        var rc: Int32
        try:
            rc = parser.step_body(slab, hit_eof, ev_opt)
        except:
            return False
        if rc == H1_STEP_EOF:
            return True
        if rc == H1_STEP_EVENT:
            if case .some(var ev) = ev_opt^:
                if ev.is_data():
                    var data = ev.take_data()
                    drained += len(data)
                    _ = data^
                    if drained > max_drain_bytes:
                        return False
                elif ev.is_err():
                    return False
                elif ev.is_end():
                    return True
            continue
        # H1_STEP_NEED_MORE
        if hit_eof:
            return False
        var rem_timeout: Optional[Duration] = None
        if not dl.is_never():
            var rem_ns = dl.remaining_ns(io)
            if rem_ns == 0:
                return False
            rem_timeout = Optional(Duration.ns(rem_ns))
        slab.prepare_read()
        var n: Int
        try:
            n = stream.read_with(
                io, slab.writable_span(), rem_timeout, stop_token
            )
        except:
            return False
        if n == 0:
            hit_eof = True
        else:
            slab.commit_read(n)
    return True


# ===-----------------------------------------------------------------------===#
# Public H1.1 Server Driver Entrypoints
# ===-----------------------------------------------------------------------===#


def serve_h1_connection[
    I: Io,
    S: Service,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    conn_info: Optional[ArcConnectionInfo],
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    stop_token: StopToken = StopToken(),
) raises:
    var slab = ConnReadSlab(
        slab_size=config.limits.read_slab_size,
        min_read_chunk=config.limits.min_read_chunk,
    )
    var noop_upgrade = NoopUpgradeHandler()
    serve_h1_connection_with_slab(
        io,
        stream^,
        conn_info,
        slab^,
        svc,
        date_cache,
        config,
        noop_upgrade,
        stop_token,
    )


def serve_h1_connection[
    I: Io,
    S: Service,
    U: UpgradeHandler,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    conn_info: Optional[ArcConnectionInfo],
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    mut upgrade_handler: U,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    var slab = ConnReadSlab(
        slab_size=config.limits.read_slab_size,
        min_read_chunk=config.limits.min_read_chunk,
    )
    serve_h1_connection_with_slab(
        io,
        stream^,
        conn_info,
        slab^,
        svc,
        date_cache,
        config,
        upgrade_handler,
        stop_token,
        stats,
    )


def serve_h1_connection_with_slab[
    I: Io,
    S: Service,
    U: UpgradeHandler,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    conn_info: Optional[ArcConnectionInfo],
    var initial_slab: ConnReadSlab,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    mut upgrade_handler: U,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    """Drives an HTTP/1.1 connection over `MaybeTlsStream[TcpStream]` using `initial_slab`.

    Consumes `stream` cleanly on every return or error path (`strict_fds=True`).
    """
    comptime assert S.Request == Request, "Service.Request must be Request"
    comptime assert S.Response == Response, "Service.Response must be Response"

    var slab = initial_slab^
    var wbuf = ConnWriteBuf(
        scratch_size=config.limits.write_scratch_size,
        chain_capacity=32,
    )
    var parser = H1Parser(config.limits.to_h1_limits(), is_request=True)
    var headers = HeaderMap()
    var saved_upgrade_headers = HeaderMap()
    var spare_upgrade_ext = Extensions()
    comptime if U != NoopUpgradeHandler:
        _ = spare_upgrade_ext._ensure_box()
    var body_state = _H1ServerBodyState(
        Pointer(to=parser).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    var lease_guard = _H1LeaseGuard()

    var hit_eof = False
    var keep_alive = True
    var had_any_request = False
    var force_abort = False

    while keep_alive and not stop_token.stop_requested():
        var batch_count = 0
        var stop_batch = False

        while not stop_batch:
            var head_opt: Optional[H1Head]
            var header_dl = Deadline.NEVER
            var header_dl_armed = False

            while True:
                try:
                    head_opt = parser.parse_head(slab, headers, is_eof=hit_eof)
                except parse_err:
                    # Flush prior pipelined responses before sending error
                    if wbuf.total_len() > 0:
                        try:
                            _flush_write_buf(
                                io,
                                stream,
                                wbuf,
                                _drain_flush_timeout(config, stop_token),
                            )
                        except:
                            wbuf.reset_after_write()
                            force_abort = True
                            _close_or_abort_stream(io, stream^, force_abort)
                            return
                    headers.clear()
                    _send_simple_error_and_close(
                        io,
                        stream,
                        wbuf,
                        date_cache,
                        config,
                        parse_err.http_status_u16(),
                    )
                    _close_or_abort_stream(io, stream^, force_abort)
                    return

                if Bool(head_opt):
                    break

                # Clean EOF at message boundary
                if hit_eof:
                    if wbuf.total_len() > 0:
                        try:
                            _flush_write_buf(
                                io,
                                stream,
                                wbuf,
                                _drain_flush_timeout(config, stop_token),
                            )
                        except:
                            wbuf.reset_after_write()
                            force_abort = True
                    _close_or_abort_stream(io, stream^, force_abort)
                    return

                # Never block waiting for request N+1 while responses 0..N-1 are buffered!
                if batch_count > 0:
                    stop_batch = True
                    break

                if stop_token.stop_requested():
                    keep_alive = False
                    stop_batch = True
                    break

                var read_timeout: Optional[Duration]
                var is_idle_boundary = (
                    had_any_request and slab.readable_len() == 0
                )
                if is_idle_boundary:
                    read_timeout = config.idle_keepalive_timeout
                else:
                    if not header_dl_armed:
                        if case .some(hrt) = config.header_read_timeout:
                            header_dl = Deadline.after(io, hrt)
                            header_dl_armed = True
                    if header_dl_armed:
                        var rem_ns = header_dl.remaining_ns(io)
                        if rem_ns == 0:
                            if slab.readable_len() > 0:
                                _send_simple_error_and_close(
                                    io,
                                    stream,
                                    wbuf,
                                    date_cache,
                                    config,
                                    UInt16(408),
                                )
                            _close_or_abort_stream(io, stream^, force_abort)
                            return
                        read_timeout = Optional(Duration.ns(rem_ns))
                    else:
                        read_timeout = None

                slab.prepare_read()
                var n: Int
                try:
                    n = stream.read_with(
                        io,
                        slab.writable_span(),
                        read_timeout,
                        stop_token,
                    )
                except io_err:
                    if io_err == IoError.TIMED_OUT:
                        if not is_idle_boundary and slab.readable_len() > 0:
                            _send_simple_error_and_close(
                                io,
                                stream,
                                wbuf,
                                date_cache,
                                config,
                                UInt16(408),
                            )
                    elif (
                        io_err != IoError.STOPPED
                        and io_err != IoError.CANCELED
                        and io_err != IoError.EOF
                    ):
                        force_abort = True
                    _close_or_abort_stream(io, stream^, force_abort)
                    return

                if n == 0:
                    hit_eof = True
                else:
                    if case .some(sp) = stats:
                        sp[].bytes_read += UInt64(n)
                    slab.commit_read(n)
                    if not header_dl_armed:
                        if case .some(hrt) = config.header_read_timeout:
                            header_dl = Deadline.after(io, hrt)
                            header_dl_armed = True

            if stop_batch or not head_opt:
                break

            var head = head_opt.unsafe_take()
            had_any_request = True
            if case .some(sp) = stats:
                sp[].record_h1_request()

            # Deferred `Expect: 100-continue` (RFC 9110 §10.1.1):
            # Reject oversized Content-Length immediately with 413; otherwise defer
            # `HTTP/1.1 100 Continue` until the handler actually reads the body.
            var pending_100 = False
            if head.expect_100_continue:
                if case .some(cl) = head.content_length:
                    if cl > config.limits.max_body_bytes:
                        if wbuf.total_len() > 0:
                            try:
                                _flush_write_buf(
                                    io,
                                    stream,
                                    wbuf,
                                    _drain_flush_timeout(config, stop_token),
                                )
                            except:
                                wbuf.reset_after_write()
                                force_abort = True
                                _close_or_abort_stream(io, stream^, force_abort)
                                return
                        headers.clear()
                        _send_simple_error_and_close(
                            io, stream, wbuf, date_cache, config, UInt16(413)
                        )
                        _close_or_abort_stream(io, stream^, force_abort)
                        return
                if head.version == Version.HTTP_1_1:
                    if wbuf.total_len() > 0:
                        try:
                            _flush_write_buf(
                                io,
                                stream,
                                wbuf,
                                _drain_flush_timeout(config, stop_token),
                            )
                        except:
                            wbuf.reset_after_write()
                            force_abort = True
                            _close_or_abort_stream(io, stream^, force_abort)
                            return
                    if slab.readable_len() == 0:
                        pending_100 = True

            # Build Request (fast-path already-buffered fixed-length bodies as `Body.full`)
            body_state.aborted = False
            body_state.had_error = False
            var req_body = Body.empty()
            var used_stream_lease = False
            if head.has_body:
                var fast_buffered = False
                if (
                    not head.is_chunked
                    and not head.close_delimited
                    and not pending_100
                ):
                    if case .some(cl) = head.content_length:
                        if (
                            cl <= slab.readable_len()
                            and cl <= config.limits.max_unread_body_drain_bytes
                        ):
                            var full_data = slab.split_to(cl)
                            parser.finish_fixed_body_fast()
                            req_body = Body.full(full_data^)
                            fast_buffered = True
                if not fast_buffered:
                    var lease = lease_guard.get_or_alloc(
                        Pointer(to=stream).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        Pointer(to=slab).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        Pointer(to=body_state)
                        .unsafe_bitcast[NoneType]()
                        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                    )
                    var gen = lease[].begin_request(
                        pending_100_continue=pending_100,
                        read_timeout=config.body_read_timeout,
                        stop_token=stop_token,
                    )
                    used_stream_lease = True
                    var bs = BodyStream.from_h1_server_leased(
                        lease=lease,
                        gen=gen,
                        step_fn=_h1_server_body_step,
                        abort_fn=Optional[H1ServerAbortFn](
                            _h1_server_body_abort
                        ),
                    )
                    req_body = Body.stream(bs^)

            var is_head_req = head.method == Method.HEAD
            var is_connect_req = head.method == Method.CONNECT
            var may_upgrade = head.is_upgrade or is_connect_req

            # Preserve req.headers and req.extensions for UpgradeHandler.on_upgrade
            # with zero heap allocations on non-upgrade requests or NoopUpgradeHandler.
            var req_extensions = Extensions()
            var upgrade_capture = _ExtensionsUpgradeCapture()
            comptime if U != NoopUpgradeHandler:
                if may_upgrade:
                    saved_upgrade_headers.copy_from(headers)
                    if not spare_upgrade_ext._has_box():
                        _ = spare_upgrade_ext._ensure_box()
                    req_extensions = spare_upgrade_ext^
                    spare_upgrade_ext = Extensions()
                    upgrade_capture = req_extensions._create_upgrade_capture()

            var req = Request(
                method=head.method.copy(),
                uri=head.uri.copy(),
                version=head.version,
                headers=headers^,
                body=req_body^,
                extensions=req_extensions^,
                connection_info=conn_info.copy(),
            )
            headers = HeaderMap()

            var resp: Response
            var unused_100_continue = False
            var lease_io_errored = False
            try:
                var raw_resp = svc.call(
                    io, rebind_var[S.Request](req^), stop_token
                )
                if used_stream_lease:
                    var lease_flags = lease_guard.end_active()
                    unused_100_continue = lease_flags[0]
                    lease_io_errored = lease_flags[1]
                resp = rebind_var[Response](raw_resp^)
            except svc_err:
                comptime if U != NoopUpgradeHandler:
                    if may_upgrade:
                        saved_upgrade_headers.clear()
                if used_stream_lease:
                    _ = lease_guard.end_active()
                if wbuf.total_len() > 0:
                    try:
                        _flush_write_buf(
                            io,
                            stream,
                            wbuf,
                            _drain_flush_timeout(config, stop_token),
                        )
                    except:
                        wbuf.reset_after_write()
                        force_abort = True
                        _close_or_abort_stream(io, stream^, force_abort)
                        return
                var status_u16 = UInt16(500)
                comptime if S.Error == HttpError:
                    status_u16 = rebind[HttpError](svc_err).http_status_u16()
                _send_simple_error_and_close(
                    io,
                    stream,
                    wbuf,
                    date_cache,
                    config,
                    status_u16,
                    is_head=is_head_req,
                )
                _close_or_abort_stream(io, stream^, force_abort)
                return

            # Bounded unread request-body auto-drain before response framing
            var can_keep_alive = True
            if body_state.had_error or lease_io_errored:
                can_keep_alive = False
            elif unused_100_continue:
                # Handler rejected/returned without reading the body and we never
                # sent `100 Continue`; skip body drain and close cleanly per RFC 9110 §10.1.1.
                can_keep_alive = False
            elif head.has_body and not parser.is_done():
                can_keep_alive = _drain_unread_h1_body(
                    io,
                    stream,
                    slab,
                    parser,
                    hit_eof,
                    config.limits.max_unread_body_drain_bytes,
                    config.body_drain_timeout,
                    stop_token,
                )

            # Check Upgrade (101) / CONNECT (2xx)
            var is_upgrade_handoff = (
                resp.status == StatusCode.SWITCHING_PROTOCOLS
            ) or (is_connect_req and resp.status.is_success())

            if is_upgrade_handoff:
                if case .some(sp) = stats:
                    sp[].record_upgrade()
                # Flush any prior pipelined responses first
                if wbuf.total_len() > 0:
                    try:
                        _flush_write_buf(
                            io,
                            stream,
                            wbuf,
                            _drain_flush_timeout(config, stop_token),
                        )
                    except:
                        wbuf.reset_after_write()
                        force_abort = True
                        _close_or_abort_stream(io, stream^, force_abort)
                        return

                # Send upgrade / 200 CONNECT response headers
                if config.inject_date_header:
                    var dspan = date_cache.get_span(io)
                    H1Encoder.encode_response_head(
                        wbuf.scratch,
                        resp,
                        date_value=Optional(dspan),
                        is_head_request=False,
                        force_close=False,
                        auto_framing=False,
                    )
                else:
                    H1Encoder.encode_response_head(
                        wbuf.scratch,
                        resp,
                        is_head_request=False,
                        force_close=False,
                        auto_framing=False,
                    )
                wbuf.finish_scratch_into_chain()
                try:
                    _flush_write_buf(
                        io,
                        stream,
                        wbuf,
                        _drain_flush_timeout(config, stop_token),
                    )
                except:
                    wbuf.reset_after_write()
                    force_abort = True
                    _close_or_abort_stream(io, stream^, force_abort)
                    return

                var prebuf = (
                    slab.buf.split().freeze() if slab.readable_len()
                    > 0 else Bytes()
                )
                var upgraded = UpgradedIo(stream^, prebuf^)
                var req_meta = Request(
                    method=head.method.copy(),
                    uri=head.uri.copy(),
                    version=head.version,
                    headers=saved_upgrade_headers^,
                    extensions=upgrade_capture^.try_into_unique_extensions(),
                    connection_info=conn_info.copy(),
                )
                try:
                    upgrade_handler.on_upgrade(
                        io, upgraded^, req_meta^, resp^, stop_token
                    )
                except:
                    pass
                return

            comptime if U != NoopUpgradeHandler:
                if may_upgrade:
                    saved_upgrade_headers.clear()
                    var reclaimed = (
                        upgrade_capture^.try_into_unique_extensions()
                    )
                    if reclaimed._has_box():
                        reclaimed.clear()
                        spare_upgrade_ext = reclaimed^

            var resp_wants_close = _response_wants_close(resp)
            # RFC 9112 §6.1: Never emit Transfer-Encoding: chunked to HTTP/1.0 peers
            if (
                head.version == Version.HTTP_1_0
                and resp.body.is_stream()
                and not resp.headers.contains(HeaderId.CONTENT_LENGTH)
            ):
                resp.version = Version.HTTP_1_0
                resp_wants_close = True

            var should_close = (
                (not head.keep_alive)
                or (not can_keep_alive)
                or resp_wants_close
                or stop_token.stop_requested()
            )

            # Streaming response (`Body.Stream`) with 64 KiB write coalescing
            if resp.body.is_stream():
                if wbuf.total_len() > 0:
                    try:
                        _flush_write_buf(
                            io,
                            stream,
                            wbuf,
                            _drain_flush_timeout(config, stop_token),
                        )
                    except:
                        wbuf.reset_after_write()
                        force_abort = True
                        _close_or_abort_stream(io, stream^, force_abort)
                        return

                if config.inject_date_header:
                    var dspan = date_cache.get_span(io)
                    H1Encoder.encode_response_head(
                        wbuf.scratch,
                        resp,
                        date_value=Optional(dspan),
                        is_head_request=is_head_req,
                        force_close=should_close,
                        auto_framing=True,
                    )
                else:
                    H1Encoder.encode_response_head(
                        wbuf.scratch,
                        resp,
                        is_head_request=is_head_req,
                        force_close=should_close,
                        auto_framing=True,
                    )
                wbuf.finish_scratch_into_chain()

                if not is_head_req and not resp.status.must_omit_body():
                    var is_chunked = _response_is_chunked(resp) and (
                        resp.version != Version.HTTP_1_0
                    )
                    var bstream_opt = resp.body.take_stream()
                    var bstream = bstream_opt.unsafe_take()
                    var batch_bytes = config.limits.max_outbound_batch_bytes
                    if batch_bytes < 65536:
                        batch_bytes = 65536
                    var stream_done = False

                    while not stream_done:
                        # Greedily coalesce immediately-ready chunks (headers + chunks + 0\r\n\r\n)
                        # without ever blocking while data is buffered (zero added SSE latency).
                        var would_block = False
                        while wbuf.total_len() < batch_bytes:
                            var try_res: Tuple[UInt8, Optional[Bytes]]
                            try:
                                try_res = bstream.try_next_chunk()
                            except:
                                # Mid-stream error: flush any already-queued chunks (no 0\r\n\r\n)
                                # then abort TCP immediately!
                                if wbuf.total_len() > 0:
                                    try:
                                        _flush_write_buf(
                                            io,
                                            stream,
                                            wbuf,
                                            _drain_flush_timeout(
                                                config, stop_token
                                            ),
                                        )
                                    except:
                                        wbuf.reset_after_write()
                                bstream.abort()
                                _ = resp^
                                _close_or_abort_stream(io, stream^, True)
                                return
                            var kind = try_res[0]
                            if kind == TRY_CHUNK_DATA:
                                var chunk = try_res[1].unsafe_take()
                                if is_chunked:
                                    H1Encoder.encode_chunk(wbuf, chunk^)
                                else:
                                    wbuf.push_bytes(chunk^)
                            elif kind == TRY_CHUNK_EOF:
                                if is_chunked:
                                    var tr = bstream.take_trailers()
                                    H1Encoder.encode_chunk_end(wbuf, tr)
                                stream_done = True
                                break
                            else:
                                would_block = True
                                break

                        if wbuf.total_len() > 0:
                            var write_sz = wbuf.total_len()
                            try:
                                _flush_write_buf(
                                    io,
                                    stream,
                                    wbuf,
                                    _drain_flush_timeout(config, stop_token),
                                )
                            except:
                                wbuf.reset_after_write()
                                bstream.abort()
                                _ = resp^
                                _close_or_abort_stream(io, stream^, True)
                                return
                            if case .some(sp) = stats:
                                sp[].bytes_written += UInt64(write_sz)

                        if stream_done:
                            break

                        if would_block:
                            var chunk_opt: Optional[Bytes]
                            try:
                                chunk_opt = bstream.next_chunk(
                                    io, stop_token=stop_token
                                )
                            except:
                                bstream.abort()
                                _ = resp^
                                _close_or_abort_stream(io, stream^, True)
                                return
                            if not chunk_opt:
                                if is_chunked:
                                    var tr = bstream.take_trailers()
                                    H1Encoder.encode_chunk_end(wbuf, tr)
                                    var end_sz = wbuf.total_len()
                                    try:
                                        _flush_write_buf(
                                            io,
                                            stream,
                                            wbuf,
                                            _drain_flush_timeout(
                                                config, stop_token
                                            ),
                                        )
                                    except:
                                        wbuf.reset_after_write()
                                        _ = resp^
                                        _close_or_abort_stream(
                                            io, stream^, True
                                        )
                                        return
                                    if case .some(sp) = stats:
                                        sp[].bytes_written += UInt64(end_sz)
                                break
                            var chunk = chunk_opt.unsafe_take()
                            if is_chunked:
                                H1Encoder.encode_chunk(wbuf, chunk^)
                            else:
                                wbuf.push_bytes(chunk^)
                else:
                    var hdr_sz = wbuf.total_len()
                    try:
                        _flush_write_buf(
                            io,
                            stream,
                            wbuf,
                            _drain_flush_timeout(config, stop_token),
                        )
                    except:
                        wbuf.reset_after_write()
                        force_abort = True
                        _close_or_abort_stream(io, stream^, force_abort)
                        return
                    if case .some(sp) = stats:
                        sp[].bytes_written += UInt64(hdr_sz)
                    var drop_body = resp.take_body()
                    drop_body^.abort()

                _ = resp^
                if should_close:
                    keep_alive = False
                    stop_batch = True
                else:
                    parser.reset_for_request()
                    stop_batch = True
                continue

            # Replayable response (`Empty | Static | Full`) -> pipeline batch!
            if config.inject_date_header:
                var dspan = date_cache.get_span(io)
                H1Encoder.encode_response(
                    wbuf,
                    resp,
                    date_value=Optional(dspan),
                    is_head_request=is_head_req,
                    force_close=should_close,
                )
            else:
                H1Encoder.encode_response(
                    wbuf,
                    resp,
                    is_head_request=is_head_req,
                    force_close=should_close,
                )
            _ = resp^
            batch_count += 1

            if should_close:
                keep_alive = False
                stop_batch = True
            else:
                parser.reset_for_request()
                if (
                    batch_count >= config.limits.max_pipelined_requests
                    or wbuf.total_len()
                    >= config.limits.max_outbound_batch_bytes
                    or slab.readable_len() == 0
                ):
                    stop_batch = True

        # End of batch: flush accumulated responses once
        if wbuf.total_len() > 0:
            var flush_sz = wbuf.total_len()
            try:
                _flush_write_buf(
                    io,
                    stream,
                    wbuf,
                    _drain_flush_timeout(config, stop_token),
                )
            except:
                wbuf.reset_after_write()
                force_abort = True
                break
            if case .some(sp) = stats:
                sp[].bytes_written += UInt64(flush_sz)

    _close_or_abort_stream(io, stream^, force_abort)
