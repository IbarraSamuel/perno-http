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
from std.reflection import reflect

from perno.bytes import Bytes
from perno.core.combinators import WithStopToken
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.fiber.executor import FiberIo
from perno.io.tcp import RecvTimeoutSender, TcpStream
from perno.io.traits import Deadline, Io, ProactorIo
from perno.proactor import (
    EpollProactor,
    IoUringProactor,
    KqueueProactor,
    NoopProactor,
    SimProactor,
)
from perno.service import Service
from perno_tls.maybe_tls import MaybeTlsStream
from perno_http._compat import rebind_var
from perno_http.body import (
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
    Body,
    BodyEvent,
    BodyStream,
    H1ServerAbortFn,
)
from perno_http.connection_info import ArcConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.error import HttpError, HttpErrorCode
from perno_http.extensions import Extensions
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
# Transport Read Helper (Timeout + StopToken, Zero Alloc)
# ===-----------------------------------------------------------------------===#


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


def _h1_stream_read_with[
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


# ===-----------------------------------------------------------------------===#
# Mode B (`H1ServerStream`) Callbacks
# ===-----------------------------------------------------------------------===#


struct _H1ServerBodyState(Defaultable, Deinitable, Movable):
    var parser: MutPointer[H1Parser, MutUntrackedOrigin]
    var aborted: Bool
    var had_error: Bool

    def __init__(out self):
        self.parser = MutPointer[H1Parser, MutUntrackedOrigin].unsafe_dangling()
        self.aborted = False
        self.had_error = False

    def __init__(out self, parser: MutPointer[H1Parser, MutUntrackedOrigin]):
        self.parser = parser
        self.aborted = False
        self.had_error = False


def _h1_server_body_step(
    state_opaque: MutOpaquePointer[MutUntrackedOrigin],
    slab_ptr: MutPointer[ConnReadSlab, MutUntrackedOrigin],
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


def _h1_server_body_abort(state_opaque: MutOpaquePointer[MutUntrackedOrigin]):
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
](mut io: I, var stream: MaybeTlsStream[TcpStream], force_abort: Bool):
    if force_abort or stream.is_poisoned():
        stream^.abort(io)
    else:
        try:
            stream^.close(io)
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
            n = _h1_stream_read_with(
                stream, io, slab.writable_span(), rem_timeout, stop_token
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
    conn_info: ArcConnectionInfo,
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
    conn_info: ArcConnectionInfo,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    mut upgrade_handler: U,
    stop_token: StopToken = StopToken(),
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
    )


def serve_h1_connection_with_slab[
    I: Io,
    S: Service,
    U: UpgradeHandler,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    conn_info: ArcConnectionInfo,
    var initial_slab: ConnReadSlab,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    mut upgrade_handler: U,
    stop_token: StopToken = StopToken(),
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
    var body_state = _H1ServerBodyState(
        Pointer(to=parser).unsafe_origin_cast[MutUntrackedOrigin]()
    )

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
                    n = _h1_stream_read_with(
                        stream,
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
                    slab.commit_read(n)
                    if not header_dl_armed:
                        if case .some(hrt) = config.header_read_timeout:
                            header_dl = Deadline.after(io, hrt)
                            header_dl_armed = True

            if stop_batch or not head_opt:
                break

            var head = head_opt.unsafe_take()
            had_any_request = True

            # Handle Expect: 100-continue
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
                    H1Encoder.encode_100_continue(wbuf)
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

            # Build Request
            body_state.aborted = False
            body_state.had_error = False
            var req_body: Body
            if head.has_body:
                var bs = BodyStream.from_h1_server(
                    stream_ptr=Pointer(to=stream).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ](),
                    slab_ptr=Pointer(to=slab).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ](),
                    state_ptr=Pointer(to=body_state)
                    .unsafe_bitcast[NoneType]()
                    .unsafe_origin_cast[MutUntrackedOrigin](),
                    step_fn=_h1_server_body_step,
                    abort_fn=Optional[H1ServerAbortFn](_h1_server_body_abort),
                )
                req_body = Body.stream(bs^)
            else:
                req_body = Body.empty()

            var req = Request(
                method=head.method.copy(),
                uri=head.uri.copy(),
                version=head.version,
                headers=headers^,
                body=req_body^,
                extensions=Extensions(),
                connection_info=Optional(conn_info.copy()),
            )
            headers = HeaderMap()

            var is_head_req = head.method == Method.HEAD
            var is_connect_req = head.method == Method.CONNECT

            var resp: Response
            try:
                var raw_resp = svc.call(
                    io, rebind_var[S.Request](req^), stop_token
                )
                resp = rebind_var[Response](raw_resp^)
            except svc_err:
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
            if body_state.had_error:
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
                    connection_info=Optional(conn_info.copy()),
                )
                try:
                    upgrade_handler.on_upgrade(
                        io, upgraded^, req_meta^, resp^, stop_token
                    )
                except:
                    pass
                return

            var resp_wants_close = _response_wants_close(resp)
            var should_close = (
                (not head.keep_alive)
                or (not can_keep_alive)
                or resp_wants_close
                or stop_token.stop_requested()
            )

            # Streaming response (`Body.Stream`)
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

                if not is_head_req and not resp.status.must_omit_body():
                    var is_chunked = _response_is_chunked(resp)
                    var bstream_opt = resp.body.take_stream()
                    var bstream = bstream_opt.unsafe_take()
                    while True:
                        var chunk_opt: Optional[Bytes]
                        try:
                            chunk_opt = bstream.next_chunk(io)
                        except:
                            # Mid-stream error after headers flushed: abort TCP immediately
                            # without writing `0\r\n\r\n` terminator!
                            bstream.abort()
                            _ = resp^
                            _close_or_abort_stream(io, stream^, True)
                            return
                        if not chunk_opt:
                            break
                        var chunk = chunk_opt.unsafe_take()
                        if is_chunked:
                            H1Encoder.encode_chunk(wbuf, chunk^)
                        else:
                            wbuf.push_bytes(chunk^)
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
                    if is_chunked:
                        var tr = bstream.take_trailers()
                        H1Encoder.encode_chunk_end(wbuf, tr)
                        try:
                            _flush_write_buf(
                                io,
                                stream,
                                wbuf,
                                _drain_flush_timeout(config, stop_token),
                            )
                        except:
                            wbuf.reset_after_write()
                            _ = resp^
                            _close_or_abort_stream(io, stream^, True)
                            return
                else:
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

    _close_or_abort_stream(io, stream^, force_abort)
