"""Tests for HTTP/1.1 server driver, `DateCache`, pipelining, chunked streaming, and TLS 1.3 ALPN `http/1.1`."""

from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import Io, SimProactor
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
)

from perno_http.body import Body, BodyEvent, BodyStream, H2BodySlot
from perno_http.date_cache import DateCache, format_imf_fixdate
from perno_http.error import HttpError, HttpErrorCode
from perno_http.experimental import HttpRuntimeStats
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server import HttpServer
from perno_http.server_config import LimitsConfig, ServerConfig
from perno_http.service import FnService, http_service_fn
from perno_http.status import StatusCode
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


# ===-----------------------------------------------------------------------===#
# Wire Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _text_resp(msg: String) -> Response:
    var b = Bytes.copy_from(msg.as_bytes())
    var resp = Response(status=StatusCode.OK, body=Body.full(b^))
    try:
        resp.headers.append("content-type", "text/plain; charset=utf-8")
    except:
        pass
    return resp^


def _noop_consume(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], n: Int):
    _ = ctx
    _ = n


def _noop_abort(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    _ = ctx


def _free_test_slot(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var p = ctx.unsafe_bitcast[H2BodySlot]()
    p.unsafe_deinit_pointee()
    dealloc(
        Allocation[H2BodySlot](
            unsafe_owned_ptr=p, layout=Layout[H2BodySlot].single()
        )
    )


@inline(.always)
def _req_path(ref req: Request) -> String:
    return String(from_utf8_lossy=req.uri.path().as_span())


def _send_str[I: Io](mut io: I, mut s: TcpStream, msg: String) raises:
    _ = s.send_all(io, msg.as_bytes())


def _recv_until[
    I: Io
](
    mut io: I, mut s: TcpStream, needle: String, max_bytes: Int = 65536
) raises -> String:
    var acc = List[UInt8]()
    var buf = List[UInt8](capacity=4096)
    buf.resize(4096, UInt8(0))
    while len(acc) < max_bytes:
        var cur = String(from_utf8_lossy=Span(acc))
        if cur.find(needle):
            return cur^
        var n = s.read(io, Span(buf))
        if n <= 0:
            break
        for i in range(n):
            acc.append(buf[i])
    return String(from_utf8_lossy=Span(acc))


def _recv_eof[I: Io](mut io: I, mut s: TcpStream) raises -> String:
    var acc = List[UInt8]()
    var buf = List[UInt8](capacity=4096)
    buf.resize(4096, UInt8(0))
    while True:
        var n = s.read(io, Span(buf))
        if n <= 0:
            break
        for i in range(n):
            acc.append(buf[i])
    return String(from_utf8_lossy=Span(acc))


def _make_tls_acceptor_h1() raises -> TlsAcceptor:
    var cert = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
    )
    var alpn = List[String]()
    alpn.append("http/1.1")
    var tcfg = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=alpn^,
    )
    var scfg = TlsServerConfig(cert^, tls_config=tcfg^)
    return TlsAcceptor(scfg^)


def _make_tls_connector_h1() raises -> TlsConnector:
    var store = RootCertStore.empty()
    _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var alpn = List[String]()
    alpn.append("http/1.1")
    var tcfg = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=alpn^,
    )
    var ccfg = TlsClientConfig(root_store=Optional(store^), tls_config=tcfg^)
    return TlsConnector(ccfg^)


# ===-----------------------------------------------------------------------===#
# DateCache Tests
# ===-----------------------------------------------------------------------===#


def _set_sim_wall_secs(
    mut io: FiberIo[SimProactor], target_secs: Int64, extra_ns: Int64 = 0
):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * 1_000_000_000 + extra_ns - cur)


struct _H1SrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _h1_srv_entry[
    S: Service & Copyable & Deinitable
](mut sio: FiberIo[SimProactor], var a: _H1SrvArg[S]) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        sio,
        a^.into_listener(),
        svcp[],
        dcp[],
        tok,
        usable_stack_bytes=256 * 1024,
    )


def test_date_cache_civil_calendar_and_1s_cache() raises:
    var buf = Array[UInt8, 29](fill=UInt8(0))
    format_imf_fixdate(0, buf)
    assert_equal(
        String(from_utf8_lossy=Span(buf)), "Thu, 01 Jan 1970 00:00:00 GMT"
    )

    # 2024-02-29 23:59:59 UTC (leap day) = 1709251199
    format_imf_fixdate(1709251199, buf)
    assert_equal(
        String(from_utf8_lossy=Span(buf)), "Thu, 29 Feb 2024 23:59:59 GMT"
    )

    # 2023-03-01 00:00:00 UTC (non-leap year after Feb 28) = 1677628800
    format_imf_fixdate(1677628800, buf)
    assert_equal(
        String(from_utf8_lossy=Span(buf)), "Wed, 01 Mar 2023 00:00:00 GMT"
    )

    def _entry(mut io: FiberIo[SimProactor]) raises:
        _set_sim_wall_secs(io, 1709251199)
        var dc = DateCache()
        var s1 = String(from_utf8_lossy=dc.get_span(io))
        assert_equal(s1, "Thu, 29 Feb 2024 23:59:59 GMT")
        assert_equal(dc.last_cached_epoch_sec().value(), UInt64(1709251199))

        # Advance 500ms within same second -> cached value remains identical
        io.proactor_ptr()[].advance_wall_clock_jump(500_000_000)
        var s2 = String(from_utf8_lossy=dc.get_span(io))
        assert_equal(s2, "Thu, 29 Feb 2024 23:59:59 GMT")

        # Advance past second boundary (500ms) -> rolls to 01 Mar 2024 00:00:00 GMT
        io.proactor_ptr()[].advance_wall_clock_jump(500_000_000)
        var hdr_line = String(from_utf8_lossy=dc.get_header_line_span(io))
        assert_equal(hdr_line, "date: Fri, 01 Mar 2024 00:00:00 GMT\r\n")

    _ = sim_run(_entry, seed=1, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# H1 Keep-Alive, Pipelining Batch-Flush, & HEAD
# ===-----------------------------------------------------------------------===#


def _echo_path_fn(var req: Request) -> Response:
    if req.method == Method.HEAD:
        var resp = Response.text("hello-world")
        _ = req^
        return resp^
    var body_str = String("path=", _req_path(req))
    _ = req^
    return _text_resp(body_str)


def test_h1_keepalive_pipelining_batch_and_head() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var limits = LimitsConfig()
        limits.max_pipelined_requests = 2
        var cfg = ServerConfig(limits=limits, inject_date_header=True)
        var srv = HttpServer(cfg^)
        var svc = http_service_fn(_echo_path_fn)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)

        var tok = stop_src.token()
        var sarg = _H1SrvArg[FnService](
            Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok,
        )
        grp.spawn(
            io,
            sarg^,
            _h1_srv_entry[FnService],
            usable_stack_bytes=256 * 1024,
        )

        var c = TcpStream.connect(io, addr)
        with c^.closing(io) as client:
            var reqs = String(
                "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nHEAD /two"
                " HTTP/1.1\r\nHost: localhost\r\n\r\nGET /three"
                " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            _send_str(io, client[], reqs)
            var wire = _recv_eof(io, client[])
            assert_true(Bool(wire.find("path=/one")))
            assert_true(Bool(wire.find("content-length: 11")))
            assert_false(Bool(wire.find("hello-world")))  # HEAD omitted body!
            assert_true(Bool(wire.find("path=/three")))
            assert_true(Bool(wire.find("connection: close")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=2, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Chunked Request + Trailers, Streaming Response + Trailers, Mid-Stream Error
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ChunkAndStreamService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var mode: Int  # 0=echo chunked+trailers, 1=stream resp+trailers, 2=mid-stream err

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        if self.mode == 0:
            var bstream = req.body.take_stream()
            var out = String("body=")
            if bstream:
                var bs = bstream.unsafe_take()
                while True:
                    var ch_opt: Optional[Bytes]
                    try:
                        ch_opt = bs.next_chunk(io)
                    except:
                        raise HttpError(
                            HttpErrorCode.PROTOCOL_ERROR, "chunk err"
                        )
                    if not ch_opt:
                        break
                    out += String(
                        from_utf8_lossy=ch_opt.unsafe_take().as_span()
                    )
                var tr = bs.take_trailers()
                if case .some(ref tmap) = tr:
                    if case .some(v) = tmap.get_span("x-digest"):
                        out += String(";digest=", String(from_utf8_lossy=v))
            _ = req^
            return _text_resp(out)
        elif self.mode == 1:
            _ = req^
            var tr = HeaderMap()
            try:
                tr.append("x-trailer", "done")
            except:
                pass
            var chunks = List[Bytes]()
            chunks.append(Bytes.copy_from("part1-".as_bytes()))
            chunks.append(Bytes.copy_from("part2".as_bytes()))
            var stream = BodyStream.from_chunks(chunks^, Optional(tr^))
            var resp = Response(status=StatusCode.OK, body=Body.stream(stream^))
            try:
                resp.headers.append("content-type", "text/plain")
            except:
                pass
            return resp^
        else:
            _ = req^
            var slot_alloc = alloc(Layout[H2BodySlot].single())
            var sp = slot_alloc^.unsafe_leak()
            var sp_opaque = sp.unsafe_bitcast[NoneType]().unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()

            def _mk_slot() {imm sp_opaque} -> H2BodySlot:
                return H2BodySlot(
                    capacity=4,
                    ctx=sp_opaque,
                    on_consume_fn=_noop_consume,
                    on_abort_fn=_noop_abort,
                    free_slot_fn=_free_test_slot,
                )

            sp.unsafe_write(init_with=_mk_slot)
            _ = sp[].channel.try_send(
                BodyEvent.data(Bytes.copy_from("partial".as_bytes()))
            )
            _ = sp[].channel.try_send(
                BodyEvent.err(
                    HttpError(HttpErrorCode.INTERNAL_ERROR, "upstream failed")
                )
            )
            var stream = BodyStream.from_h2_slot(sp, retain=False)
            return Response(status=StatusCode.OK, body=Body.stream(stream^))


def test_h1_chunked_req_stream_resp_and_midstream_abort() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var dc = DateCache()
        var cfg = ServerConfig()

        # Case 1: chunked request + trailers
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()

        var srv0 = HttpServer(cfg.copy())
        var svc0 = _ChunkAndStreamService(0)
        var arg0 = _H1SrvArg[_ChunkAndStreamService](
            Pointer(to=srv0).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            listener^,
            Pointer(to=svc0).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok,
        )
        grp.spawn(
            io,
            arg0^,
            _h1_srv_entry[_ChunkAndStreamService],
            usable_stack_bytes=256 * 1024,
        )
        var c0 = TcpStream.connect(io, addr)
        with c0^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /upload HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "Connection: close\r\n\r\n"
                    "5\r\nhello\r\n"
                    "6\r\n-world\r\n"
                    "0\r\nx-digest: sha256ok\r\n\r\n"
                ),
            )
            var wire0 = _recv_eof(io, client[])
            assert_true(Bool(wire0.find("body=hello-world;digest=sha256ok")))
        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

        # Case 2: Body.stream response auto-chunked with trailers
        var l1 = TcpListener.bind(io, SockAddr.localhost(0))
        var a1 = l1.local_addr()
        var ss1 = StopSource()
        var g1 = IoGroup.for_io(io)
        var t1 = ss1.token()
        var svc1 = _ChunkAndStreamService(1)
        var arg1 = _H1SrvArg[_ChunkAndStreamService](
            Pointer(to=srv0).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            l1^,
            Pointer(to=svc1).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            t1,
        )
        g1.spawn(
            io,
            arg1^,
            _h1_srv_entry[_ChunkAndStreamService],
            usable_stack_bytes=256 * 1024,
        )
        var c1 = TcpStream.connect(io, a1)
        with c1^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection:"
                    " close\r\n\r\n"
                ),
            )
            var wire1 = _recv_eof(io, client[])
            assert_true(Bool(wire1.find("transfer-encoding: chunked")))
            assert_true(Bool(wire1.find("6\r\npart1-\r\n")))
            assert_true(Bool(wire1.find("5\r\npart2\r\n")))
            assert_true(Bool(wire1.find("0\r\nx-trailer: done\r\n\r\n")))
        _ = ss1.request_stop(io.worker())
        _ = g1^.wait_all(io)

        # Case 3: Mid-stream error closes socket WITHOUT 0\r\n\r\n
        var l2 = TcpListener.bind(io, SockAddr.localhost(0))
        var a2 = l2.local_addr()
        var ss2 = StopSource()
        var g2 = IoGroup.for_io(io)
        var t2 = ss2.token()
        var svc2 = _ChunkAndStreamService(2)
        var arg2 = _H1SrvArg[_ChunkAndStreamService](
            Pointer(to=srv0).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            l2^,
            Pointer(to=svc2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            t2,
        )
        g2.spawn(
            io,
            arg2^,
            _h1_srv_entry[_ChunkAndStreamService],
            usable_stack_bytes=256 * 1024,
        )
        var c2 = TcpStream.connect(io, a2)
        with c2^.closing(io) as client:
            _send_str(
                io,
                client[],
                "GET /err HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            var wire2 = _recv_eof(io, client[])
            assert_true(Bool(wire2.find("7\r\npartial\r\n")))
            assert_false(Bool(wire2.find("0\r\n\r\n")))
        _ = ss2.request_stop(io.worker())
        _ = g2^.wait_all(io)
        _ = srv0^
        _ = svc0^
        _ = svc1^
        _ = svc2^
        _ = dc^
        _ = t1^
        _ = t2^

    _ = sim_run(_entry, seed=3, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Expect: 100-continue / 417, Unread Body Auto-Drain, & Service Error Mapping
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _DrainAndErrorService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        var p = _req_path(req)
        if p == "/read":
            var bstream = req.body.take_stream()
            var total = 0
            if bstream:
                var bs = bstream.unsafe_take()
                while True:
                    var ch_opt: Optional[Bytes]
                    try:
                        ch_opt = bs.next_chunk(io)
                    except:
                        break
                    if not ch_opt:
                        break
                    total += len(ch_opt.unsafe_take())
            _ = req^
            return _text_resp(String("read=", total))
        elif p == "/fail":
            _ = req^
            raise HttpError(HttpErrorCode.INTERNAL_ERROR, "boom")
        elif p == "/bad":
            _ = req^
            raise HttpError(HttpErrorCode.INVALID_HEADER_NAME, "bad input")
        _ = req^
        return _text_resp(String("ignored:", p))


def test_h1_expect_continue_unread_drain_and_errors() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var limits = LimitsConfig()
        limits.max_unread_body_drain_bytes = 64
        var cfg = ServerConfig(limits=limits)
        var srv = HttpServer(cfg^)
        var svc = _DrainAndErrorService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()

        var sarg = _H1SrvArg[_DrainAndErrorService](
            Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok,
        )
        grp.spawn(
            io,
            sarg^,
            _h1_srv_entry[_DrainAndErrorService],
            usable_stack_bytes=256 * 1024,
        )

        # 1. Expect: 100-continue -> receives 100 Continue, then sends body -> 200 OK
        var c1 = TcpStream.connect(io, addr)
        with c1^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /read HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Expect: 100-continue\r\n"
                    "Content-Length: 5\r\n\r\n"
                ),
            )
            var interim = _recv_until(io, client[], "\r\n\r\n")
            assert_true(Bool(interim.find("100 Continue")))
            _send_str(io, client[], "abcde")
            var resp1 = _recv_until(io, client[], "read=5")
            assert_true(Bool(resp1.find("200 OK")))

            # 2. Small unread body (10 <= 64) auto-drained -> keep-alive stays alive!
            _send_str(
                io,
                client[],
                (
                    "POST /ignore HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Content-Length: 10\r\n\r\n"
                    "0123456789"
                ),
            )
            var resp2 = _recv_until(io, client[], "ignored:/ignore")
            assert_false(Bool(resp2.find("connection: close")))

            # 3. Oversized unread body (128 > 64) -> server adds Connection: close
            var big = String()
            for _ in range(128):
                big += "x"
            _send_str(
                io,
                client[],
                String(
                    (
                        "POST /ignore HTTP/1.1\r\nHost:"
                        " localhost\r\nContent-Length: 128\r\n\r\n"
                    ),
                    big,
                ),
            )
            var resp5 = _recv_eof(io, client[])
            assert_true(Bool(resp5.find("ignored:/ignore")))
            assert_true(Bool(resp5.find("connection: close")))

        # 4. Error mapping (/bad -> 400, /fail -> 500) on fresh connections
        var c_bad = TcpStream.connect(io, addr)
        with c_bad^.closing(io) as client:
            _send_str(
                io,
                client[],
                "GET /bad HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            var resp3 = _recv_eof(io, client[])
            assert_true(Bool(resp3.find("400 Bad Request")))

        var c_fail = TcpStream.connect(io, addr)
        with c_fail^.closing(io) as client:
            _send_str(
                io,
                client[],
                "GET /fail HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            var resp4 = _recv_eof(io, client[])
            assert_true(Bool(resp4.find("500 Internal Server Error")))

        # 5. Unknown Expect value -> 417 Expectation Failed
        var c2 = TcpStream.connect(io, addr)
        with c2^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "GET /read HTTP/1.1\r\nHost: localhost\r\nExpect:"
                    " magic\r\n\r\n"
                ),
            )
            var resp6 = _recv_eof(io, client[])
            assert_true(Bool(resp6.find("417 Expectation Failed")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=4, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# TLS 1.3 ALPN "http/1.1" over SimProactor
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _TlsInfoEchoService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        var alpn = String("none")
        var is_tls = False
        if case .some(ref ci) = req.connection_info:
            is_tls = ci.is_tls()
            if case .some(ref p) = ci.alpn():
                alpn = p
        _ = req^
        return _text_resp(String("tls=", is_tls, ",alpn=", alpn))


def test_h1_tls13_alpn_http11() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        _set_sim_wall_secs(io, Int64(VALID_NOT_BEFORE_SECS + 10_000))
        var acc = _make_tls_acceptor_h1()
        var conn = _make_tls_connector_h1()
        var cfg = ServerConfig(tls_acceptor=Optional(acc^))
        var srv = HttpServer(cfg^)
        var svc = _TlsInfoEchoService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()

        var sarg = _H1SrvArg[_TlsInfoEchoService](
            Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok,
        )
        grp.spawn(
            io,
            sarg^,
            _h1_srv_entry[_TlsInfoEchoService],
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        var tls = conn.connect(io, tcp^, "localhost", addr.port())
        with tls^.closing(io) as client:
            client[].write_all(
                io,
                "GET /info HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " close\r\n\r\n".as_bytes(),
            )
            var out = List[UInt8]()
            var buf = List[UInt8](capacity=4096)
            buf.resize(4096, UInt8(0))
            while True:
                var n = client[].read(io, Span(buf))
                if n <= 0:
                    break
                for i in range(n):
                    out.append(buf[i])
            var txt = String(from_utf8_lossy=Span(out))
            assert_true(Bool(txt.find("tls=True,alpn=http/1.1")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=5, strict_fds=True)


@fieldwise_init
struct _Wave1H1Service(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var stashed_stream: MutPointer[
        Optional[BodyStream], MutUnsafeUntrackedOrigin
    ]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        var path = String(from_utf8_lossy=req.uri.path_span())
        if path == "/reject-continue":
            _ = req^
            return Response(
                status=StatusCode.UNAUTHORIZED,
                body=Body.from_static("nope"),
            )
        if path == "/accept-continue":
            var b = req.take_body().collect(io)
            _ = req^
            return Response(status=StatusCode.OK, body=Body.full(b^))
        if path == "/stream10":
            _ = req^
            var chunks = List[Bytes]()
            chunks.append(Bytes.from_static("raw-"))
            chunks.append(Bytes.from_static("http10"))
            var rs = BodyStream.from_chunks(chunks^)
            return Response(status=StatusCode.OK, body=Body.stream(rs^))
        if path == "/timeout-body":
            var bs_opt = req.body.take_stream()
            _ = req^
            if bs_opt:
                var bs = bs_opt.unsafe_take()
                try:
                    _ = bs.next_chunk(io, timeout=Optional(Duration.ms(20)))
                except err:
                    if err.code == HttpErrorCode.TIMEOUT:
                        return Response(
                            status=StatusCode.REQUEST_TIMEOUT,
                            body=Body.from_static("timed-out"),
                        )
                    raise err^
            return Response(status=StatusCode.OK, body=Body.from_static("ok"))
        if path == "/fast-full":
            var was_full = req.body.is_full()
            var data = req.take_body().collect(io)
            _ = req^
            var out = String(
                "full=",
                "1" if was_full else "0",
                ":",
                String(from_utf8_lossy=data.as_span()),
            )
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(out.as_bytes())),
            )
        if path == "/coalesce64k":
            _ = req^
            var chunks = List[Bytes]()
            var seg = List[UInt8](capacity=16384)
            seg.resize(16384, UInt8(ord("Z")))
            var b = Bytes.copy_from(Span(seg))
            for _ in range(4):
                chunks.append(b.copy())
            return Response(
                status=StatusCode.OK,
                body=Body.stream(BodyStream.from_chunks(chunks^)),
            )
        if path == "/stash":
            var bs_opt = req.body.take_stream()
            _ = req^
            if bs_opt:
                self.stashed_stream[] = Optional(bs_opt.unsafe_take())
            return Response(status=StatusCode.OK, body=Body.from_static("fast"))
        _ = req^
        return _text_resp(path)


struct _Wave1H1SrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_Wave1H1Service, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken
    var stats: MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_Wave1H1Service, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
        stats: MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin],
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()
        self.stats = stats

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _wave1_h1_srv_entry(
    mut sio: FiberIo[SimProactor], var a: _Wave1H1SrvArg
) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    var stp = a.stats
    srvp[].serve_listener(
        sio,
        a^.into_listener(),
        svcp[],
        dcp[],
        tok,
        usable_stack_bytes=256 * 1024,
        stats=Optional(stp),
    )


def test_h1_deferred_100_continue_http10_nonchunked_timeout_lease_and_stats() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig()
        cfg.limits.max_unread_body_drain_bytes = 64
        var srv = HttpServer(cfg^)
        var stashed: Optional[BodyStream] = None
        var svc = _Wave1H1Service(
            Pointer(to=stashed).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        var dc = DateCache()
        var stats = HttpRuntimeStats()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        grp.spawn(
            io,
            _Wave1H1SrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
                Pointer(to=stats).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _wave1_h1_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        # 1. Deferred Expect: 100-continue rejected by handler -> NO 100 Continue emitted!
        var c1 = TcpStream.connect(io, addr)
        with c1^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /reject-continue HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Expect: 100-continue\r\n"
                    "Content-Length: 100\r\n\r\n"
                ),
            )
            var r1 = _recv_eof(io, client[])
            assert_false(Bool(r1.find("100 Continue")))
            assert_true(Bool(r1.find("401 Unauthorized")))
            assert_true(Bool(r1.find("connection: close")))

        # 2. Deferred Expect: 100-continue read by handler -> 100 Continue emitted on read!
        var c2 = TcpStream.connect(io, addr)
        with c2^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /accept-continue HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Expect: 100-continue\r\n"
                    "Content-Length: 5\r\n"
                    "Connection: close\r\n\r\n"
                ),
            )
            var pre = _recv_until(io, client[], "100 Continue\r\n\r\n")
            assert_true(Bool(pre.find("100 Continue")))
            _send_str(io, client[], "hello")
            var r2 = _recv_eof(io, client[])
            assert_true(Bool(r2.find("200 OK")))
            assert_true(Bool(r2.find("hello")))

        # 3. HTTP/1.0 streaming response -> raw EOF-delimited, NO chunked framing!
        var c3 = TcpStream.connect(io, addr)
        with c3^.closing(io) as client:
            _send_str(
                io,
                client[],
                "GET /stream10 HTTP/1.0\r\nHost: localhost\r\n\r\n",
            )
            var r3 = _recv_eof(io, client[])
            assert_true(Bool(r3.find("200 OK")))
            assert_false(Bool(r3.find("transfer-encoding")))
            assert_true(Bool(r3.find("\r\n\r\nraw-http10")))

        # 4. BodyStream.next_chunk(io, timeout=20ms) times out on stalled body
        # even when Content-Length (32) <= max_unread_body_drain_bytes (64),
        # and does NOT stall for body_drain_timeout (5s) after returning 408!
        var t4_start = io.io_now_ns()
        var c4 = TcpStream.connect(io, addr)
        with c4^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /timeout-body HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Content-Length: 32\r\n\r\n"
                ),
            )
            var r4 = _recv_eof(io, client[])
            assert_true(Bool(r4.find("408 Request Timeout")))
            assert_true(Bool(r4.find("timed-out")))
            assert_true(Bool(r4.find("connection: close")))
        assert_true(
            io.io_now_ns() - t4_start < Duration.ms(500).as_ns(),
            "stalled body timeout must not incur 5s unread-body drain stall",
        )

        # 5. Buffered fixed-length request body delivered as Body.full + 64 KiB coalesced stream
        var c4b = TcpStream.connect(io, addr)
        with c4b^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /fast-full HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Content-Length: 7\r\n\r\n"
                    "payload"
                ),
            )
            var r4b = _recv_until(io, client[], "full=1:payload")
            assert_true(Bool(r4b.find("200 OK")))

            _send_str(
                io,
                client[],
                (
                    "GET /coalesce64k HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Connection: close\r\n\r\n"
                ),
            )
            var r4c = _recv_eof(io, client[])
            assert_true(Bool(r4c.find("200 OK")))
            assert_true(Bool(r4c.find("transfer-encoding: chunked")))
            assert_true(Bool(r4c.find("\r\n0\r\n\r\n")))
            assert_true(r4c.byte_length() >= 65536)

        # 6. Escaped H1 BodyStream lease safety (zero UAF after connection exits!)
        var c5 = TcpStream.connect(io, addr)
        with c5^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /stash HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Content-Length: 500\r\n\r\n"
                ),
            )
            var r5 = _recv_eof(io, client[])
            assert_true(Bool(r5.find("fast")))

        # Wait for connection fiber to finish teardown completely
        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

        # Verify HttpRuntimeStats counters!
        assert_equal(stats.connections_accepted, UInt64(6))
        assert_equal(stats.connections_closed, UInt64(6))
        assert_equal(stats.active_connections, UInt64(0))
        assert_equal(stats.h1_requests, UInt64(7))
        assert_true(stats.bytes_read > UInt64(0))
        assert_true(stats.bytes_written > UInt64(0))

        # Reading from escaped H1 BodyStream AFTER connection teardown MUST cleanly raise CONNECTION_CLOSED!
        assert_true(Bool(stashed))
        var escaped = stashed.unsafe_take()
        var got_closed = False
        try:
            _ = escaped.next_chunk(io)
        except err:
            got_closed = err.code == HttpErrorCode.CONNECTION_CLOSED
        assert_true(got_closed)
        _ = escaped^

        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=6, strict_fds=True)


@fieldwise_init
struct _BodyIdleTimeoutService(Copyable, Deinitable, Movable, Service):
    """Collects streaming request bodies WITHOUT a manual per-call timeout, relying on ServerConfig.body_read_timeout.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        try:
            var data = req.take_body().collect(io)
            _ = req^
            return Response(status=StatusCode.OK, body=Body.full(data^))
        except err:
            _ = req^
            if err.code == HttpErrorCode.TIMEOUT:
                return Response(
                    status=StatusCode.REQUEST_TIMEOUT,
                    body=Body.from_static("idle-body-timeout"),
                )
            return Response(
                status=StatusCode.BAD_REQUEST,
                body=Body.from_static("other-error"),
            )


struct _BodyTimeoutSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_BodyIdleTimeoutService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_BodyIdleTimeoutService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _body_timeout_srv_entry(
    mut io: FiberIo[SimProactor], var a: _BodyTimeoutSrvArg
) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        tok,
        usable_stack_bytes=256 * 1024,
    )


def test_h1_server_config_body_read_timeout_enforced() raises:
    """P2-11a: ServerConfig.body_read_timeout bounds idle H1 streaming body reads.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig(
            header_read_timeout=Optional(Duration.secs(10)),
            body_read_timeout=Optional(Duration.ms(150)),
            body_drain_timeout=Optional(Duration.secs(5)),
        )
        var srv = HttpServer(cfg^)
        var svc = _BodyIdleTimeoutService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _BodyTimeoutSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _body_timeout_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        # 1. Chunked request that sends 1 chunk then stalls -> hits body_read_timeout (~150ms)
        var t0 = io.io_now_ns()
        var c1 = TcpStream.connect(io, addr)
        with c1^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /slow-chunked HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Transfer-Encoding: chunked\r\n\r\n"
                    "5\r\nhello\r\n"
                ),
            )
            var r1 = _recv_eof(io, client[])
            assert_true(Bool(r1.find("408 Request Timeout")), r1)
            assert_true(Bool(r1.find("idle-body-timeout")), r1)
            assert_true(Bool(r1.find("connection: close")), r1)
        var elapsed_ns = io.io_now_ns() - t0
        assert_true(
            elapsed_ns >= Duration.ms(140).as_ns()
            and elapsed_ns < Duration.secs(2).as_ns(),
            String("expected ~150ms body_read_timeout, got ns=", elapsed_ns),
        )

        # 2. Normal chunked request arriving before timeout succeeds cleanly
        var c2 = TcpStream.connect(io, addr)
        with c2^.closing(io) as client:
            _send_str(
                io,
                client[],
                (
                    "POST /ok-chunked HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "Connection: close\r\n\r\n"
                    "5\r\nhello\r\n0\r\n\r\n"
                ),
            )
            var r2 = _recv_eof(io, client[])
            assert_true(Bool(r2.find("200 OK")), r2)
            assert_true(Bool(r2.find("hello")), r2)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=11, strict_fds=True)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
