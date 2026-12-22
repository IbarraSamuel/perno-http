"""Integration & behavioral tests for `HttpClient`, `ClientConnection`, pooling, single-flight coalescing, ALPN fallback, GOAWAY eviction, stale socket detection, retry safety, unread-body drain/eviction/`RST_STREAM(CANCEL)`, and opt-in redirects."""

from std.collections import List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import (
    Io,
    IoGroup,
    Proactor,
    Runtime,
    SimProactor,
    with_default_runtime,
)
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    SessionCacheConfig,
    SessionCacheMode,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
)

from perno_http import (
    ArcConnectionInfo,
    Body,
    BodyChannel,
    BodyStream,
    ClientBuilder,
    ClientConfig,
    ClientConnection,
    DateCache,
    H2ErrorCode,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    HttpClient,
    HttpError,
    HttpErrorCode,
    HttpServer,
    LimitsConfig,
    Method,
    PoolKey,
    RedirectPolicy,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
    Version,
    http_service_fn,
)
from perno_http._compat import rebind_var
from perno_http.spi import (
    H2_FRAME_HEADER_LEN,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2Setting,
    HpackDecoder,
    HpackEncoder,
    HpackPseudoHeaders,
    encode_data_frame_header,
    encode_goaway,
    encode_headers_and_continuations,
    encode_settings_ack,
    encode_settings_frame,
)
from perno_http.spi.simd_scan import H2_CLIENT_PREFACE
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * Int64(1_000_000_000) - cur)


def _make_tls_acceptor(
    alpn_protos: List[String],
) raises -> TlsAcceptor:
    var chain = server_chain_pem()
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(chain.as_bytes(), SERVER_KEY_PEM.as_bytes()),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn_protos.copy(),
        ),
    )
    return TlsAcceptor(cfg^)


def _make_tls_connector(
    alpn_protos: List[String],
) raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn_protos.copy(),
        ),
    )
    return TlsConnector(cfg^)


def _call_service[
    I: Io, S: Service
](mut io: I, mut svc: S, var req: Request) raises -> Response where (
    S.Request == Request and S.Response == Response and S.Error == HttpError
):
    try:
        var raw = svc.call(io, rebind_var[S.Request](req^), StopToken())
        return rebind_var[Response](raw^)
    except err:
        var herr = rebind_var[HttpError](err^)
        raise Error(String(herr))


def _read_exact_tcp[
    I: Io
](mut io: I, mut s: TcpStream, count: Int) raises -> List[UInt8]:
    var out = List[UInt8](capacity=count)
    out.resize(count, UInt8(0))
    var off = 0
    while off < count:
        var n = s.read(
            io, Span(out).unsafe_subspan(offset=off, length=count - off)
        )
        if n <= 0:
            raise IoError.EOF.to_error()
        off += n
    return out^


def _read_h2_frame[
    I: Io
](mut io: I, mut s: TcpStream) raises -> Tuple[H2FrameHeader, List[UInt8]]:
    var hbuf = _read_exact_tcp(io, s, H2_FRAME_HEADER_LEN)
    var hdr = H2FrameHeader.decode(Span(hbuf))
    var payload = List[UInt8]()
    if hdr.length > 0:
        payload = _read_exact_tcp(io, s, Int(hdr.length))
    return (hdr, payload^)


# ===-----------------------------------------------------------------------===#
# Shared Test Service & Server Spawn Helpers
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ClientTestService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var accept_count: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var redirect_port: UInt16
    var alt_port: UInt16

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        var path = String(from_utf8_lossy=req.uri.path().as_span())
        var query = String()
        if case .some(ref q) = req.uri.query():
            query = String(from_utf8_lossy=q.as_span())

        if path == "/peer":
            var pport = UInt16(0)
            if case .some(ref ci) = req.connection_info:
                pport = ci.peer_addr().port()
            _ = req^
            var msg = String("port=", pport)
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(msg.as_bytes())),
            )

        if path == "/slow":
            var b = req.take_body()
            _ = b^.collect(io)
            try:
                io.sleep(Duration.ms(15))
            except:
                pass
            var pport = UInt16(0)
            if case .some(ref ci) = req.connection_info:
                pport = ci.peer_addr().port()
            _ = req^
            var msg = String("slow:", pport)
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(msg.as_bytes())),
            )

        if path == "/version":
            var ver_str = String(req.version)
            var alpn_str = String("none")
            if case .some(ref ci) = req.connection_info:
                if case .some(ref a) = ci.alpn():
                    alpn_str = a
            _ = req^
            var msg = String(ver_str, "|", alpn_str)
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(msg.as_bytes())),
            )

        if path == "/small-stream":
            _ = req^
            var chunks = List[Bytes]()
            chunks.append(Bytes.from_static("tiny-"))
            chunks.append(Bytes.from_static("chunk"))
            var bs = BodyStream.from_chunks(chunks^)
            return Response(status=StatusCode.OK, body=Body.stream(bs^))

        if path == "/large-stream":
            _ = req^
            var chunks = List[Bytes]()
            var big = List[UInt8](capacity=2048)
            big.resize(2048, UInt8(ord("X")))
            chunks.append(Bytes.copy_from(Span(big)))
            chunks.append(Bytes.copy_from(Span(big)))
            var bs = BodyStream.from_chunks(chunks^)
            return Response(status=StatusCode.OK, body=Body.stream(bs^))

        if path == "/redir-big-body":
            _ = req^
            var chunks = List[Bytes]()
            var big = List[UInt8](capacity=2048)
            big.resize(2048, UInt8(ord("R")))
            chunks.append(Bytes.copy_from(Span(big)))
            chunks.append(Bytes.copy_from(Span(big)))
            var r = Response(
                status=StatusCode.FOUND,
                body=Body.stream(BodyStream.from_chunks(chunks^)),
            )
            r.headers.append("location", "/final")
            return r^

        if path == "/redir-302":
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            r.headers.append("location", "/final")
            return r^

        if path == "/redir-rel-dir":
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            r.headers.append("location", "sub/target?k=v")
            return r^

        if path == "/dir/start":
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            r.headers.append("location", "nested?x=1")
            return r^

        if path == "/dir/nested" and query != "q=only":
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            r.headers.append("location", "?q=only")
            return r^

        if path == "/redir-proto-rel":
            var rp = self.redirect_port
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            var loc = String("//127.0.0.1:", rp, "/final")
            r.headers.append(HeaderId.LOCATION, Bytes.copy_from(loc.as_bytes()))
            return r^

        if path == "/redir-301-post":
            _ = req^
            var r = Response(status=StatusCode.MOVED_PERMANENTLY)
            r.headers.append("location", "/echo-method")
            return r^

        if path == "/redir-303-put":
            _ = req^
            var r = Response(status=StatusCode.SEE_OTHER)
            r.headers.append("location", "/echo-method")
            return r^

        if path == "/redir-307-post":
            _ = req^
            var r = Response(status=StatusCode.TEMPORARY_REDIRECT)
            r.headers.append("location", "/echo-method")
            return r^

        if path == "/redir-308-post":
            _ = req^
            var r = Response(status=StatusCode.PERMANENT_REDIRECT)
            r.headers.append("location", "/echo-method")
            return r^

        if path == "/redir-loop":
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            r.headers.append("location", "/redir-loop")
            return r^

        if path == "/redir-downgrade":
            var ap = self.alt_port
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            var loc = String("http://127.0.0.1:", ap, "/final")
            r.headers.append(HeaderId.LOCATION, Bytes.copy_from(loc.as_bytes()))
            return r^

        if path == "/redir-same-origin":
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            r.headers.append("location", "/check-creds")
            return r^

        if path == "/redir-cross-origin":
            var ap = self.alt_port
            _ = req^
            var r = Response(status=StatusCode.FOUND)
            var loc = String("http://127.0.0.1:", ap, "/check-creds")
            r.headers.append(HeaderId.LOCATION, Bytes.copy_from(loc.as_bytes()))
            return r^

        if path == "/check-creds":
            var auth = String("none")
            if case .some(v) = req.headers.get_span(HeaderId.AUTHORIZATION):
                auth = String(from_utf8_lossy=v)
            var pauth = String("none")
            if case .some(v) = req.headers.get_span(
                HeaderId.PROXY_AUTHORIZATION
            ):
                pauth = String(from_utf8_lossy=v)
            var cookie = String("none")
            if case .some(v) = req.headers.get_span(HeaderId.COOKIE):
                cookie = String(from_utf8_lossy=v)
            var host = String("none")
            if case .some(v) = req.headers.get_span(HeaderId.HOST):
                host = String(from_utf8_lossy=v)
            _ = req^
            var msg = String(
                "auth=",
                auth,
                ",pauth=",
                pauth,
                ",cookie=",
                cookie,
                ",host=",
                host,
            )
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(msg.as_bytes())),
            )

        if path == "/echo-method":
            var m = String(req.method)
            var b = req.take_body()
            var body_bytes = b^.collect(io)
            var bstr = String(from_utf8_lossy=body_bytes.as_span())
            var has_ct = req.headers.contains(HeaderId.CONTENT_TYPE)
            var has_cl = req.headers.contains(HeaderId.CONTENT_LENGTH)
            _ = req^
            var msg = String(
                "m=",
                m,
                ",body=",
                bstr,
                ",ct=",
                has_ct,
                ",cl=",
                has_cl,
            )
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(msg.as_bytes())),
            )

        if path == "/final":
            _ = req^
            return Response(
                status=StatusCode.OK,
                body=Body.from_static("reached-final"),
            )

        _ = req^
        var resp_str = (
            String(path, "?", query) if query.byte_length() > 0 else path
        )
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(resp_str.as_bytes())),
        )


struct _SrvListenArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var l: TcpListener
    var svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var l: TcpListener,
        svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.l = l^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.l^


def _srv_listen_entry(
    mut io: FiberIo[SimProactor], var a: _SrvListenArg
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


# ===-----------------------------------------------------------------------===#
# Test 1: HttpClient as Service, ClosingClient/ClientHandle, ClientConnection
# ===-----------------------------------------------------------------------===#


def test_client_service_and_direct_client_connection() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acc_cnt = 0
        var srv = HttpServer(ServerConfig())
        var svc = _ClientTestService(
            Pointer(to=acc_cnt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            UInt16(0),
            UInt16(0),
        )
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SrvListenArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_listen_entry,
            usable_stack_bytes=256 * 1024,
        )

        # 1. HttpClient as perno.service.Service + ClosingClient + ClientHandle
        var cli = ClientBuilder().http1_only().build_local(io)
        with cli^.closing(io) as c:
            var url = String("http://127.0.0.1:", addr.port(), "/echo-method")
            var r_svc = _call_service(
                io,
                c[],
                Request(
                    method=Method.PUT,
                    uri=Uri.parse(Bytes.copy_from(url.as_bytes())),
                    body=Body.from_static("svc-body"),
                ),
            )
            assert_equal(r_svc.status, StatusCode.OK)
            var rb = r_svc.take_body().collect(io)
            assert_true(
                "m=PUT,body=svc-body" in String(from_utf8_lossy=rb.as_span())
            )
            var r_post = c.post(io, url, Body.from_static("post-data"))
            assert_equal(r_post.status, StatusCode.OK)
            var pb = r_post.take_body().collect(io)
            assert_true(
                "m=POST,body=post-data" in String(from_utf8_lossy=pb.as_span())
            )

        # 2. Direct ClientConnection + ClosingClientConnection + ClientConnectionHandle (H1.1)
        var tcp1 = TcpStream.connect(io, addr)
        var cc_h1 = ClientConnection.handshake(
            io, MaybeTlsStream[TcpStream].plain(tcp1^), is_h2=Optional(False)
        )
        with cc_h1^.closing(io) as ch:
            assert_false(ch.is_h2())
            assert_true(ch.is_usable(io))
            var r1 = ch.get(io, "http://127.0.0.1/version")
            assert_equal(r1.status, StatusCode.OK)
            var b1 = r1.take_body().collect(io)
            assert_equal(String(from_utf8_lossy=b1.as_span()), "HTTP/1.1|none")
            var r2 = _call_service(
                io,
                ch[],
                Request(
                    method=Method.POST,
                    uri=Uri.from_static("http://127.0.0.1/echo-method"),
                    body=Body.from_static("direct"),
                ),
            )
            var b2 = r2.take_body().collect(io)
            assert_true(
                "m=POST,body=direct" in String(from_utf8_lossy=b2.as_span())
            )

        # 3. Direct ClientConnection over h2c (H2)
        var tcp2 = TcpStream.connect(io, addr)
        var cc_h2 = ClientConnection.handshake_h2(
            io, MaybeTlsStream[TcpStream].plain(tcp2^)
        )
        with cc_h2^.closing(io) as ch2:
            assert_true(ch2.is_h2())
            assert_true(ch2.is_usable(io))
            var rh2 = ch2.get(io, "http://127.0.0.1/version")
            assert_equal(rh2.status, StatusCode.OK)
            assert_equal(rh2.version, Version.HTTP_2_0)
            var bh2 = rh2.take_body().collect(io)
            assert_equal(String(from_utf8_lossy=bh2.as_span()), "HTTP/2.0|none")

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=101, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 2: H1.1 LIFO Idle Pool Reuse & Bounded Unread-Body Drain / Eviction
# ===-----------------------------------------------------------------------===#


struct _LifoReqArg(Deinitable, Movable):
    var client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin]
    var url: String
    var out_port: MutPointer[String, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
        url: String,
        out_port: MutPointer[String, MutUnsafeUntrackedOrigin],
    ):
        self.client = client
        self.url = url
        self.out_port = out_port


def _lifo_req_task(mut io: FiberIo[SimProactor], var a: _LifoReqArg) raises:
    var r = a.client[].get(io, a.url)
    var b = r.take_body().collect(io)
    a.out_port[] = String(from_utf8_lossy=b.as_span())


def test_h1_lifo_pool_reuse_and_unread_body_drain_vs_eviction() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var acc_cnt = 0
        var srv = HttpServer(ServerConfig())
        var svc = _ClientTestService(
            Pointer(to=acc_cnt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            UInt16(0),
            UInt16(0),
        )
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SrvListenArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_listen_entry,
            usable_stack_bytes=256 * 1024,
        )

        # Configure small max_unread_body_drain_bytes=1024 for drain vs eviction check
        var cli = (
            ClientBuilder()
            .http1_only()
            .max_unread_body_drain_bytes(1024)
            .build_local(io)
        )
        var key = PoolKey(False, "127.0.0.1", addr.port())
        with cli^.closing(io) as c:
            # 1. Two concurrent slow requests open 2 connections: A and B.
            var slow_url = String("http://127.0.0.1:", addr.port(), "/slow")
            var p1 = String()
            var p2 = String()
            var cgrp = IoGroup.for_io(io)
            cgrp.spawn(
                io,
                _LifoReqArg(
                    c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                    slow_url,
                    Pointer(to=p1).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                ),
                _lifo_req_task,
                usable_stack_bytes=256 * 1024,
            )
            # Yield briefly so p1 enters slow sleep first, then p2 finishes second (LIFO top!)
            io.sleep(Duration.ms(5))
            cgrp.spawn(
                io,
                _LifoReqArg(
                    c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                    slow_url,
                    Pointer(to=p2).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                ),
                _lifo_req_task,
                usable_stack_bytes=256 * 1024,
            )
            cgrp^.wait_all_raising(io)
            assert_equal(c.total_conns(), 2)
            assert_equal(c[].idle_count_for(key), 2)
            assert_true(p1 != p2)

            # Next sequential request must reuse p2 (most recently returned = LIFO top)
            var peer_url = String("http://127.0.0.1:", addr.port(), "/peer")
            var r_reuse = c.get(io, peer_url)
            var b_reuse = r_reuse.take_body().collect(io)
            var reused_port = String(from_utf8_lossy=b_reuse.as_span())
            assert_equal(
                reused_port.replace("port=", ""),
                p2.replace("slow:", ""),
            )
            assert_equal(c[].idle_count_for(key), 2)

            # 2. Small unread stream body (<= 1024 bytes):
            # Calling drain(io, max_bytes=1024) drains cleanly and keeps conn in pool.
            var small_url = String(
                "http://127.0.0.1:", addr.port(), "/small-stream"
            )
            var r_small = c.get(io, small_url)
            assert_true(r_small.body.is_stream())
            assert_true(r_small.take_body().drain(io, max_bytes=1024))
            assert_equal(c[].idle_count_for(key), 2)

            # Dropping small unread Body.Stream directly without reading:
            # If remaining > 0 (or chunked not at EOF in slab), H1 client safely
            # evicts connection rather than leaving unread bytes on wire.
            var r_large = c.get(
                io, String("http://127.0.0.1:", addr.port(), "/large-stream")
            )
            assert_true(r_large.body.is_stream())
            assert_false(r_large.take_body().drain(io, max_bytes=1024))
            c.reap_expired(io)
            # Large unread body exceeded drain cap -> evicted!
            assert_equal(c[].idle_count_for(key), 1)
            assert_equal(c.total_conns(), 1)

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=102, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 3: H2 ALPN Pool, h2_prior_knowledge, Single-Flight Coalescing,
#         Leader Cancellation Resilience, ALPN Fallback, & H2 RST_STREAM(CANCEL)
# ===-----------------------------------------------------------------------===#


struct _H2PoolReqArg(Deinitable, Movable):
    var client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin]
    var url: String
    var stop_token: StopToken
    var ok_count: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var err_count: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
        url: String,
        stop_token: StopToken,
        ok_count: MutPointer[Int, MutUnsafeUntrackedOrigin],
        err_count: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.client = client
        self.url = url
        self.stop_token = stop_token.copy()
        self.ok_count = ok_count
        self.err_count = err_count


def _h2_pool_req_task(
    mut io: FiberIo[SimProactor], var a: _H2PoolReqArg
) raises:
    try:
        var r = a.client[].get(io, a.url, stop_token=a.stop_token)
        if r.status == StatusCode.OK:
            _ = r.take_body().collect(io)
            a.ok_count[] += 1
        else:
            a.err_count[] += 1
    except:
        a.err_count[] += 1


struct _CountingTlsAcceptArg(Deinitable, Movable):
    var l: TcpListener
    var acc: TlsAcceptor
    var svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin]
    var accept_count: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var delay_first_ms: Int
    var tok: StopToken

    def __init__(
        out self,
        var l: TcpListener,
        var acc: TlsAcceptor,
        svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin],
        accept_count: MutPointer[Int, MutUnsafeUntrackedOrigin],
        delay_first_ms: Int,
        tok: StopToken,
    ):
        self.l = l^
        self.acc = acc^
        self.svc = svc
        self.dc = dc
        self.cfg = cfg
        self.accept_count = accept_count
        self.delay_first_ms = delay_first_ms
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.l^


struct _TlsConnSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var stream: MaybeTlsStream[TcpStream]
    var svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var stream: MaybeTlsStream[TcpStream],
        svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.stream = stream^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_stream(deinit self) -> MaybeTlsStream[TcpStream]:
        return self.stream^


def _tls_conn_srv_task(
    mut io: FiberIo[SimProactor], var a: _TlsConnSrvArg
) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    var st = a^.into_stream()
    var ci: Optional[ArcConnectionInfo] = None
    try:
        var tinfo = st.connection_info()
        ci = Optional(ArcConnectionInfo.create(SockAddr(), SockAddr(), tinfo^))
    except:
        pass
    try:
        srvp[].serve_connection(
            io,
            st^,
            svcp[],
            dcp[],
            conn_info=ci,
            stop_token=tok,
        )
    except:
        pass


def _counting_tls_accept_loop(
    mut io: FiberIo[SimProactor], var a: _CountingTlsAcceptArg
) raises:
    var acc = a.acc.copy()
    var svcp = a.svc
    var dcp = a.dc
    var cfgp = a.cfg
    var cnt_ptr = a.accept_count
    var delay_ms = a.delay_first_ms
    var tok = a.tok.copy()
    var srv = HttpServer(cfgp[].copy())
    var srv_ptr = Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var l = a^.into_listener()
    var grp = IoGroup.for_io(io)
    var first = True
    with l^.closing(io) as lc:
        while not tok.stop_requested():
            var raw: TcpStream
            try:
                raw = lc[].accept_resilient(io, tok)
            except:
                break
            cnt_ptr[] += 1
            if first and delay_ms > 0:
                first = False
                io.sleep(Duration.ms(delay_ms))
            try:
                var tls = acc.accept(io, raw^, stop_token=tok)
                grp.spawn(
                    io,
                    _TlsConnSrvArg(
                        srv_ptr,
                        MaybeTlsStream[TcpStream].tls(tls^),
                        svcp,
                        dcp,
                        tok,
                    ),
                    _tls_conn_srv_task,
                    usable_stack_bytes=256 * 1024,
                )
            except:
                pass
    _ = grp^.wait_all(io)
    _ = srv^


def test_h2_alpn_coalescing_leader_cancel_alpn_fallback_and_rst() raises:
    # A. H2 ALPN pool + single-flight coalescing + H2 unread body RST_STREAM(CANCEL)
    def _entry_coalesce(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acc_cnt = 0
        var acc = _make_tls_acceptor([String("h2"), String("http/1.1")])
        var conn = _make_tls_connector([String("h2"), String("http/1.1")])
        var cfg = ServerConfig()
        var svc = _ClientTestService(
            Pointer(to=acc_cnt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            UInt16(0),
            UInt16(0),
        )
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _CountingTlsAcceptArg(
                l^,
                acc^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=cfg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=acc_cnt).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                0,
                tok,
            ),
            _counting_tls_accept_loop,
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = ClientBuilder().tls_connector(conn^).build_local(io)
            var key = PoolKey(True, "127.0.0.1", addr.port())
            with cli^.closing(io) as c:
                var url = String("https://127.0.0.1:", addr.port(), "/version")
                var ok_cnt = 0
                var err_cnt = 0
                var cgrp = IoGroup.for_io(io)
                for _ in range(6):
                    cgrp.spawn(
                        io,
                        _H2PoolReqArg(
                            c._ptr.unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ](),
                            url,
                            StopToken(),
                            Pointer(to=ok_cnt).unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ](),
                            Pointer(to=err_cnt).unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ](),
                        ),
                        _h2_pool_req_task,
                        usable_stack_bytes=256 * 1024,
                    )
                cgrp^.wait_all_raising(io)
                assert_equal(ok_cnt, 6)
                assert_equal(err_cnt, 0)
                # Single-flight coalesced 6 concurrent dials into 1 H2 TLS connection!
                assert_equal(acc_cnt, 1)
                assert_equal(c[].active_h2_count_for(key), 1)
                assert_equal(c.total_conns(), 1)

                # Drop an unread H2 Body.Stream -> RST_STREAM(CANCEL) while H2 conn stays healthy
                var r_drop = c.get(
                    io,
                    String("https://127.0.0.1:", addr.port(), "/large-stream"),
                )
                assert_true(r_drop.body.is_stream())
                _ = r_drop^
                io.sleep(Duration.ms(2))
                assert_equal(c[].active_h2_count_for(key), 1)

                # Next request succeeds over the same H2 connection
                var r_after = c.get(io, url)
                assert_equal(r_after.status, StatusCode.OK)
                var b_after = r_after.take_body().collect(io)
                assert_equal(
                    String(from_utf8_lossy=b_after.as_span()), "HTTP/2.0|h2"
                )
                assert_equal(acc_cnt, 1)
        except err:
            _ = ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = cfg^
        _ = svc^
        _ = dc^
        return True

    assert_true(
        sim_run(_entry_coalesce, seed=103, strict_fds=True).into_value()
    )

    # B. Leader cancellation resilience
    def _entry_leader_cancel(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acc_cnt = 0
        var acc = _make_tls_acceptor([String("h2"), String("http/1.1")])
        var conn = _make_tls_connector([String("h2"), String("http/1.1")])
        var cfg = ServerConfig()
        var svc = _ClientTestService(
            Pointer(to=acc_cnt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            UInt16(0),
            UInt16(0),
        )
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _CountingTlsAcceptArg(
                l^,
                acc^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=cfg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=acc_cnt).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                20,  # delay first accept so leader can be cancelled mid-flight!
                tok,
            ),
            _counting_tls_accept_loop,
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = ClientBuilder().tls_connector(conn^).build_local(io)
            with cli^.closing(io) as c:
                var url = String("https://127.0.0.1:", addr.port(), "/version")
                var leader_ss = StopSource()
                var leader_ok = 0
                var leader_err = 0
                var waiter_ok = 0
                var waiter_err = 0
                var cgrp = IoGroup.for_io(io)
                cgrp.spawn(
                    io,
                    _H2PoolReqArg(
                        c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                        url,
                        leader_ss.token(),
                        Pointer(to=leader_ok).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        Pointer(to=leader_err).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                    ),
                    _h2_pool_req_task,
                    usable_stack_bytes=256 * 1024,
                )
                cgrp.spawn(
                    io,
                    _H2PoolReqArg(
                        c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                        url,
                        StopToken(),
                        Pointer(to=waiter_ok).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        Pointer(to=waiter_err).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                    ),
                    _h2_pool_req_task,
                    usable_stack_bytes=256 * 1024,
                )
                io.sleep(Duration.ms(5))
                _ = leader_ss.request_stop(io.worker())
                cgrp^.wait_all_raising(io)
                assert_equal(leader_err, 1)
                assert_equal(waiter_ok, 1)
                assert_equal(waiter_err, 0)
                _ = leader_ss^
        except err:
            _ = ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = cfg^
        _ = svc^
        _ = dc^
        return True

    assert_true(
        sim_run(_entry_leader_cancel, seed=104, strict_fds=True).into_value()
    )

    # C. ALPN fallback: h2-capable client hitting http/1.1-only TLS server
    #    reuses the established TLS connection without discarding it!
    def _entry_alpn_fallback(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acc_cnt = 0
        var acc = _make_tls_acceptor([String("http/1.1")])
        var conn = _make_tls_connector([String("h2"), String("http/1.1")])
        var cfg = ServerConfig()
        var svc = _ClientTestService(
            Pointer(to=acc_cnt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            UInt16(0),
            UInt16(0),
        )
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _CountingTlsAcceptArg(
                l^,
                acc^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=cfg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=acc_cnt).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                0,
                tok,
            ),
            _counting_tls_accept_loop,
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = (
                ClientBuilder()
                .tls_connector(conn^)
                .enable_h1(True)
                .enable_h2(True)
                .build_local(io)
            )
            var key = PoolKey(True, "127.0.0.1", addr.port())
            with cli^.closing(io) as c:
                var url = String("https://127.0.0.1:", addr.port(), "/version")
                var r1 = c.get(io, url)
                assert_equal(r1.status, StatusCode.OK)
                var b1 = r1.take_body().collect(io)
                assert_true(
                    String(from_utf8_lossy=b1.as_span()).startswith("HTTP/1.1|")
                )
                # Only 1 TLS connection dialed! Established connection fell back to H1.1
                assert_equal(acc_cnt, 1)
                assert_equal(c[].active_h2_count_for(key), 0)
                assert_equal(c[].idle_count_for(key), 1)

                # Second request reuses that H1.1 TLS connection from idle pool
                var r2 = c.get(io, url)
                assert_equal(r2.status, StatusCode.OK)
                _ = r2.take_body().collect(io)
                assert_equal(acc_cnt, 1)
        except err:
            _ = ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = cfg^
        _ = svc^
        _ = dc^
        return True

    assert_true(
        sim_run(_entry_alpn_fallback, seed=105, strict_fds=True).into_value()
    )


# ===-----------------------------------------------------------------------===#
# Test 4: H2 GOAWAY Immediate Eviction While In-Flight Streams Finish
# ===-----------------------------------------------------------------------===#


struct _GoawayRawServerArg(Deinitable, Movable):
    var listener: TcpListener
    var goaway_sent: MutPointer[Bool, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var listener: TcpListener,
        goaway_sent: MutPointer[Bool, MutUnsafeUntrackedOrigin],
    ):
        self.listener = listener^
        self.goaway_sent = goaway_sent

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _goaway_raw_server_task(
    mut io: FiberIo[SimProactor], var a: _GoawayRawServerArg
) raises:
    var gsent = a.goaway_sent
    var l = a^.into_listener()
    with l^.closing(io) as lc:
        # Conn 1: H2 connection that sends GOAWAY while stream 1 is in-flight
        var s1 = lc[].accept(io)
        with s1^.closing(io) as c1:
            var preface = _read_exact_tcp(
                io, c1[], H2_CLIENT_PREFACE.byte_length()
            )
            _ = preface^
            # Send server SETTINGS
            var sb = BytesMut(capacity=32)
            var empty_s = List[H2Setting]()
            encode_settings_frame(sb, Span(empty_s))
            _ = c1[].send_all(io, sb.as_span())

            # Read client SETTINGS + stream 1 HEADERS
            var got_headers = False
            while not got_headers:
                var f = _read_h2_frame(io, c1[])
                if (
                    f[0].frame_type == H2FrameType.SETTINGS.code
                    and (f[0].flags & H2Flags.ACK) == 0
                ):
                    var ack = BytesMut(capacity=16)
                    encode_settings_ack(ack)
                    _ = c1[].send_all(io, ack.as_span())
                elif f[0].frame_type == H2FrameType.HEADERS.code:
                    got_headers = True

            # Send GOAWAY(last_stream_id=1, NO_ERROR) BEFORE finishing stream 1!
            var gw = BytesMut(capacity=32)
            encode_goaway(gw, UInt32(1), H2ErrorCode.NO_ERROR)
            _ = c1[].send_all(io, gw.as_span())
            gsent[] = True

            # Let client observe GOAWAY & start req 2 on conn 2 while stream 1 finishes
            io.sleep(Duration.ms(20))

            var enc = HpackEncoder()
            var hscratch = BytesMut(capacity=128)
            var resp = Response(status=StatusCode.OK)
            enc.encode_response(resp, hscratch, auto_content_length=False)
            var hframes = BytesMut(capacity=256)
            encode_headers_and_continuations(
                hframes, UInt32(1), hscratch.as_span(), end_stream=False
            )
            encode_data_frame_header(hframes, UInt32(1), 11, True)
            hframes.extend("inflight-ok".as_bytes())
            _ = c1[].send_all(io, hframes.as_span())
            io.sleep(Duration.ms(20))

        # Conn 2: fresh H2 connection serving req 2
        var s2 = lc[].accept(io)
        with s2^.closing(io) as c2:
            var preface2 = _read_exact_tcp(
                io, c2[], H2_CLIENT_PREFACE.byte_length()
            )
            _ = preface2^
            var sb2 = BytesMut(capacity=32)
            var empty_s2 = List[H2Setting]()
            encode_settings_frame(sb2, Span(empty_s2))
            _ = c2[].send_all(io, sb2.as_span())
            var got_h2 = False
            while not got_h2:
                var f2 = _read_h2_frame(io, c2[])
                if (
                    f2[0].frame_type == H2FrameType.SETTINGS.code
                    and (f2[0].flags & H2Flags.ACK) == 0
                ):
                    var ack2 = BytesMut(capacity=16)
                    encode_settings_ack(ack2)
                    _ = c2[].send_all(io, ack2.as_span())
                elif f2[0].frame_type == H2FrameType.HEADERS.code:
                    got_h2 = True
            var enc2 = HpackEncoder()
            var hscratch2 = BytesMut(capacity=128)
            var resp2 = Response(status=StatusCode.OK)
            enc2.encode_response(resp2, hscratch2, auto_content_length=False)
            var hframes2 = BytesMut(capacity=256)
            encode_headers_and_continuations(
                hframes2, UInt32(1), hscratch2.as_span(), end_stream=False
            )
            encode_data_frame_header(hframes2, UInt32(1), 9, True)
            hframes2.extend("conn2-ok!".as_bytes())
            _ = c2[].send_all(io, hframes2.as_span())
            io.sleep(Duration.ms(10))


struct _GoawayReqArg(Deinitable, Movable):
    var client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin]
    var url: String
    var out_body: MutPointer[String, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
        url: String,
        out_body: MutPointer[String, MutUnsafeUntrackedOrigin],
    ):
        self.client = client
        self.url = url
        self.out_body = out_body


def _goaway_req_task(mut io: FiberIo[SimProactor], var a: _GoawayReqArg) raises:
    var r = a.client[].get(io, a.url)
    var b = r.take_body().collect(io)
    a.out_body[] = String(from_utf8_lossy=b.as_span())


def test_h2_goaway_immediate_eviction_while_inflight_finishes() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var goaway_sent = False
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _GoawayRawServerArg(
                l^,
                Pointer(to=goaway_sent).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _goaway_raw_server_task,
            usable_stack_bytes=256 * 1024,
        )

        var cli = ClientBuilder().http2_prior_knowledge().build_local(io)
        var key = PoolKey(False, "127.0.0.1", addr.port())
        with cli^.closing(io) as c:
            var url = String("http://127.0.0.1:", addr.port(), "/inflight")
            var b1 = String()
            var cgrp = IoGroup.for_io(io)
            cgrp.spawn(
                io,
                _GoawayReqArg(
                    c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                    url,
                    Pointer(to=b1).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                ),
                _goaway_req_task,
                usable_stack_bytes=256 * 1024,
            )

            # Wait until server sent GOAWAY and client reader processed it
            while not goaway_sent:
                io.sleep(Duration.ms(2))
            io.sleep(Duration.ms(5))

            # Evicted immediately from active H2 checkout table while stream 1 is still in-flight!
            assert_equal(c[].active_h2_count_for(key), 0)

            # Request 2 dials fresh conn 2 immediately instead of reusing GOAWAY'd conn 1
            var r2 = c.get(io, url)
            var b2 = String(
                from_utf8_lossy=r2.take_body().collect(io).as_span()
            )
            assert_equal(b2, "conn2-ok!")

            cgrp^.wait_all_raising(io)
            assert_equal(b1, "inflight-ok")

        _ = sgrp^.wait_all(io)
        return True

    assert_true(sim_run(_entry, seed=106, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 5: Stale H1.1 Idle Socket Detection & Non-Idempotent / Post-Write No-Retry
# ===-----------------------------------------------------------------------===#


struct _StaleRetryServerArg(Deinitable, Movable):
    var listener: TcpListener
    var post_attempts: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var get_after_write_attempts: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var listener: TcpListener,
        post_attempts: MutPointer[Int, MutUnsafeUntrackedOrigin],
        get_after_write_attempts: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.listener = listener^
        self.post_attempts = post_attempts
        self.get_after_write_attempts = get_after_write_attempts

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _stale_retry_server_task(
    mut io: FiberIo[SimProactor], var a: _StaleRetryServerArg
) raises:
    var p_att = a.post_attempts
    var g_att = a.get_after_write_attempts
    var l = a^.into_listener()
    with l^.closing(io) as lc:
        # 1. Stale idle socket test: serve 1st GET keep-alive, wait briefly, then close
        var s1 = lc[].accept(io)
        with s1^.closing(io) as c1:
            var buf = List[UInt8](capacity=1024)
            buf.resize(1024, UInt8(0))
            _ = c1[].read(io, Span(buf))
            _ = c1[].send_all(
                io,
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".as_bytes(),
            )
            io.sleep(Duration.ms(2))
        # s1 closed here while sitting in client idle pool!

        # 2. Fresh socket receives GET after stale eviction, keeps alive, then
        #    on POST reads wire bytes and closes without response -> must NOT retry POST!
        var s2 = lc[].accept(io)
        with s2^.closing(io) as c2:
            var buf = List[UInt8](capacity=1024)
            buf.resize(1024, UInt8(0))
            _ = c2[].read(io, Span(buf))
            _ = c2[].send_all(
                io,
                "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond".as_bytes(),
            )
            # Now read POST on same socket and close abruptly
            var n2 = c2[].read(io, Span(buf))
            if n2 > 0:
                p_att[] += 1

        # 3. Socket for GET after-wire-write: serves 1st GET, then on 2nd GET
        #    reads wire bytes and closes abruptly -> must NOT auto-retry GET!
        var s3 = lc[].accept(io)
        with s3^.closing(io) as c3:
            var buf = List[UInt8](capacity=1024)
            buf.resize(1024, UInt8(0))
            _ = c3[].read(io, Span(buf))
            _ = c3[].send_all(
                io,
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nthird".as_bytes(),
            )
            var n3 = c3[].read(io, Span(buf))
            if n3 > 0:
                g_att[] += 1


def test_h1_stale_detection_and_no_auto_retry_after_wire_write() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var post_attempts = 0
        var get_attempts = 0
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _StaleRetryServerArg(
                l^,
                Pointer(to=post_attempts).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=get_attempts).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _stale_retry_server_task,
            usable_stack_bytes=256 * 1024,
        )

        var cli = ClientBuilder().http1_only().build_local(io)
        with cli^.closing(io) as c:
            var url = String("http://127.0.0.1:", addr.port(), "/test")
            var r1 = c.get(io, url)
            assert_equal(
                String(from_utf8_lossy=r1.take_body().collect(io).as_span()),
                "first",
            )
            # Let server close s1 while idle
            io.sleep(Duration.ms(10))

            # Stale probe detects closed s1, evicts it, dials s2, succeeds!
            var r2 = c.get(io, url)
            assert_equal(
                String(from_utf8_lossy=r2.take_body().collect(io).as_span()),
                "second",
            )

            # POST on reused s2: server reads bytes then closes -> must raise, NOT retry!
            var post_failed = False
            try:
                _ = c.post(io, url, Body.from_static("payload"))
            except:
                post_failed = True
            assert_true(post_failed)
            assert_equal(post_attempts, 1)

            # Prime s3
            var r3 = c.get(io, url)
            assert_equal(
                String(from_utf8_lossy=r3.take_body().collect(io).as_span()),
                "third",
            )

            # GET on reused s3 after wire write -> must raise, NOT retry!
            var get_failed = False
            try:
                _ = c.get(io, url)
            except:
                get_failed = True
            assert_true(get_failed)
            assert_equal(get_attempts, 1)

        _ = sgrp^.wait_all(io)
        return True

    assert_true(sim_run(_entry, seed=107, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 6: Opt-in Redirects (Default Off, Limits, Stream Refusal, Relative,
#         Downgrade Refusal, 301/302/303 vs 307/308, Cross-Origin Stripping)
# ===-----------------------------------------------------------------------===#


@inline(.never)
def _redir_check_basic[
    I: Io
](mut io: I, mut c: HttpClient, base: String) raises:
    # Simple 302
    var r1 = c.get(io, String(base, "/redir-302"))
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(
        String(from_utf8_lossy=r1.take_body().collect(io).as_span()),
        "reached-final",
    )

    # Relative path + query-only resolution (/dir/start -> /dir/nested -> /dir/nested?q=only)
    var r_rel = c.get(io, String(base, "/dir/start"))
    assert_equal(r_rel.status, StatusCode.OK)
    assert_equal(
        String(from_utf8_lossy=r_rel.take_body().collect(io).as_span()),
        "/dir/nested?q=only",
    )

    # Protocol-relative //127.0.0.1:port/final
    var r_proto = c.get(io, String(base, "/redir-proto-rel"))
    assert_equal(r_proto.status, StatusCode.OK)
    assert_equal(
        String(from_utf8_lossy=r_proto.take_body().collect(io).as_span()),
        "reached-final",
    )

    # max_redirects exceeded -> TOO_MANY_REDIRECTS
    var got_too_many = False
    try:
        _ = c.get(io, String(base, "/redir-loop"))
    except err:
        got_too_many = err.code == HttpErrorCode.TOO_MANY_REDIRECTS
    assert_true(got_too_many)

    # Body.Stream redirect refusal -> NON_REPLAYABLE_REDIRECT_BODY
    var chunks = List[Bytes]()
    chunks.append(Bytes.from_static("stream-chunk"))
    var stream_req = Request(
        method=Method.POST,
        uri=Uri.parse(
            Bytes.copy_from(String(base, "/redir-307-post").as_bytes())
        ),
        body=Body.stream(BodyStream.from_chunks(chunks^)),
    )
    var got_non_replay = False
    try:
        _ = c.send(io, stream_req^)
    except err:
        got_non_replay = err.code == HttpErrorCode.NON_REPLAYABLE_REDIRECT_BODY
    assert_true(got_non_replay)


@inline(.never)
def _redir_check_methods[
    I: Io
](mut io: I, mut c: HttpClient, base: String) raises:
    # 301 POST -> rewritten to GET with empty body and Content-Type stripped
    var req301 = (
        Request.builder()
        .method(Method.POST)
        .uri(
            Uri.parse(
                Bytes.copy_from(String(base, "/redir-301-post").as_bytes())
            )
        )
        .header(HeaderId.CONTENT_TYPE, "text/plain")
        .body("abc")
        .build()
    )
    var r301 = c.send(io, req301^)
    assert_equal(
        String(from_utf8_lossy=r301.take_body().collect(io).as_span()),
        "m=GET,body=,ct=False,cl=False",
    )

    # 303 PUT -> rewritten to GET with empty body
    var req303 = (
        Request.builder()
        .method(Method.PUT)
        .uri(
            Uri.parse(
                Bytes.copy_from(String(base, "/redir-303-put").as_bytes())
            )
        )
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body("{}")
        .build()
    )
    var r303 = c.send(io, req303^)
    assert_equal(
        String(from_utf8_lossy=r303.take_body().collect(io).as_span()),
        "m=GET,body=,ct=False,cl=False",
    )

    # 307 POST -> preserves POST and replayable body
    var req307 = (
        Request.builder()
        .method(Method.POST)
        .uri(
            Uri.parse(
                Bytes.copy_from(String(base, "/redir-307-post").as_bytes())
            )
        )
        .header(HeaderId.CONTENT_TYPE, "text/plain")
        .body("keep-307")
        .build()
    )
    var r307 = c.send(io, req307^)
    var s307 = String(from_utf8_lossy=r307.take_body().collect(io).as_span())
    assert_true("m=POST,body=keep-307,ct=True" in s307)

    # 308 POST -> preserves POST and replayable body
    var req308 = (
        Request.builder()
        .method(Method.POST)
        .uri(
            Uri.parse(
                Bytes.copy_from(String(base, "/redir-308-post").as_bytes())
            )
        )
        .body("keep-308")
        .build()
    )
    var r308 = c.send(io, req308^)
    var s308 = String(from_utf8_lossy=r308.take_body().collect(io).as_span())
    assert_true("m=POST,body=keep-308" in s308)


@inline(.never)
def _redir_check_security[
    I: Io
](
    mut io: I,
    mut c: HttpClient,
    base: String,
    port2: UInt16,
    port_tls: UInt16,
) raises:
    # Same-origin keeps Authorization / Proxy-Authorization / Cookie
    var req_same = (
        Request.builder()
        .method(Method.GET)
        .uri(
            Uri.parse(
                Bytes.copy_from(String(base, "/redir-same-origin").as_bytes())
            )
        )
        .header(HeaderId.AUTHORIZATION, "Bearer tok1")
        .header(HeaderId.PROXY_AUTHORIZATION, "Basic p1")
        .header(HeaderId.COOKIE, "sid=xyz")
        .build()
    )
    var r_same = c.send(io, req_same^)
    var s_same = String(
        from_utf8_lossy=r_same.take_body().collect(io).as_span()
    )
    assert_true("auth=Bearer tok1" in s_same)
    assert_true("pauth=Basic p1" in s_same)
    assert_true("cookie=sid=xyz" in s_same)

    # Cross-origin strips Authorization, Proxy-Authorization, Cookie, stale Host
    var req_cross = (
        Request.builder()
        .method(Method.GET)
        .uri(
            Uri.parse(
                Bytes.copy_from(String(base, "/redir-cross-origin").as_bytes())
            )
        )
        .header(HeaderId.AUTHORIZATION, "Bearer secret")
        .header(HeaderId.PROXY_AUTHORIZATION, "Basic proxysecret")
        .header(HeaderId.COOKIE, "session=secret")
        .header(HeaderId.HOST, "stale.example.com")
        .build()
    )
    var r_cross = c.send(io, req_cross^)
    var s_cross = String(
        from_utf8_lossy=r_cross.take_body().collect(io).as_span()
    )
    var expected_host = String("127.0.0.1:", port2)
    assert_true("auth=none" in s_cross)
    assert_true("pauth=none" in s_cross)
    assert_true("cookie=none" in s_cross)
    assert_true(String("host=", expected_host) in s_cross)

    # https -> http downgrade refused by default
    var got_downgrade_err = False
    try:
        _ = c.get(
            io,
            String("https://127.0.0.1:", port_tls, "/redir-downgrade"),
        )
    except err:
        got_downgrade_err = err.code == HttpErrorCode.INVALID_URI
    assert_true(got_downgrade_err)


@inline(.never)
def _redir_check_disabled[I: Io](mut io: I, port1: UInt16) raises:
    var cli_off = ClientBuilder().http1_only().build_local(io)
    with cli_off^.closing(io) as c:
        var r = c.get(io, String("http://127.0.0.1:", port1, "/redir-302"))
        assert_equal(r.status, StatusCode.FOUND)


@inline(.never)
def _redir_check_downgrade_allowed[
    I: Io
](mut io: I, var tls_conn: TlsConnector, port_tls: UInt16) raises:
    var cli_down = (
        ClientBuilder()
        .tls_connector(tls_conn^)
        .http1_only()
        .follow_redirects(max_redirects=3, allow_https_downgrade=True)
        .build_local(io)
    )
    with cli_down^.closing(io) as cd:
        var rd = cd.get(
            io,
            String("https://127.0.0.1:", port_tls, "/redir-downgrade"),
        )
        assert_equal(rd.status, StatusCode.OK)
        assert_equal(
            String(from_utf8_lossy=rd.take_body().collect(io).as_span()),
            "reached-final",
        )


def test_redirects_policy_and_rfc_semantics() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acc_cnt1 = 0
        var acc_cnt2 = 0
        var dc = DateCache()

        # Bind primary plain server + secondary plain server (for cross-origin / downgrade target)
        var l1 = TcpListener.bind(io, SockAddr.localhost(0))
        var addr1 = l1.local_addr()
        var l2 = TcpListener.bind(io, SockAddr.localhost(0))
        var addr2 = l2.local_addr()

        # Bind TLS server for https -> http downgrade test
        var tls_acc = _make_tls_acceptor([String("http/1.1")])
        var tls_conn = _make_tls_connector([String("http/1.1")])
        var l_tls = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_tls = l_tls.local_addr()

        var srv1 = HttpServer(ServerConfig())
        var srv2 = HttpServer(ServerConfig())
        var srv_tls = HttpServer(ServerConfig(tls_acceptor=Optional(tls_acc^)))

        var svc1 = _ClientTestService(
            Pointer(to=acc_cnt1).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            addr1.port(),
            addr2.port(),
        )
        var svc2 = _ClientTestService(
            Pointer(to=acc_cnt2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            addr2.port(),
            addr1.port(),
        )

        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _SrvListenArg(
                Pointer(to=srv1).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l1^,
                Pointer(to=svc1).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_listen_entry,
            usable_stack_bytes=256 * 1024,
        )
        sgrp.spawn(
            io,
            _SrvListenArg(
                Pointer(to=srv2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l2^,
                Pointer(to=svc2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_listen_entry,
            usable_stack_bytes=256 * 1024,
        )
        sgrp.spawn(
            io,
            _SrvListenArg(
                Pointer(to=srv_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_tls^,
                Pointer(to=svc1).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_listen_entry,
            usable_stack_bytes=256 * 1024,
        )

        # 1. Redirects disabled by default
        _redir_check_disabled(io, addr1.port())

        # 2. Opt-in redirects: split into non-inlined helpers to stay well under 64 KiB fiber stack
        var cli_on = (
            ClientBuilder()
            .tls_connector(tls_conn.copy())
            .http1_only()
            .follow_redirects(max_redirects=3)
            .build_local(io)
        )
        with cli_on^.closing(io) as c:
            var base = String("http://127.0.0.1:", addr1.port())
            _redir_check_basic(io, c._ptr[], base)
            _redir_check_methods(io, c._ptr[], base)
            _redir_check_security(
                io, c._ptr[], base, addr2.port(), addr_tls.port()
            )

        # 3. allow_https_downgrade=True succeeds
        _redir_check_downgrade_allowed(io, tls_conn^, addr_tls.port())

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = srv1^
        _ = srv2^
        _ = srv_tls^
        _ = svc1^
        _ = svc2^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=108, strict_fds=True).into_value())


struct _RawGoawaySrvArg(Deinitable, Movable):
    var listener: TcpListener
    var saw_goaway: MutPointer[Bool, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var listener: TcpListener,
        saw_goaway: MutPointer[Bool, MutUnsafeUntrackedOrigin],
    ):
        self.listener = listener^
        self.saw_goaway = saw_goaway

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _raw_h2_read_exact[
    I: Io
](mut io: I, mut tcp: TcpStream, n: Int) raises -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    out.resize(n, UInt8(0))
    var got = 0
    while got < n:
        var r = tcp.read(
            io, Span(out).unsafe_subspan(offset=got, length=n - got)
        )
        if r <= 0:
            raise IoError.EOF
        got += r
    return out^


def _raw_goaway_h2_srv(
    mut io: FiberIo[SimProactor], var arg: _RawGoawaySrvArg
) raises:
    var saw_ptr = arg.saw_goaway
    var listener = arg^.into_listener()
    with listener^.closing(io) as l:
        var tcp = l[].accept(io)
        with tcp^.closing(io) as conn:
            # Read 24-byte H2 client preface
            _ = _raw_h2_read_exact(io, conn[], 24)
            # Send empty server SETTINGS
            var srv_s = BytesMut(capacity=16)
            var empty_s = List[H2Setting]()
            encode_settings_frame(srv_s, Span(empty_s))
            _ = conn[].send_all(io, srv_s.as_span())

            var enc = HpackEncoder(
                max_table_size=4096, use_huffman=False, use_dynamic_table=False
            )
            while True:
                var hdr_bytes: List[UInt8]
                try:
                    hdr_bytes = _raw_h2_read_exact(
                        io, conn[], H2_FRAME_HEADER_LEN
                    )
                except:
                    break
                var fh = H2FrameHeader.decode(Span(hdr_bytes))
                if fh.length > 0:
                    try:
                        _ = _raw_h2_read_exact(io, conn[], Int(fh.length))
                    except:
                        break
                if (
                    fh.frame_type == H2FrameType.SETTINGS.code
                    and (fh.flags & H2Flags.ACK) == 0
                ):
                    var ack = BytesMut(capacity=16)
                    encode_settings_ack(ack)
                    _ = conn[].send_all(io, ack.as_span())
                elif fh.frame_type == H2FrameType.HEADERS.code:
                    var rbuf = BytesMut(capacity=64)
                    var resp = Response.ok(Body.from_static("goaway-ok"))
                    var hblk = BytesMut(capacity=64)
                    enc.encode_response(resp, hblk)
                    encode_headers_and_continuations(
                        rbuf, fh.stream_id, hblk.as_span(), False
                    )
                    encode_data_frame_header(rbuf, fh.stream_id, 9, True)
                    rbuf.extend("goaway-ok")
                    _ = conn[].send_all(io, rbuf.as_span())
                elif fh.frame_type == H2FrameType.GOAWAY.code:
                    saw_ptr[] = True
                    break


def test_client_no_tls_tier1_config_bounded_redirect_drain_and_h2_close_goaway() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # 1. ClientBuilder.no_tls() builds ZERO TlsConnectors + Tier-1 LimitsConfig/H2SettingsConfig
        var cfg_nt = (
            ClientBuilder()
            .no_tls()
            .http1_only()
            .h1_limits(LimitsConfig())
            .h2_settings(H2SettingsConfig())
            .max_unread_body_drain_bytes(256)
            .follow_redirects(max_redirects=3)
            .build()
        )
        assert_true(cfg_nt.tls_disabled)
        assert_false(Bool(cfg_nt.tls_connector))

        # Default TLS-enabled ClientBuilder.build() materializes ONE shared TlsConnector
        var cfg_tls = ClientBuilder().build()
        assert_false(cfg_tls.tls_disabled)
        assert_true(Bool(cfg_tls.tls_connector))

        # 2. Plaintext no_tls() client serves HTTP/1.1 + bounded redirect drain (4096B > 256B cap)
        var acc_cnt = 0
        var srv = HttpServer(ServerConfig())
        var svc = _ClientTestService(
            Pointer(to=acc_cnt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            UInt16(0),
            UInt16(0),
        )
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _SrvListenArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_listen_entry,
            usable_stack_bytes=256 * 1024,
        )

        var cli_nt = cfg_nt.build_local(io)
        with cli_nt^.closing(io) as c:
            # Redirect with 4096B body (> 256B drain cap) drains boundedly and follows cleanly
            var r1 = c.get(
                io, String("http://127.0.0.1:", addr.port(), "/redir-big-body")
            )
            assert_equal(r1.status, StatusCode.OK)
            assert_equal(
                String(from_utf8_lossy=r1.take_body().collect(io).as_span()),
                "reached-final",
            )
            # https:// rejected cleanly when no_tls() is configured
            var got_https_err = False
            try:
                _ = c.get(
                    io, String("https://127.0.0.1:", addr.port(), "/version")
                )
            except err:
                got_https_err = (
                    err.code == HttpErrorCode.INVALID_CONFIG
                    or err.code == HttpErrorCode.TLS
                )
            assert_true(got_https_err)

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^

        # 3. H2ClientConn.close(io) flushes queued GOAWAY(NO_ERROR) before tearing down
        var saw_goaway = False
        var l2 = TcpListener.bind(io, SockAddr.loopback(0))
        var addr2 = l2.local_addr()
        var g2 = IoGroup.for_io(io)
        g2.spawn(
            io,
            _RawGoawaySrvArg(
                l2^,
                Pointer(to=saw_goaway).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _raw_goaway_h2_srv,
            usable_stack_bytes=256 * 1024,
        )
        var cli_h2 = (
            ClientBuilder().no_tls().http2_prior_knowledge().build_local(io)
        )
        with cli_h2^.closing(io) as c2:
            var resp_h2 = c2.get(
                io, String("http://127.0.0.1:", addr2.port(), "/ping")
            )
            assert_equal(resp_h2.status, StatusCode.OK)
            assert_equal(
                String(
                    from_utf8_lossy=resp_h2.take_body().collect(io).as_span()
                ),
                "goaway-ok",
            )
        _ = g2^.wait_all(io)
        assert_true(saw_goaway)
        return True

    assert_true(sim_run(_entry, seed=109, strict_fds=True).into_value())


struct _ProbePlainConnArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var stream: MaybeTlsStream[TcpStream]
    var svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var stream: MaybeTlsStream[TcpStream],
        svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.stream = stream^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_stream(deinit self) -> MaybeTlsStream[TcpStream]:
        return self.stream^


def _probe_conn_srv_task[
    P: Proactor
](mut io: FiberIo[P], var a: _ProbePlainConnArg) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    var st = a^.into_stream()
    var ci: Optional[ArcConnectionInfo] = None
    try:
        var peer = st.peer_addr(io)
        var local = st.local_addr(io)
        var tinfo = st.connection_info()
        ci = Optional(ArcConnectionInfo.create(peer, local, tinfo^))
    except:
        pass
    try:
        srvp[].serve_connection(
            io,
            st^,
            svcp[],
            dcp[],
            conn_info=ci,
            stop_token=tok,
        )
    except:
        pass


struct _ProbeAcceptArg(Deinitable, Movable):
    var l: TcpListener
    var acc: Optional[TlsAcceptor]
    var svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin]
    var accept_count: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var l: TcpListener,
        var acc: Optional[TlsAcceptor],
        svc: MutPointer[_ClientTestService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin],
        accept_count: MutPointer[Int, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.l = l^
        self.acc = acc^
        self.svc = svc
        self.dc = dc
        self.cfg = cfg
        self.accept_count = accept_count
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.l^


def _probe_accept_loop[
    P: Proactor
](mut io: FiberIo[P], var a: _ProbeAcceptArg) raises:
    var acc = a.acc.copy()
    var svcp = a.svc
    var dcp = a.dc
    var cfgp = a.cfg
    var cnt_ptr = a.accept_count
    var tok = a.tok.copy()
    var srv = HttpServer(cfgp[].copy())
    var srv_ptr = Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var l = a^.into_listener()
    var grp = IoGroup.for_io(io)
    with l^.closing(io) as lc:
        while not tok.stop_requested():
            var raw: TcpStream
            try:
                raw = lc[].accept_resilient(io, tok)
            except:
                break
            cnt_ptr[] += 1
            if case .some(ref tls_acc) = acc:
                try:
                    var tls = tls_acc.accept(io, raw^, stop_token=tok)
                    grp.spawn(
                        io,
                        _ProbePlainConnArg(
                            srv_ptr,
                            MaybeTlsStream[TcpStream].tls(tls^),
                            svcp,
                            dcp,
                            tok,
                        ),
                        _probe_conn_srv_task[P],
                        usable_stack_bytes=256 * 1024,
                    )
                except:
                    pass
            else:
                grp.spawn(
                    io,
                    _ProbePlainConnArg(
                        srv_ptr,
                        MaybeTlsStream[TcpStream].plain(raw^),
                        svcp,
                        dcp,
                        tok,
                    ),
                    _probe_conn_srv_task[P],
                    usable_stack_bytes=256 * 1024,
                )
    _ = grp^.wait_all(io)
    _ = srv^


def _run_probe_idle_healthy_suite[
    P: Proactor
](mut io: FiberIo[P]) raises -> Bool:
    # 1. Plaintext: healthy reuse (acc_cnt == 1) + peer-EOF eviction & redial (acc_cnt == 2)
    var acc_plain = 0
    var cfg_plain = ServerConfig(idle_keepalive_timeout=Duration.ms(25))
    var svc_plain = _ClientTestService(
        Pointer(to=acc_plain).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        UInt16(0),
        UInt16(0),
    )
    var dc = DateCache()
    var lp = TcpListener.bind(io, SockAddr.loopback(0))
    var paddr = lp.local_addr()
    var ss_p = StopSource()
    var tok_p = ss_p.token()
    var g_p = IoGroup.for_io(io)
    g_p.spawn(
        io,
        _ProbeAcceptArg(
            lp^,
            None,
            Pointer(to=svc_plain).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=cfg_plain).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=acc_plain).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            tok_p,
        ),
        _probe_accept_loop[P],
        usable_stack_bytes=256 * 1024,
    )

    try:
        var cli_p = ClientBuilder().no_tls().http1_only().build_local(io)
        var key_p = PoolKey(False, "127.0.0.1", paddr.port())
        with cli_p^.closing(io) as c:
            var url_p = String("http://127.0.0.1:", paddr.port(), "/version")
            var r1 = c.get(io, url_p)
            assert_equal(r1.status, StatusCode.OK)
            _ = r1.take_body().collect(io)
            assert_equal(acc_plain, 1)
            assert_equal(c[].idle_count_for(key_p), 1)

            # Immediate second request reuses healthy idle socket (probe_idle_healthy == True)
            var r2 = c.get(io, url_p)
            assert_equal(r2.status, StatusCode.OK)
            _ = r2.take_body().collect(io)
            assert_equal(acc_plain, 1)

            # Wait past server idle_keepalive_timeout so peer closes socket (FIN buffered)
            io.sleep(Duration.ms(75))

            # probe_idle_healthy detects peer EOF, evicts dead socket, and redials transparently!
            var r3 = c.get(io, url_p)
            assert_equal(r3.status, StatusCode.OK)
            _ = r3.take_body().collect(io)
            assert_equal(acc_plain, 2)
    except err:
        _ = ss_p.request_stop(io.worker())
        _ = g_p^.wait_all(io)
        raise err^

    _ = ss_p.request_stop(io.worker())
    _ = g_p^.wait_all(io)
    _ = tok_p^
    _ = cfg_plain^
    _ = svc_plain^

    # 2. TLS 1.3 with enable_tickets=True: probe_idle_healthy absorbs NewSessionTicket
    #    non-destructively and reuses the idle TLS keep-alive connection (acc_tls == 1)!
    var acc_tls = 0
    var chain = server_chain_pem()
    var srv_alpn = List[String]()
    srv_alpn.append("http/1.1")
    var tls_acc = TlsAcceptor(
        TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            ),
            enable_tickets=True,
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY,
                alpn_protocols=srv_alpn^,
            ),
        )
    )
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cli_alpn = List[String]()
    cli_alpn.append("http/1.1")
    var tls_conn = TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots^),
            session_cache=SessionCacheConfig(mode=SessionCacheMode.SHARD_LOCAL),
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY,
                alpn_protocols=cli_alpn^,
            ),
        )
    )

    var cfg_tls = ServerConfig()
    var svc_tls = _ClientTestService(
        Pointer(to=acc_tls).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        UInt16(0),
        UInt16(0),
    )
    var lt = TcpListener.bind(io, SockAddr.loopback(0))
    var taddr = lt.local_addr()
    var ss_t = StopSource()
    var tok_t = ss_t.token()
    var g_t = IoGroup.for_io(io)
    g_t.spawn(
        io,
        _ProbeAcceptArg(
            lt^,
            Optional(tls_acc^),
            Pointer(to=svc_tls).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=cfg_tls).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=acc_tls).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok_t,
        ),
        _probe_accept_loop[P],
        usable_stack_bytes=256 * 1024,
    )

    try:
        var cli_t = (
            ClientBuilder()
            .tls_connector(tls_conn^)
            .http1_only()
            .build_local(io)
        )
        var key_t = PoolKey(True, "127.0.0.1", taddr.port())
        with cli_t^.closing(io) as c:
            var url_t = String("https://127.0.0.1:", taddr.port(), "/version")
            var rt1 = c.get(io, url_t)
            assert_equal(rt1.status, StatusCode.OK)
            var bt1 = String(
                from_utf8_lossy=rt1.take_body().collect(io).as_span()
            )
            assert_equal(bt1, "HTTP/1.1|http/1.1")
            assert_equal(acc_tls, 1)
            assert_equal(c[].idle_count_for(key_t), 1)

            # Give OpenSSL 3.x post-handshake TLS 1.3 NewSessionTicket time to arrive
            io.sleep(Duration.ms(25))

            # probe_idle_healthy absorbs NewSessionTicket cleanly -> 0 redials!
            var rt2 = c.get(io, url_t)
            assert_equal(rt2.status, StatusCode.OK)
            var bt2 = String(
                from_utf8_lossy=rt2.take_body().collect(io).as_span()
            )
            assert_equal(bt2, "HTTP/1.1|http/1.1")
            assert_equal(acc_tls, 1)

            # Third request confirms TLS record stream stayed completely intact
            var rt3 = c.get(io, url_t)
            assert_equal(rt3.status, StatusCode.OK)
            _ = rt3.take_body().collect(io)
            assert_equal(acc_tls, 1)
    except err:
        _ = ss_t.request_stop(io.worker())
        _ = g_t^.wait_all(io)
        raise err^

    _ = ss_t.request_stop(io.worker())
    _ = g_t^.wait_all(io)
    _ = tok_t^
    _ = cfg_tls^
    _ = svc_tls^
    _ = dc^
    return True


struct _ProbeIdleLiveApp(RuntimeApp):
    comptime Result = Bool

    def __init__(out self):
        pass

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            return _run_probe_idle_healthy_suite[P](io)

        return rt.run_fiber(_entry)


def test_wave3_client_probe_idle_healthy_dst_and_live() raises:
    # A. Deterministic SimProactor DST
    def _dst_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        return _run_probe_idle_healthy_suite[SimProactor](io)

    assert_true(sim_run(_dst_entry, seed=110, strict_fds=True).into_value())

    # B. Live OS proactor (kqueue / epoll / io_uring)
    var app = _ProbeIdleLiveApp()
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))


struct _StopLaterArg(Copyable, Deinitable, Movable):
    var ss: MutPointer[StopSource, MutUnsafeUntrackedOrigin]
    var delay_ms: Int

    def __init__(
        out self,
        ss: MutPointer[StopSource, MutUnsafeUntrackedOrigin],
        delay_ms: Int,
    ):
        self.ss = ss
        self.delay_ms = delay_ms


def _stop_later_fiber(
    mut io: FiberIo[SimProactor], var arg: _StopLaterArg
) raises:
    io.sleep(Duration.ms(arg.delay_ms))
    _ = arg.ss[].request_stop(io.worker())


struct _StreamSrvArg(Deinitable, Movable):
    var listener: TcpListener
    var stop_tok: StopToken

    def __init__(out self, var listener: TcpListener, stop_tok: StopToken):
        self.listener = listener^
        self.stop_tok = stop_tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.stop_tok^)


def _stream_echo_handler(var req: Request) -> Response:
    var p = String(from_utf8_lossy=req.uri.path_span())
    _ = req^
    return Response(
        status=StatusCode.OK, body=Body.full(Bytes.copy_from(p.as_bytes()))
    )


def _run_stream_srv(
    mut io: FiberIo[SimProactor], var arg: _StreamSrvArg
) raises:
    var listener, tok = arg^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = http_service_fn(_stream_echo_handler)
    var dc = DateCache()
    srv.serve_listener(io, listener^, svc, dc, tok)


def test_streaming_client_body_timeout_and_stop_h1_and_h2() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var srv_ss = StopSource()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _StreamSrvArg(listener^, srv_ss.token()),
            _run_stream_srv,
            usable_stack_bytes=256 * 1024,
        )

        var url_post = String("http://127.0.0.1:", addr.port(), "/upload")
        var url_get = String("http://127.0.0.1:", addr.port(), "/ping")

        try:
            # 1. HTTP/1.1 streaming body timeout on stalled producer
            var cli_h1 = (
                ClientBuilder()
                .no_tls()
                .http1_only()
                .request_timeout(Optional(Duration.ms(25)))
                .build_local(io)
            )
            with cli_h1^.closing(io) as c1:
                var tx1, body1 = BodyChannel.open(io, capacity=2)
                var req1 = Request(
                    method=Method.POST,
                    uri=Uri.parse(Bytes.copy_from(url_post.as_bytes())),
                    body=body1^,
                )
                var got_h1_tmo = False
                try:
                    _ = c1.send(io, req1^)
                except err:
                    got_h1_tmo = err.code == HttpErrorCode.TIMEOUT
                assert_true(got_h1_tmo)
                assert_true(tx1.is_closed())
                _ = tx1^

                # 2. HTTP/1.1 streaming body stop_token on stalled producer
                var tx2, body2 = BodyChannel.open(io, capacity=2)
                var req2 = Request(
                    method=Method.POST,
                    uri=Uri.parse(Bytes.copy_from(url_post.as_bytes())),
                    body=body2^,
                )
                var stop2 = StopSource()
                var g2 = IoGroup.for_io(io)
                g2.spawn(
                    io,
                    _StopLaterArg(
                        Pointer(to=stop2).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        15,
                    ),
                    _stop_later_fiber,
                )
                var got_h1_stop = False
                try:
                    _ = c1.send(io, req2^, stop_token=stop2.token())
                except err:
                    got_h1_stop = err.code == HttpErrorCode.STOPPED
                _ = g2^.wait_all(io)
                assert_true(got_h1_stop)
                assert_true(tx2.is_closed())
                _ = tx2^
                _ = stop2^

                # Subsequent H1 request still succeeds on a fresh connection
                var ok_h1 = c1.get(io, url_get)
                assert_equal(ok_h1.status, StatusCode.OK)
                assert_equal(
                    String(
                        from_utf8_lossy=ok_h1.take_body().collect(io).as_span()
                    ),
                    "/ping",
                )

            # 3. HTTP/2 streaming body timeout on stalled producer
            var cli_h2 = (
                ClientBuilder()
                .no_tls()
                .http2_prior_knowledge()
                .request_timeout(Optional(Duration.ms(25)))
                .build_local(io)
            )
            with cli_h2^.closing(io) as c2:
                var tx3, body3 = BodyChannel.open(io, capacity=2)
                var req3 = Request(
                    method=Method.POST,
                    uri=Uri.parse(Bytes.copy_from(url_post.as_bytes())),
                    body=body3^,
                )
                var got_h2_tmo = False
                try:
                    _ = c2.send(io, req3^)
                except err:
                    got_h2_tmo = err.code == HttpErrorCode.TIMEOUT
                assert_true(got_h2_tmo)
                assert_true(tx3.is_closed())
                _ = tx3^

                # H2 connection remains healthy after RST_STREAM(CANCEL)
                var ok_h2_1 = c2.get(io, url_get)
                assert_equal(ok_h2_1.status, StatusCode.OK)
                assert_equal(
                    String(
                        from_utf8_lossy=ok_h2_1.take_body()
                        .collect(io)
                        .as_span()
                    ),
                    "/ping",
                )

                # 4. HTTP/2 streaming body stop_token on stalled producer
                var tx4, body4 = BodyChannel.open(io, capacity=2)
                var req4 = Request(
                    method=Method.POST,
                    uri=Uri.parse(Bytes.copy_from(url_post.as_bytes())),
                    body=body4^,
                )
                var stop4 = StopSource()
                var g4 = IoGroup.for_io(io)
                g4.spawn(
                    io,
                    _StopLaterArg(
                        Pointer(to=stop4).unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        15,
                    ),
                    _stop_later_fiber,
                )
                var got_h2_stop = False
                try:
                    _ = c2.send(io, req4^, stop_token=stop4.token())
                except err:
                    got_h2_stop = err.code == HttpErrorCode.STOPPED
                _ = g4^.wait_all(io)
                assert_true(got_h2_stop)
                assert_true(tx4.is_closed())
                _ = tx4^
                _ = stop4^

                # H2 connection still healthy after stop_token RST_STREAM(CANCEL)
                var ok_h2_2 = c2.get(io, url_get)
                assert_equal(ok_h2_2.status, StatusCode.OK)
                assert_equal(
                    String(
                        from_utf8_lossy=ok_h2_2.take_body()
                        .collect(io)
                        .as_span()
                    ),
                    "/ping",
                )
        except err:
            _ = srv_ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = srv_ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        return True

    assert_true(sim_run(_entry, seed=111, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
