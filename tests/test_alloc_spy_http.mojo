"""Strict `alloc_spy == 0` gate for steady-state HTTP/1.1 and HTTP/2 request/response loops.

Verifies zero OS heap allocations (`count() == 0`, `thread_count() == 0`) on
steady-state plaintext paths, and zero non-WPACKET allocations
(`non_wpacket_count() == 0` with bounded OpenSSL 3.x 40B `WPACKET` count) on
TLS 1.3 paths across >= 500 request/response rounds after connection warmup:
  1. Plaintext HTTP/1.1 keep-alive (`HttpClient` + `HttpServer`) and pipelined batch
  2. Plaintext `h2c` prior-knowledge HTTP/2 (`HttpClient` + `HttpServer`)
  3. TLS 1.3 ALPN `http/1.1` (`HttpClient` + `HttpServer`)
  4. TLS 1.3 ALPN `h2` (`HttpClient` + `HttpServer`)
"""

from std.benchmark import keep
from std.collections import Array, List
from std.ffi import c_size_t, external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    Runtime,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
)
from perno.bytes import Bytes
from perno.sched import RuntimeApp
from perno.spi import Io, Proactor, with_default_runtime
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
    Body,
    ClientBuilder,
    DateCache,
    HeaderId,
    HeaderMap,
    HttpClient,
    HttpError,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradeHandler,
    UpgradedIo,
    Uri,
    http_service_fn,
)
from perno_http.slab import ConnReadSlab
from perno_http.spi import H1Parser
from tests.support.alloc_spy_guard import AllocSpy
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


comptime _WARMUP_ROUNDS: Int = 32
comptime _MEASURED_ROUNDS: Int = 500


def _zero_alloc_handler(var req: Request) -> Response:
    var p = req.uri.path_span()
    var is_post = req.method == Method.POST
    var ok_full = (not is_post) or req.body.is_full()
    var ok_path = len(p) > 0
    _ = req^
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.X_CONTENT_TYPE_OPTIONS, Bytes(), Bytes.from_static("nosniff")
    )
    return Response(
        status=StatusCode.OK if (
            ok_full and ok_path
        ) else StatusCode.BAD_REQUEST,
        headers=hdrs^,
        body=Body.from_static("ok"),
    )


struct _AllocSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[
        type_of(http_service_fn(_zero_alloc_handler)), MutUnsafeUntrackedOrigin
    ]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[
            type_of(http_service_fn(_zero_alloc_handler)),
            MutUnsafeUntrackedOrigin,
        ],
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


def _alloc_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _AllocSrvArg) raises:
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


struct _H2BatchArg(Copyable, Deinitable, Movable):
    var client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin]
    var uri: Uri

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
        uri: Uri,
    ):
        self.client = client
        self.uri = uri.copy()


def _h2_batch_one[P: Proactor](mut io: FiberIo[P], var a: _H2BatchArg) raises:
    var req = Request(method=Method.GET, uri=a.uri.copy())
    var resp = a.client[].send(io, req^)
    assert_equal(resp.status, StatusCode.OK)
    var b = resp.take_body().collect(io)
    _ = b^
    _ = resp^


def _make_tls_acceptor(alpn_proto: String) raises -> TlsAcceptor:
    var chain = server_chain_pem()
    var alpn = List[String]()
    alpn.append(alpn_proto)
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(chain.as_bytes(), SERVER_KEY_PEM.as_bytes()),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn^,
        ),
    )
    return TlsAcceptor(cfg^)


def _make_tls_connector(alpn_proto: String) raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var alpn = List[String]()
    alpn.append(alpn_proto)
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        session_cache=SessionCacheConfig(mode=SessionCacheMode.SHARD_LOCAL),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn^,
        ),
    )
    return TlsConnector(cfg^)


def test_alloc_spy_probe_interception() raises:
    var spy = AllocSpy()
    if not spy.active:
        return
    spy.reset()
    var probe = List[UInt8](capacity=64)
    probe.append(UInt8(1))
    assert_true(
        spy.count() > UInt64(0),
        "alloc_spy must intercept heap allocations when active",
    )
    _ = probe^

    # P1-30a: Both 40-byte Mojo List allocations and direct 40-byte C mallocs
    # originating outside libcrypto/libssl MUST NOT be exempted as WPACKET!
    spy.reset()
    var probe40 = List[UInt8](capacity=40)
    probe40.append(UInt8(40))
    keep(probe40.unsafe_ptr())
    assert_true(
        spy.non_wpacket_count() > UInt64(0),
        "40-byte Mojo List allocation must be caught by non_wpacket_count()",
    )
    _ = probe40^

    spy.reset()
    for _ in range(16):
        var raw40 = external_call[
            "malloc", Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]]
        ](c_size_t(40))
        keep(raw40)
        if case .some(p) = raw40:
            external_call["free", NoneType](p)
    assert_true(
        spy.non_wpacket_count() >= UInt64(16),
        "40-byte non-OpenSSL malloc must never be exempted as WPACKET_SUB",
    )


def _run_plain_h1_keepalive[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = http_service_fn(_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _alloc_srv_entry[P],
            usable_stack_bytes=256 * 1024,
        )

        var cli = ClientBuilder().no_tls().http1_only().build_local(io)
        with cli^.closing(io) as c:
            var url_str = String("http://127.0.0.1:", addr.port(), "/h1")
            var uri = Uri.parse(Bytes.copy_from(url_str.as_bytes()))

            for _ in range(_WARMUP_ROUNDS):
                var req = Request(method=Method.GET, uri=uri.copy())
                var resp = c.send(io, req^)
                assert_equal(resp.status, StatusCode.OK)
                var b = resp.take_body().collect(io)
                _ = b^
                _ = resp^

            if spy_ptr[].active:
                spy_ptr[].reset()

            for _ in range(_MEASURED_ROUNDS):
                var req = Request(method=Method.GET, uri=uri.copy())
                var resp = c.send(io, req^)
                assert_equal(resp.status, StatusCode.OK)
                var b = resp.take_body().collect(io)
                _ = b^
                _ = resp^

            if spy_ptr[].active:
                var cnt = spy_ptr[].count()
                var tcnt = spy_ptr[].thread_count()
                if cnt != UInt64(0) or tcnt != UInt64(0):
                    spy_ptr[].dump_recent()
                assert_equal(
                    cnt,
                    UInt64(0),
                    "Plaintext H1.1 keep-alive steady-state must hit 0 allocs",
                )
                assert_equal(
                    tcnt,
                    UInt64(0),
                    (
                        "Plaintext H1.1 keep-alive steady-state must hit 0"
                        " thread allocs"
                    ),
                )
            _ = uri^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _run_plain_h1_pipelined[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = http_service_fn(_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _alloc_srv_entry[P],
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as conn:
            # 4 pipelined requests per batch * 125 batches = 500 requests
            # (includes buffered fixed-length POST exercising Body.full fast-path!)
            var batch_req = Bytes.from_static(
                "GET /p1 HTTP/1.1\r\nHost: localhost\r\n\r\nPOST /p2"
                " HTTP/1.1\r\nHost: localhost\r\nContent-Length:"
                " 4\r\n\r\npingGET /p3 HTTP/1.1\r\nHost: localhost\r\n\r\nPOST"
                " /p4 HTTP/1.1\r\nHost: localhost\r\nContent-Length:"
                " 4\r\n\r\npong"
            )
            var rx = Array[UInt8, 4096](fill=UInt8(0))

            def _drain_4_resps(
                mut io3: FiberIo[P],
                mut s: TcpStream,
                mut buf: Array[UInt8, 4096],
            ) raises:
                var seen = 0
                var w1 = UInt8(0)
                var w2 = UInt8(0)
                var w3 = UInt8(0)
                var w4 = UInt8(0)
                while seen < 4:
                    var n = s.read(io3, Span(buf))
                    assert_true(n > 0)
                    for i in range(n):
                        var b = buf[i]
                        if (
                            w1 == UInt8(10)
                            and w2 == UInt8(13)
                            and w3 == UInt8(10)
                            and w4 == UInt8(ord("o"))
                            and b == UInt8(ord("k"))
                        ):
                            seen += 1
                        w1 = w2
                        w2 = w3
                        w3 = w4
                        w4 = b

            for _ in range(8):
                _ = conn[].send_all(io, batch_req.as_span())
                _drain_4_resps(io, conn[], rx)

            if spy_ptr[].active:
                spy_ptr[].reset()

            for _ in range(125):
                _ = conn[].send_all(io, batch_req.as_span())
                _drain_4_resps(io, conn[], rx)

            if spy_ptr[].active:
                var cnt = spy_ptr[].count()
                var tcnt = spy_ptr[].thread_count()
                if cnt != UInt64(0) or tcnt != UInt64(0):
                    spy_ptr[].dump_recent()
                assert_equal(
                    cnt,
                    UInt64(0),
                    "Plaintext H1.1 pipelined steady-state must hit 0 allocs",
                )
                assert_equal(tcnt, UInt64(0))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _run_plain_h2c_multiplexed[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = http_service_fn(_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _alloc_srv_entry[P],
            usable_stack_bytes=256 * 1024,
        )

        var cli = (
            ClientBuilder().no_tls().http2_prior_knowledge().build_local(io)
        )
        with cli^.closing(io) as c:
            var url_str = String("http://127.0.0.1:", addr.port(), "/h2c")
            var uri = Uri.parse(Bytes.copy_from(url_str.as_bytes()))
            var c_ptr = c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()

            def _batch_4(
                mut io3: FiberIo[P],
                cptr: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
                ref u: Uri,
            ) raises:
                var cgrp = IoGroup.for_io(io3)
                for _ in range(4):
                    cgrp.spawn(
                        io3,
                        _H2BatchArg(cptr, u),
                        _h2_batch_one[P],
                        usable_stack_bytes=256 * 1024,
                    )
                cgrp^.wait_all_raising(io3)

            for _ in range(8):
                _batch_4(io, c_ptr, uri)

            if spy_ptr[].active:
                spy_ptr[].reset()

            for _ in range(125):
                _batch_4(io, c_ptr, uri)

            if spy_ptr[].active:
                var cnt = spy_ptr[].count()
                var tcnt = spy_ptr[].thread_count()
                if cnt != UInt64(0) or tcnt != UInt64(0):
                    spy_ptr[].dump_recent()
                assert_equal(
                    cnt,
                    UInt64(0),
                    "Plaintext h2c multiplexed steady-state must hit 0 allocs",
                )
                assert_equal(tcnt, UInt64(0))
            _ = uri^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _run_tls_h1[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var acc = _make_tls_acceptor("http/1.1")
        var conn = _make_tls_connector("http/1.1")
        var srv = HttpServer(ServerConfig(tls_acceptor=Optional(acc^)))
        var svc = http_service_fn(_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _alloc_srv_entry[P],
            usable_stack_bytes=256 * 1024,
        )

        var cli = (
            ClientBuilder().tls_connector(conn^).http1_only().build_local(io)
        )
        with cli^.closing(io) as c:
            var url_ip = String("https://127.0.0.1:", addr.port(), "/tlsh1")
            var uri = Uri.parse(Bytes.copy_from(url_ip.as_bytes()))

            for _ in range(_WARMUP_ROUNDS):
                var req = Request(method=Method.GET, uri=uri.copy())
                var resp = c.send(io, req^)
                assert_equal(resp.status, StatusCode.OK)
                var b = resp.take_body().collect(io)
                _ = b^
                _ = resp^

            if spy_ptr[].active:
                spy_ptr[].reset()

            for _ in range(_MEASURED_ROUNDS):
                var req = Request(method=Method.GET, uri=uri.copy())
                var resp = c.send(io, req^)
                assert_equal(resp.status, StatusCode.OK)
                var b = resp.take_body().collect(io)
                _ = b^
                _ = resp^

            if spy_ptr[].active:
                var non_wp = spy_ptr[].non_wpacket_count()
                var total = spy_ptr[].count()
                if non_wp != UInt64(0):
                    spy_ptr[].dump_recent()
                assert_equal(
                    non_wp,
                    UInt64(0),
                    (
                        "TLS 1.3 ALPN http/1.1 steady-state must hit 0"
                        " non-WPACKET allocs"
                    ),
                )
                assert_true(
                    total <= UInt64(_MEASURED_ROUNDS * 16),
                    "TLS 1.3 ALPN http/1.1 exceeded OpenSSL 3.x WPACKET bound",
                )
            _ = uri^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _run_tls_h2[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var acc = _make_tls_acceptor("h2")
        var conn = _make_tls_connector("h2")
        var srv = HttpServer(ServerConfig(tls_acceptor=Optional(acc^)))
        var svc = http_service_fn(_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _alloc_srv_entry[P],
            usable_stack_bytes=256 * 1024,
        )

        var cli = (
            ClientBuilder()
            .tls_connector(conn^)
            .enable_h1(False)
            .enable_h2(True)
            .build_local(io)
        )
        with cli^.closing(io) as c:
            var url_ip = String("https://127.0.0.1:", addr.port(), "/tlsh2")
            var uri = Uri.parse(Bytes.copy_from(url_ip.as_bytes()))
            var c_ptr = c._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()

            def _batch_4(
                mut io3: FiberIo[P],
                cptr: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
                ref u: Uri,
            ) raises:
                var cgrp = IoGroup.for_io(io3)
                for _ in range(4):
                    cgrp.spawn(
                        io3,
                        _H2BatchArg(cptr, u),
                        _h2_batch_one[P],
                        usable_stack_bytes=256 * 1024,
                    )
                cgrp^.wait_all_raising(io3)

            for _ in range(8):
                _batch_4(io, c_ptr, uri)

            if spy_ptr[].active:
                spy_ptr[].reset()

            for _ in range(125):
                _batch_4(io, c_ptr, uri)

            if spy_ptr[].active:
                var non_wp = spy_ptr[].non_wpacket_count()
                var total = spy_ptr[].count()
                if non_wp != UInt64(0):
                    spy_ptr[].dump_recent()
                assert_equal(
                    non_wp,
                    UInt64(0),
                    (
                        "TLS 1.3 ALPN h2 steady-state must hit 0 non-WPACKET"
                        " allocs"
                    ),
                )
                assert_true(
                    total <= UInt64(_MEASURED_ROUNDS * 24),
                    "TLS 1.3 ALPN h2 exceeded OpenSSL 3.x WPACKET bound",
                )
            _ = uri^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _run_upgraded_io_split_and_h1_batch_parse[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        # 1. UpgradedIo.into_split(io) + read_with/write_with + reunite() == 0 allocs
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var cli = TcpStream.connect(io, addr)
        var srv = listener.accept(io)
        listener^.close(io)

        var upg = UpgradedIo(MaybeTlsStream[TcpStream].plain(srv^), Bytes())
        var ping = Bytes.from_static("ping")
        var pong = Bytes.from_static("pong")
        var rx_srv = Array[UInt8, 16](fill=UInt8(0))
        var rx_cli = Array[UInt8, 16](fill=UInt8(0))
        var tmo = Optional(Duration.secs(2))

        for _ in range(16):
            var r_half, w_half = upg^.into_split(io)
            _ = cli.send_all(io, ping.as_span())
            var n1 = r_half.read_with(io, Span(rx_srv), tmo, StopToken())
            assert_equal(n1, 4)
            var n2 = w_half.write_with(io, pong.as_span(), tmo, StopToken())
            assert_equal(n2, 4)
            var n3 = cli.read(io, Span(rx_cli))
            assert_equal(n3, 4)
            upg = r_half^.reunite(w_half^)

        if spy_ptr[].active:
            spy_ptr[].reset()

        for _ in range(200):
            var r_half, w_half = upg^.into_split(io)
            _ = cli.send_all(io, ping.as_span())
            var n1 = r_half.read_with(io, Span(rx_srv), tmo, StopToken())
            assert_equal(n1, 4)
            var n2 = w_half.write_with(io, pong.as_span(), tmo, StopToken())
            assert_equal(n2, 4)
            var n3 = cli.read(io, Span(rx_cli))
            assert_equal(n3, 4)
            upg = r_half^.reunite(w_half^)

        if spy_ptr[].active:
            var cnt = spy_ptr[].count()
            var tcnt = spy_ptr[].thread_count()
            if cnt != UInt64(0) or tcnt != UInt64(0):
                spy_ptr[].dump_recent()
            assert_equal(
                cnt,
                UInt64(0),
                (
                    "UpgradedIo.into_split/reunite + read_with/write_with must"
                    " hit 0 allocs"
                ),
            )
            assert_equal(tcnt, UInt64(0))

        upg^.close(io)
        cli^.close(io)

        # 2. H1Parser.parse_head batched-refcount slab path == 0 allocs
        var slab = ConnReadSlab(slab_size=16384, min_read_chunk=4096)
        var parser = H1Parser()
        var hdrs = HeaderMap()
        var raw_req = Bytes.from_static(
            "GET /api/v1/items?limit=25 HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "User-Agent: perno-bench/1.0\r\n"
            "Accept: application/json\r\n"
            "Accept-Encoding: gzip, br\r\n"
            "Connection: keep-alive\r\n"
            "X-Request-Id: req-123456\r\n"
            "X-Trace-Id: trace-987654\r\n"
            "Cache-Control: no-cache\r\n\r\n"
        )
        var raw_len = len(raw_req)

        for _ in range(16):
            slab.prepare_read(raw_len)
            slab.writable_span().unsafe_subspan(
                offset=0, length=raw_len
            ).copy_from(raw_req.as_span())
            slab.commit_read(raw_len)
            var parsed = parser.parse_head(slab, hdrs, is_eof=False)
            assert_true(Bool(parsed))
            var head = parsed.unsafe_take()
            assert_equal(len(hdrs), 8)
            _ = head^
            hdrs.clear()
            parser.reset_for_request()
            assert_equal(slab.readable_len(), 0)

        if spy_ptr[].active:
            spy_ptr[].reset()

        for _ in range(_MEASURED_ROUNDS):
            slab.prepare_read(raw_len)
            slab.writable_span().unsafe_subspan(
                offset=0, length=raw_len
            ).copy_from(raw_req.as_span())
            slab.commit_read(raw_len)
            var parsed = parser.parse_head(slab, hdrs, is_eof=False)
            assert_true(Bool(parsed))
            var head = parsed.unsafe_take()
            assert_equal(len(hdrs), 8)
            _ = head^
            hdrs.clear()
            parser.reset_for_request()
            assert_equal(slab.readable_len(), 0)

        if spy_ptr[].active:
            var cnt2 = spy_ptr[].count()
            var tcnt2 = spy_ptr[].thread_count()
            if cnt2 != UInt64(0) or tcnt2 != UInt64(0):
                spy_ptr[].dump_recent()
            assert_equal(
                cnt2,
                UInt64(0),
                (
                    "H1Parser.parse_head batched-refcount slab loop must hit 0"
                    " allocs"
                ),
            )
            assert_equal(tcnt2, UInt64(0))

        _ = hdrs^
        _ = slab^
        _ = parser^
        return True

    return rt.run_fiber(_entry)


struct _CustomUpgradeHandlerForAllocSpy(
    Copyable, Defaultable, Deinitable, Movable, UpgradeHandler
):
    def __init__(out self):
        pass

    def on_upgrade[
        I: Io
    ](
        mut self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        _ = req^
        _ = resp^
        _ = stop_token
        upgraded^.close(io)


def _alloc_srv_entry_custom_upgrade[
    P: Proactor
](mut io: FiberIo[P], var a: _AllocSrvArg) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        _CustomUpgradeHandlerForAllocSpy(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


def _run_h1_connection_upgrade_non_upgrade_200[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
    use_custom_handler: Bool,
) raises -> Bool:
    def _entry(
        mut io: FiberIo[P],
    ) raises {var spy_ptr, var use_custom_handler} -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = http_service_fn(_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        if use_custom_handler:
            grp.spawn(
                io,
                _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
                _alloc_srv_entry_custom_upgrade[P],
                usable_stack_bytes=256 * 1024,
            )
        else:
            grp.spawn(
                io,
                _AllocSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
                _alloc_srv_entry[P],
                usable_stack_bytes=256 * 1024,
            )

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as conn:
            var normal_req = Bytes.from_static(
                "GET /h1 HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            var upgrade_req = Bytes.from_static(
                "GET /h1 HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " upgrade\r\nUpgrade: websocket\r\n\r\n"
            )
            var rx = Array[UInt8, 1024](fill=UInt8(0))

            def _drain_one_ok(
                mut io3: FiberIo[P],
                mut s: TcpStream,
                mut buf: Array[UInt8, 1024],
            ) raises:
                var w1 = UInt8(0)
                var w2 = UInt8(0)
                var w3 = UInt8(0)
                var w4 = UInt8(0)
                while True:
                    var n = s.read(io3, Span(buf))
                    assert_true(n > 0)
                    for i in range(n):
                        var b = buf[i]
                        if (
                            w1 == UInt8(10)
                            and w2 == UInt8(13)
                            and w3 == UInt8(10)
                            and w4 == UInt8(ord("o"))
                            and b == UInt8(ord("k"))
                        ):
                            return
                        w1 = w2
                        w2 = w3
                        w3 = w4
                        w4 = b

            # Warm up with normal requests (NO Connection: upgrade) so even the
            # very first Connection: upgrade request is measured under alloc_spy!
            for _ in range(8):
                _ = conn[].send_all(io, normal_req.as_span())
                _drain_one_ok(io, conn[], rx)

            if spy_ptr[].active:
                spy_ptr[].reset()

            for _ in range(200):
                _ = conn[].send_all(io, upgrade_req.as_span())
                _drain_one_ok(io, conn[], rx)

            if spy_ptr[].active:
                var cnt = spy_ptr[].count()
                var tcnt = spy_ptr[].thread_count()
                if cnt != UInt64(0) or tcnt != UInt64(0):
                    spy_ptr[].dump_recent()
                assert_equal(
                    cnt,
                    UInt64(0),
                    (
                        "Connection: upgrade returning 200 OK must hit"
                        " alloc_spy == 0"
                    ),
                )
                assert_equal(tcnt, UInt64(0))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _no_ci_zero_alloc_handler(var req: Request) -> Response:
    var ci_is_none = not Bool(req.connection_info)
    _ = req^
    return Response(
        status=StatusCode.OK if ci_is_none else StatusCode.BAD_REQUEST,
        body=Body.from_static("ok"),
    )


def _no_tls_ci_zero_alloc_handler(var req: Request) -> Response:
    var ok = False
    if case .some(ref ci) = req.connection_info:
        ok = ci.is_tls() and (not Bool(ci.tls()))
    _ = req^
    return Response(
        status=StatusCode.OK if ok else StatusCode.BAD_REQUEST,
        body=Body.from_static("ok"),
    )


struct _NoCiSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[
        type_of(http_service_fn(_no_ci_zero_alloc_handler)),
        MutUnsafeUntrackedOrigin,
    ]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[
            type_of(http_service_fn(_no_ci_zero_alloc_handler)),
            MutUnsafeUntrackedOrigin,
        ],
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


def _no_ci_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _NoCiSrvArg) raises:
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


struct _NoTlsCiSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[
        type_of(http_service_fn(_no_tls_ci_zero_alloc_handler)),
        MutUnsafeUntrackedOrigin,
    ]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[
            type_of(http_service_fn(_no_tls_ci_zero_alloc_handler)),
            MutUnsafeUntrackedOrigin,
        ],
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


def _no_tls_ci_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _NoTlsCiSrvArg) raises:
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


def _run_capture_ci_disabled_zero_alloc[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
    use_tls: Bool,
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr, use_tls} -> Bool:
        if not use_tls:
            var cfg = ServerConfig(capture_connection_info=False)
            var srv = HttpServer(cfg^)
            var svc = http_service_fn(_no_ci_zero_alloc_handler)
            var dc = DateCache()
            var listener = TcpListener.bind(io, SockAddr.loopback(0))
            var addr = listener.local_addr()
            var stop_src = StopSource()
            var tok = stop_src.token()
            var grp = IoGroup.for_io(io)
            grp.spawn(
                io,
                _NoCiSrvArg(
                    Pointer(to=srv).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    listener^,
                    Pointer(to=svc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=dc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    tok,
                ),
                _no_ci_srv_entry[P],
                usable_stack_bytes=256 * 1024,
            )
            var cli = ClientBuilder().no_tls().http1_only().build_local(io)
            with cli^.closing(io) as c:
                var url_str = String("http://127.0.0.1:", addr.port(), "/noci")
                var uri = Uri.parse(Bytes.copy_from(url_str.as_bytes()))
                for _ in range(_WARMUP_ROUNDS):
                    var resp = c.send(
                        io, Request(method=Method.GET, uri=uri.copy())
                    )
                    assert_equal(resp.status, StatusCode.OK)
                    _ = resp.take_body().collect(io)
                    _ = resp^

                if spy_ptr[].active:
                    spy_ptr[].reset()
                for _ in range(_MEASURED_ROUNDS):
                    var resp = c.send(
                        io, Request(method=Method.GET, uri=uri.copy())
                    )
                    assert_equal(resp.status, StatusCode.OK)
                    _ = resp.take_body().collect(io)
                    _ = resp^

                if spy_ptr[].active:
                    assert_equal(
                        spy_ptr[].count(),
                        UInt64(0),
                        (
                            "H1 keep-alive with capture_connection_info=False"
                            " must hit 0 allocs"
                        ),
                    )
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = srv^
            _ = svc^
            _ = dc^
            return True

        var cfg = ServerConfig(
            capture_connection_info=True,
            capture_tls_connection_info=False,
        )
        cfg.tls_acceptor = Optional(_make_tls_acceptor("http/1.1"))
        var srv = HttpServer(cfg^)
        var svc = http_service_fn(_no_tls_ci_zero_alloc_handler)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _NoTlsCiSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _no_tls_ci_srv_entry[P],
            usable_stack_bytes=256 * 1024,
        )
        var tc = _make_tls_connector("http/1.1")
        var cli = (
            ClientBuilder().tls_connector(tc^).http1_only().build_local(io)
        )
        with cli^.closing(io) as c:
            var url_str = String("https://localhost:", addr.port(), "/notlsci")
            var uri = Uri.parse(Bytes.copy_from(url_str.as_bytes()))
            for _ in range(_WARMUP_ROUNDS):
                var resp = c.send(
                    io, Request(method=Method.GET, uri=uri.copy())
                )
                assert_equal(resp.status, StatusCode.OK)
                _ = resp.take_body().collect(io)
                _ = resp^

            if spy_ptr[].active:
                spy_ptr[].reset()
            for _ in range(_MEASURED_ROUNDS):
                var resp = c.send(
                    io, Request(method=Method.GET, uri=uri.copy())
                )
                assert_equal(resp.status, StatusCode.OK)
                _ = resp.take_body().collect(io)
                _ = resp^

            if spy_ptr[].active:
                assert_equal(
                    spy_ptr[].non_wpacket_count(),
                    UInt64(0),
                    (
                        "TLS 1.3 H1 with capture_tls_connection_info=False"
                        " must hit 0 non-WPACKET allocs"
                    ),
                )
        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


struct _HttpAllocSpyApp(RuntimeApp):
    comptime Result = Bool
    var mode: Int
    var spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        mode: Int,
        spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
    ):
        self.mode = mode
        self.spy_ptr = spy_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        if self.mode == 0:
            return _run_plain_h1_keepalive[P](rt, self.spy_ptr)
        elif self.mode == 1:
            return _run_plain_h1_pipelined[P](rt, self.spy_ptr)
        elif self.mode == 2:
            return _run_plain_h2c_multiplexed[P](rt, self.spy_ptr)
        elif self.mode == 3:
            return _run_tls_h1[P](rt, self.spy_ptr)
        elif self.mode == 4:
            return _run_tls_h2[P](rt, self.spy_ptr)
        elif self.mode == 5:
            return _run_upgraded_io_split_and_h1_batch_parse[P](
                rt, self.spy_ptr
            )
        elif self.mode == 6:
            return _run_h1_connection_upgrade_non_upgrade_200[P](
                rt, self.spy_ptr, use_custom_handler=False
            )
        elif self.mode == 7:
            return _run_h1_connection_upgrade_non_upgrade_200[P](
                rt, self.spy_ptr, use_custom_handler=True
            )
        elif self.mode == 8:
            return _run_capture_ci_disabled_zero_alloc[P](
                rt, self.spy_ptr, use_tls=False
            )
        return _run_capture_ci_disabled_zero_alloc[P](
            rt, self.spy_ptr, use_tls=True
        )


def test_alloc_spy_plain_h1_keepalive() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _HttpAllocSpyApp(0, spy_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_plain_h1_pipelined() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _HttpAllocSpyApp(1, spy_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_plain_h2c_multiplexed() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _HttpAllocSpyApp(2, spy_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_tls13_h1() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _HttpAllocSpyApp(3, spy_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_tls13_h2() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _HttpAllocSpyApp(4, spy_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_upgraded_io_into_split_and_h1_batch_parse() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _HttpAllocSpyApp(5, spy_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_h1_connection_upgrade_non_upgrade_200() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app_noop = _HttpAllocSpyApp(6, spy_ptr)
    assert_true(with_default_runtime(app_noop, RuntimeConfig(num_p_shards=1)))
    var app_custom = _HttpAllocSpyApp(7, spy_ptr)
    assert_true(with_default_runtime(app_custom, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_capture_connection_info_disabled() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app_plain = _HttpAllocSpyApp(8, spy_ptr)
    assert_true(with_default_runtime(app_plain, RuntimeConfig(num_p_shards=1)))
    var app_tls = _HttpAllocSpyApp(9, spy_ptr)
    assert_true(with_default_runtime(app_tls, RuntimeConfig(num_p_shards=1)))
    _ = spy


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
