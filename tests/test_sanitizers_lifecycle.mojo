"""ASan/LSan, TSan, and lifecycle churn verification suite for `perno-http`.

Exercises:
  1. Non-trivial `Extensions` destructor cleanup (insert, overwrite, remove, clear, drop)
  2. `Bytes` slab recycling & retained-slice slab split/reallocation cleanup
  3. Unread-body server auto-drain/close & client drain/eviction/`RST_STREAM(CANCEL)`
  4. `HttpClient` pool + `ClosingClient` + `ClientConnection` teardown churn
  5. Multi-shard `HttpServer.serve_all_shards` + `SharedMakeService` + `HttpClient`
     (H1.1 + H2 split reader/writer fibers) under concurrent threads for TSan/ASan
"""

from std.atomic import Atomic, Ordering
from std.collections import List
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.sys import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import sleep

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
    sim_run,
)
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import (
    CoreShard,
    EpollProactor,
    FiberExecutor,
    Io,
    KqueueProactor,
    Proactor,
    Send,
    SimProactor,
)
from perno.sys.thread import Thread
from perno_tls.spi import OpenSsl3Backend
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
)

from perno_http import (
    Body,
    BodyStream,
    ClientBuilder,
    ClientConnection,
    DateCache,
    Extensions,
    HeaderId,
    HttpClient,
    HttpError,
    HttpServer,
    Method,
    PoolKey,
    Request,
    Response,
    ServerConfig,
    SharedMakeService,
    StatusCode,
    Uri,
)
from tests.support.alloc_spy_guard import AllocSpy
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


# ===-----------------------------------------------------------------------===#
# 1. Non-Trivial Extensions Destructor & Slab Retention Tracking
# ===-----------------------------------------------------------------------===#


struct _ExtCounter(Defaultable, not Movable):
    var constructed: Atomic[Int]
    var destroyed: Atomic[Int]

    def __init__(out self):
        self.constructed = Atomic[Int](0)
        self.destroyed = Atomic[Int](0)


struct _TrackedExtA(Deinitable, Movable, Send):
    var tag: String
    var buf: Allocation[UInt8]
    var counter: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin]
    var alive: Bool

    def __init__(
        out self,
        tag: String,
        counter: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin],
    ):
        self.tag = tag
        self.buf = alloc(Layout[UInt8](length=128))
        self.buf.unsafe_ptr().unsafe_write(UInt8(0xAA))
        self.counter = counter
        self.alive = True
        _ = counter[].constructed.fetch_add[ordering=Ordering.relaxed](1)

    def __init__(out self, *, deinit move: Self):
        self.tag = move.tag^
        self.buf = move.buf^
        self.counter = move.counter
        self.alive = move.alive

    def __deinit__(deinit self):
        dealloc(self.buf^)
        if self.alive:
            _ = self.counter[].destroyed.fetch_add[ordering=Ordering.relaxed](1)


struct _TrackedExtB(Deinitable, Movable, Send):
    var vals: List[Int]
    var counter: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin]
    var alive: Bool

    def __init__(
        out self,
        n: Int,
        counter: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin],
    ):
        self.vals = List[Int](capacity=n)
        for i in range(n):
            self.vals.append(i)
        self.counter = counter
        self.alive = True
        _ = counter[].constructed.fetch_add[ordering=Ordering.relaxed](1)

    def __init__(out self, *, deinit move: Self):
        self.vals = move.vals^
        self.counter = move.counter
        self.alive = move.alive

    def __deinit__(deinit self):
        if self.alive:
            _ = self.counter[].destroyed.fetch_add[ordering=Ordering.relaxed](1)


def test_extensions_nontrivial_destructors_zero_leaks() raises:
    var ctr = _ExtCounter()
    var cp = Pointer(to=ctr).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()

    for i in range(40):
        var ext = Extensions()
        _ = ext.insert(_TrackedExtA(String("first-", i), cp))
        _ = ext.insert(_TrackedExtB(16, cp))
        # Overwrite A -> returns old A which is dropped
        var prev_a = ext.insert(_TrackedExtA(String("second-", i), cp))
        assert_true(Bool(prev_a))
        _ = prev_a^
        # Remove B explicitly
        var rem_b = ext.remove[_TrackedExtB]()
        assert_true(Bool(rem_b))
        _ = rem_b^
        # Re-insert B and let Extensions.__deinit__ drop both A and B
        _ = ext.insert(_TrackedExtB(8, cp))
        if i % 2 == 0:
            ext.clear()
        _ = ext^

    assert_equal(ctr.constructed.load[ordering=Ordering.acquire](), 160)
    assert_equal(ctr.destroyed.load[ordering=Ordering.acquire](), 160)


# ===-----------------------------------------------------------------------===#
# 2. Slab Retention + Unread-Body Lifecycle + Client/Pool Teardown Churn
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _SanitizerService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var retained: MutPointer[List[Bytes], MutUnsafeUntrackedOrigin]
    var ext_ctr: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        _ = req.extensions.insert(_TrackedExtA("req-ext", self.ext_ctr))
        var path = String(from_utf8_lossy=req.uri.path().as_span())

        if path == "/retain":
            # Retain a Bytes slice from the connection slab past handler completion
            # so ConnReadSlab sees refcount > 1 and allocates a fresh slab safely!
            if case .some(h) = req.headers.get(HeaderId.USER_AGENT):
                self.retained[].append(h.copy())
            _ = req^
            return Response(
                status=StatusCode.OK, body=Body.from_static("retained")
            )

        if path == "/ignore":
            _ = req^
            return Response(
                status=StatusCode.OK, body=Body.from_static("ignored")
            )

        if path == "/large-stream":
            _ = req^
            var chunks = List[Bytes]()
            var big = List[UInt8](capacity=2048)
            big.resize(2048, UInt8(ord("L")))
            chunks.append(Bytes.copy_from(Span(big)))
            chunks.append(Bytes.copy_from(Span(big)))
            var bs = BodyStream.from_chunks(chunks^)
            return Response(status=StatusCode.OK, body=Body.stream(bs^))

        var resp = Response(
            status=StatusCode.OK, body=Body.from_static("ok-san")
        )
        _ = resp.extensions.insert(_TrackedExtB(4, self.ext_ctr))
        _ = req^
        return resp^


struct _SanSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var l: TcpListener
    var svc: MutPointer[_SanitizerService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var l: TcpListener,
        svc: MutPointer[_SanitizerService, MutUnsafeUntrackedOrigin],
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


def _san_srv_entry(mut io: FiberIo[SimProactor], var a: _SanSrvArg) raises:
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


def test_lifecycle_slab_unread_body_and_client_pool_churn() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var retained = List[Bytes]()
        var ext_ctr = _ExtCounter()
        var scfg = ServerConfig()
        scfg.limits.max_unread_body_drain_bytes = 64
        var srv = HttpServer(scfg^)
        var svc = _SanitizerService(
            Pointer(to=retained).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=ext_ctr).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var dc = DateCache()

        var l_plain = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_plain = l_plain.local_addr()

        var backend = OpenSsl3Backend()
        var chain = server_chain_pem()
        var alpn = List[String]()
        alpn.append(String("h2"))
        alpn.append(String("http/1.1"))
        var acc = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(),
                    SERVER_KEY_PEM.as_bytes(),
                    Optional(backend.copy()),
                ),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=alpn.copy(),
                ),
            ),
            backend=Optional(backend.copy()),
        )
        var roots = RootCertStore.empty(Optional(backend.copy()))
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var conn = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=alpn^,
                ),
            ),
            backend=Optional(backend.copy()),
        )
        var srv_tls = HttpServer(ServerConfig(tls_acceptor=Optional(acc^)))
        var l_tls = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_tls = l_tls.local_addr()

        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SanSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l_plain^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _san_srv_entry,
            usable_stack_bytes=256 * 1024,
        )
        grp.spawn(
            io,
            _SanSrvArg(
                Pointer(to=srv_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_tls^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _san_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        # Churn H1.1 + H2 clients across 30 cycles (pool teardown, slab retention, unread bodies)
        try:
            for i in range(30):
                var cli = (
                    ClientBuilder()
                    .tls_connector(conn.copy())
                    .max_unread_body_drain_bytes(1024)
                    .build_local(io)
                )
                with cli^.closing(io) as c:
                    # H1.1 retained slice + steady-state reuse
                    var req_ret = (
                        Request.builder()
                        .method(Method.GET)
                        .uri(
                            Uri.parse(
                                Bytes.copy_from(
                                    String(
                                        "http://127.0.0.1:",
                                        addr_plain.port(),
                                        "/retain",
                                    ).as_bytes()
                                )
                            )
                        )
                        .header(HeaderId.USER_AGENT, "slab-retainer")
                        .build()
                    )
                    var r_ret = c.send(io, req_ret^)
                    assert_equal(r_ret.status, StatusCode.OK)
                    _ = r_ret.take_body().collect(io)

                    # H1.1 server unread-body small auto-drain (16 <= 64) + oversized (>64)
                    var r_ig1 = c.post(
                        io,
                        String(
                            "http://127.0.0.1:", addr_plain.port(), "/ignore"
                        ),
                        Body.from_static("small-unread-16!"),
                    )
                    assert_equal(r_ig1.status, StatusCode.OK)
                    _ = r_ig1.take_body().collect(io)

                    var big_req = List[UInt8](capacity=128)
                    big_req.resize(128, UInt8(ord("R")))
                    var r_ig2 = c.post(
                        io,
                        String(
                            "http://127.0.0.1:", addr_plain.port(), "/ignore"
                        ),
                        Body.full(Bytes.copy_from(Span(big_req))),
                    )
                    assert_equal(r_ig2.status, StatusCode.OK)
                    _ = r_ig2.take_body().collect(io)

                    # H1.1 client oversized unread Body.Stream eviction
                    var r_big_cli = c.get(
                        io,
                        String(
                            "http://127.0.0.1:",
                            addr_plain.port(),
                            "/large-stream",
                        ),
                    )
                    assert_false(
                        r_big_cli.take_body().drain(io, max_bytes=1024)
                    )

                    # H2 TLS 1.3 ALPN + unread Body.Stream RST_STREAM(CANCEL)
                    var r_h2 = c.get(
                        io,
                        String("https://127.0.0.1:", addr_tls.port(), "/ok"),
                    )
                    assert_equal(r_h2.status, StatusCode.OK)
                    _ = r_h2.take_body().collect(io)

                    var r_h2_drop = c.get(
                        io,
                        String(
                            "https://127.0.0.1:",
                            addr_tls.port(),
                            "/large-stream",
                        ),
                    )
                    _ = r_h2_drop^

                # Direct ClientConnection H1 & h2c teardown every 5th cycle
                if i % 5 == 0:
                    var t1 = TcpStream.connect(io, addr_plain)
                    var cc1 = ClientConnection.handshake_h1(
                        io, MaybeTlsStream[TcpStream].plain(t1^)
                    )
                    with cc1^.closing(io) as ch1:
                        var r = ch1.get(io, "http://127.0.0.1/ok")
                        assert_equal(r.status, StatusCode.OK)

                    var t2 = TcpStream.connect(io, addr_plain)
                    var cc2 = ClientConnection.handshake_h2(
                        io, MaybeTlsStream[TcpStream].plain(t2^)
                    )
                    with cc2^.closing(io) as ch2:
                        var r = ch2.get(io, "http://127.0.0.1/ok")
                        assert_equal(r.status, StatusCode.OK)

                if len(retained) > 10:
                    retained.clear()
        except e:
            retained.clear()
            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            conn.clear_cache()
            _ = conn^
            _ = tok^
            _ = srv^
            _ = srv_tls^
            _ = svc^
            _ = dc^
            _ = backend^
            raise e^

        retained.clear()
        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        conn.clear_cache()
        _ = conn^
        _ = tok^
        _ = srv^
        _ = srv_tls^
        _ = svc^
        _ = dc^
        _ = backend^

        assert_equal(
            ext_ctr.constructed.load[ordering=Ordering.acquire](),
            ext_ctr.destroyed.load[ordering=Ordering.acquire](),
        )
        return True

    assert_true(sim_run(_entry, seed=404, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# 3. Multi-Shard serve_all_shards + SharedMakeService + HttpClient (TSan/ASan)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _MultiShardEchoSvc(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var req_counter: MutPointer[Atomic[Int], MutUnsafeUntrackedOrigin]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        var b = req.take_body()
        var data = b^.collect(io)
        _ = self.req_counter[].fetch_add[ordering=Ordering.relaxed](1)
        _ = req^
        if len(data) > 0:
            return Response(status=StatusCode.OK, body=Body.full(data^))
        return Response(status=StatusCode.OK, body=Body.from_static("shard-ok"))


struct _TsanClientArg[P: Proactor](not Movable):
    var ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var connector: Optional[TlsConnector]
    var use_tls: Bool
    var use_h2_prior: Bool
    var iters: Int
    var ok_count: Atomic[Int]

    def __init__(
        out self,
        ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        var connector: Optional[TlsConnector],
        use_tls: Bool,
        use_h2_prior: Bool,
        iters: Int,
    ):
        self.ready_ptr = ready_ptr
        self.addr_ptr = addr_ptr
        self.connector = connector^
        self.use_tls = use_tls
        self.use_h2_prior = use_h2_prior
        self.iters = iters
        self.ok_count = Atomic[Int](0)


def _tsan_client_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = arg_opaque.unsafe_bitcast[_TsanClientArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.001)
    var addr = arg[].addr_ptr[].copy()
    var use_tls = arg[].use_tls
    var use_h2_prior = arg[].use_h2_prior
    var iters = arg[].iters
    var ok_ptr = Pointer(to=arg[].ok_count).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var conn_opt = arg[].connector.copy()
    var conn_ptr = Pointer(to=conn_opt).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    try:
        var shard = CoreShard[P]()
        var exec = FiberExecutor(shard)

        def _cli_entry(
            mut io: FiberIo[P],
        ) raises {
            imm addr,
            imm use_tls,
            imm use_h2_prior,
            imm iters,
            imm ok_ptr,
            imm conn_ptr,
        }:
            var builder = ClientBuilder()
            if conn_ptr[]:
                builder = builder^.tls_connector(conn_ptr[].unsafe_take())
            if not use_tls:
                if use_h2_prior:
                    builder = builder^.http2_prior_knowledge()
                else:
                    builder = builder^.http1_only()

            var cli = builder.build_local(io)
            with cli^.closing(io) as c:
                var scheme = "https://" if use_tls else "http://"
                var url = String(scheme, "127.0.0.1:", addr.port(), "/tsan")
                for i in range(iters):
                    var r: Response
                    if i % 2 == 0:
                        r = c.get(io, url)
                    else:
                        r = c.post(io, url, Body.from_static("tsan-payload"))
                    if r.status == StatusCode.OK:
                        _ = r.take_body().collect(io)
                        _ = ok_ptr[].fetch_add[ordering=Ordering.relaxed](1)

        exec.run_fiber(_cli_entry)
        _ = conn_opt^
    except:
        pass

    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def test_multishard_serve_all_shards_shared_make_service_and_h2_client() raises:
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor
    var backend = OpenSsl3Backend()
    _run_multishard_tsan_pass[P](backend, use_tls=False, num_shards=2)
    # Both single-shard and multi-shard TLS 1.3 H2 passes keep `enable_tickets=True`
    # under TSan to cover TLS 1.3 NewSessionTicket + SessionCache + concurrent shards.
    _run_multishard_tsan_pass[P](backend, use_tls=True, num_shards=1)
    _run_multishard_tsan_pass[P](backend, use_tls=True, num_shards=2)
    _ = backend^


struct _CoordArg[P: Proactor](not Movable):
    var rt_ptr: MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin]
    var ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var use_tls: Bool
    var connector: Optional[TlsConnector]
    var ok_total: Atomic[Int]

    def __init__(
        out self,
        rt_ptr: MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin],
        ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        use_tls: Bool,
        var connector: Optional[TlsConnector],
    ):
        self.rt_ptr = rt_ptr
        self.ready_ptr = ready_ptr
        self.addr_ptr = addr_ptr
        self.use_tls = use_tls
        self.connector = connector^
        self.ok_total = Atomic[Int](0)


def _coord_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = arg_opaque.unsafe_bitcast[_CoordArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.001)
    var rptr = arg[].ready_ptr
    var aptr = arg[].addr_ptr

    try:
        if arg[].use_tls:
            var c1 = _TsanClientArg[P](
                rptr, aptr, arg[].connector.copy(), True, False, 8
            )
            var c2 = _TsanClientArg[P](
                rptr, aptr, arg[].connector.copy(), True, False, 8
            )
            var t1 = Thread.spawn(
                _tsan_client_worker[P],
                Pointer(to=c1)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            var t2 = Thread.spawn(
                _tsan_client_worker[P],
                Pointer(to=c2)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            _ = t1.join()
            _ = t2.join()
            if case .some(ref cc1) = c1.connector:
                cc1.clear_cache()
            if case .some(ref cc2) = c2.connector:
                cc2.clear_cache()
            _ = arg[].ok_total.fetch_add[ordering=Ordering.relaxed](
                c1.ok_count.load[ordering=Ordering.acquire]()
                + c2.ok_count.load[ordering=Ordering.acquire]()
            )
        else:
            var c1 = _TsanClientArg[P](
                rptr, aptr, arg[].connector.copy(), False, False, 10
            )
            var c2 = _TsanClientArg[P](
                rptr, aptr, arg[].connector.copy(), False, True, 10
            )
            var t1 = Thread.spawn(
                _tsan_client_worker[P],
                Pointer(to=c1)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            var t2 = Thread.spawn(
                _tsan_client_worker[P],
                Pointer(to=c2)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            _ = t1.join()
            _ = t2.join()
            if case .some(ref cc1) = c1.connector:
                cc1.clear_cache()
            if case .some(ref cc2) = c2.connector:
                cc2.clear_cache()
            _ = arg[].ok_total.fetch_add[ordering=Ordering.relaxed](
                c1.ok_count.load[ordering=Ordering.acquire]()
                + c2.ok_count.load[ordering=Ordering.acquire]()
            )
    except:
        pass

    arg[].rt_ptr[].request_stop()
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _run_multishard_tsan_pass[
    P: Proactor
](backend: OpenSsl3Backend, use_tls: Bool, num_shards: Int = 2) raises:
    var scfg = ServerConfig()
    var cli_conn: Optional[TlsConnector]
    if use_tls:
        var chain = server_chain_pem()
        var alpn = List[String]()
        alpn.append(String("h2"))
        alpn.append(String("http/1.1"))
        var acc = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(),
                    SERVER_KEY_PEM.as_bytes(),
                    Optional(backend.copy()),
                ),
                enable_tickets=True,
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=alpn.copy(),
                ),
            ),
            backend=Optional(backend.copy()),
        )
        scfg.tls_acceptor = Optional(acc^)
        var roots = RootCertStore.empty(Optional(backend.copy()))
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        cli_conn = Optional(
            TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots^),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                ),
                backend=Optional(backend.copy()),
            )
        )
    else:
        cli_conn = Optional(
            TlsConnector(
                TlsClientConfig(),
                backend=Optional(backend.copy()),
            )
        )

    with Runtime[P](
        RuntimeConfig(num_p_shards=num_shards, enable_heartbeat=False)
    ) as rt:
        var req_cnt = Atomic[Int](0)
        var make = SharedMakeService(
            _MultiShardEchoSvc(
                Pointer(to=req_cnt).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            )
        )
        var srv = HttpServer(scfg^)
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)

        var coord = _CoordArg[P](
            Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            use_tls,
            cli_conn^,
        )
        var th = Thread.spawn(
            _coord_worker[P],
            Pointer(to=coord)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )

        srv.serve_all_shards(
            rt[],
            SockAddr.localhost(0),
            make,
            on_bound=Optional(
                Pointer(to=bound_addr).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            ready_flag=Optional(
                Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
        assert_equal(th.join(), Int32(0))
        assert_equal(ready.load[ordering=Ordering.acquire](), UInt8(1))
        assert_true(bound_addr.port() > 0)
        if case .some(ref cc) = coord.connector:
            cc.clear_cache()
        var expected = 16 if use_tls else 20
        assert_equal(coord.ok_total.load[ordering=Ordering.acquire](), expected)
        assert_equal(req_cnt.load[ordering=Ordering.acquire](), expected)
        _ = coord^
        _ = srv^


struct _ExtCaptureThreadArg(not Movable):
    var ext: Optional[Extensions]
    var counter: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin]
    var round_idx: Int

    def __init__(
        out self,
        var ext: Extensions,
        counter: MutPointer[_ExtCounter, MutUnsafeUntrackedOrigin],
        round_idx: Int,
    ):
        self.ext = Optional(ext^)
        self.counter = counter
        self.round_idx = round_idx


def _ext_capture_worker(
    raw: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[MutUnsafeUntrackedOrigin]:
    var arg = raw.unsafe_bitcast[_ExtCaptureThreadArg]()
    var ext = arg[].ext.unsafe_take()
    var cp = arg[].counter
    var r = arg[].round_idx
    _ = ext.insert(_TrackedExtA(String("tsan-", r), cp))
    _ = ext.insert(_TrackedExtB(8, cp))
    var removed_b = ext.remove[_TrackedExtB]()
    _ = removed_b^
    _ = ext^
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def test_extensions_upgrade_capture_cross_thread_tsan() raises:
    var ctr = _ExtCounter()
    var cp = Pointer(to=ctr).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()

    for r in range(80):
        var ext = Extensions()
        var cap = ext._create_upgrade_capture()
        var arg = _ExtCaptureThreadArg(ext^, cp, r)
        var th = Thread.spawn(
            _ext_capture_worker,
            Pointer(to=arg)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        if (r & 1) == 0:
            # Ordered handoff: worker drops ext -> main reclaims uniquely
            assert_equal(th.join(), Int32(0))
            var recovered = cap^.try_into_unique_extensions()
            assert_equal(recovered.len(), 1)
            assert_equal(
                recovered.get[_TrackedExtA]().value()[].tag,
                String("tsan-", r),
            )
            _ = recovered^
        else:
            # Concurrent race: main calls try_into_unique_extensions while worker
            # is mutating/dropping ext -> zero TSan races, zero leaks!
            var maybe_ext = cap^.try_into_unique_extensions()
            if not maybe_ext.is_empty():
                assert_equal(
                    maybe_ext.get[_TrackedExtA]().value()[].tag,
                    String("tsan-", r),
                )
            _ = maybe_ext^
            assert_equal(th.join(), Int32(0))
        _ = arg^

    assert_equal(
        ctr.constructed.load[ordering=Ordering.acquire](),
        ctr.destroyed.load[ordering=Ordering.acquire](),
    )
    assert_true(ctr.constructed.load[ordering=Ordering.acquire]() >= 160)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
