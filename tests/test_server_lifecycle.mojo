"""Server lifecycle tests: `!Send` shard-local `MakeService` & teardown ordering, `SharedMakeService`, multi-shard `serve_all_shards`, `ClosingHttpConnection`, `ArcConnectionInfo`, & `Extensions`."""

from std.atomic import Atomic, Ordering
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
from perno.service import Layer, Service
from perno.spi import (
    CoreShard,
    EpollProactor,
    FiberExecutor,
    Io,
    KqueueProactor,
    LocalNotify,
    Proactor,
    Send,
    SimProactor,
    Sync,
)
from perno.sys.thread import Thread, pthread_self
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

from perno_http._compat import rebind_var
from perno_http.body import Body
from perno_http.connection_info import ArcConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.error import HttpError
from perno_http.experimental import HttpRuntimeStats
from perno_http.extensions import Extensions
from perno_http.headers import HeaderId
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server import ClosingHttpConnection, HttpServer
from perno_http.server_config import ServerConfig, UpgradeHandler
from perno_http.service import (
    LayeredMakeService,
    MakeService,
    SharedMakeService,
    http_service_fn,
)
from perno_http.status import StatusCode
from perno_http.upgrade import UpgradedIo
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


# ===-----------------------------------------------------------------------===#
# !Send Shard-Local Service State (Non-Atomic Refcount & Thread Affinity Check)
# ===-----------------------------------------------------------------------===#


struct _LifecycleTracker(Defaultable, not Movable, Sync):
    var shards_created: Atomic[Int]
    var shards_destroyed: Atomic[Int]
    var same_thread_ok: Atomic[Int]
    var zero_inflight_ok: Atomic[Int]
    var total_requests: Atomic[Int]
    var shard_idx_mask: Atomic[Int]
    var shutdown_called: Atomic[Int]
    var shutdown_before_deinit_ok: Atomic[Int]
    var shutdown_same_thread_ok: Atomic[Int]
    var shutdown_zero_inflight_ok: Atomic[Int]
    var layer_shutdown_called: Atomic[Int]
    var layer_shard_mask: Atomic[Int]

    def __init__(out self):
        self.shards_created = Atomic[Int](0)
        self.shards_destroyed = Atomic[Int](0)
        self.same_thread_ok = Atomic[Int](0)
        self.zero_inflight_ok = Atomic[Int](0)
        self.total_requests = Atomic[Int](0)
        self.shard_idx_mask = Atomic[Int](0)
        self.shutdown_called = Atomic[Int](0)
        self.shutdown_before_deinit_ok = Atomic[Int](0)
        self.shutdown_same_thread_ok = Atomic[Int](0)
        self.shutdown_zero_inflight_ok = Atomic[Int](0)
        self.layer_shutdown_called = Atomic[Int](0)
        self.layer_shard_mask = Atomic[Int](0)


struct _ShardLocalBox(Deinitable, Movable):
    var refcount: Int  # Non-atomic: strictly !Send, single shard thread only!
    var in_flight: Int
    var shard_id: Int
    var owner_tid: Int
    var shutdown_called: Bool
    var tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        shard_id: Int,
        owner_tid: Int,
        tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin],
    ):
        self.refcount = 1
        self.in_flight = 0
        self.shard_id = shard_id
        self.owner_tid = owner_tid
        self.shutdown_called = False
        self.tracker = tracker


struct _ShardLocalService(Copyable, Deinitable, Movable, Service):
    """Explicitly `!Send` shard-local service with non-atomic rc state."""

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _box: Optional[MutPointer[_ShardLocalBox, MutUnsafeUntrackedOrigin]]

    def __init__(
        out self, box: MutPointer[_ShardLocalBox, MutUnsafeUntrackedOrigin]
    ):
        self._box = Optional(box)

    def __init__(out self, *, copy: Self):
        self._box = copy._box
        if case .some(bp) = self._box:
            bp[].refcount += 1

    def __init__(out self, *, deinit move: Self):
        self._box = move._box

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        _ = io
        if case .some(bp) = self._box:
            bp[].shutdown_called = True
            var cur_tid = Int(pthread_self())
            if cur_tid == bp[].owner_tid:
                _ = (
                    bp[]
                    .tracker[]
                    .shutdown_same_thread_ok.fetch_add[
                        ordering=Ordering.relaxed
                    ](1)
                )
            if bp[].in_flight == 0:
                _ = (
                    bp[]
                    .tracker[]
                    .shutdown_zero_inflight_ok.fetch_add[
                        ordering=Ordering.relaxed
                    ](1)
                )
            _ = (
                bp[]
                .tracker[]
                .shutdown_called.fetch_add[ordering=Ordering.release](1)
            )

    def __deinit__(deinit self):
        if case .some(bp) = self._box:
            bp[].refcount -= 1
            if bp[].refcount == 0:
                var cur_tid = Int(pthread_self())
                if cur_tid == bp[].owner_tid:
                    _ = (
                        bp[]
                        .tracker[]
                        .same_thread_ok.fetch_add[ordering=Ordering.relaxed](1)
                    )
                if bp[].in_flight == 0:
                    _ = (
                        bp[]
                        .tracker[]
                        .zero_inflight_ok.fetch_add[ordering=Ordering.relaxed](
                            1
                        )
                    )
                if bp[].shutdown_called:
                    _ = (
                        bp[]
                        .tracker[]
                        .shutdown_before_deinit_ok.fetch_add[
                            ordering=Ordering.relaxed
                        ](1)
                    )
                _ = (
                    bp[]
                    .tracker[]
                    .shards_destroyed.fetch_add[ordering=Ordering.release](1)
                )
                bp.unsafe_deinit_pointee()
                dealloc(
                    Allocation[_ShardLocalBox](
                        unsafe_owned_ptr=bp,
                        layout=Layout[_ShardLocalBox].single(),
                    )
                )

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        var bp = self._box.value()
        bp[].in_flight += 1
        try:
            io.sleep(Duration.ns(200_000))
        except:
            pass
        var sid = bp[].shard_id
        var port = UInt16(0)
        if case .some(ref ci) = req.connection_info:
            port = ci.peer_addr().port()
        _ = (
            bp[]
            .tracker[]
            .total_requests.fetch_add[ordering=Ordering.relaxed](1)
        )
        bp[].in_flight -= 1
        _ = req^
        var msg = String("shard=", sid, ",peer_port=", port)
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(msg.as_bytes())),
        )


struct _ShardLocalMakeService(MakeService, Movable, Sync):
    comptime Svc = _ShardLocalService

    var tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin],
    ):
        self.tracker = tracker

    def make_service(mut self, shard_idx: Int) raises -> _ShardLocalService:
        var a = alloc(Layout[_ShardLocalBox].single())
        var bp = a^.unsafe_leak()
        var tid = Int(pthread_self())
        bp.unsafe_write(_ShardLocalBox(shard_idx, tid, self.tracker))
        _ = self.tracker[].shard_idx_mask.fetch_add[ordering=Ordering.relaxed](
            1 << shard_idx
        )
        _ = self.tracker[].shards_created.fetch_add[ordering=Ordering.release](
            1
        )
        return _ShardLocalService(bp)


# ===-----------------------------------------------------------------------===#
# Multi-Shard `serve_all_shards` + `!Send` MakeService & Shutdown Teardown
# ===-----------------------------------------------------------------------===#


struct _ClientThreadArg[P: Proactor](not Movable):
    var rt_ptr: MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin]
    var bound_addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var ok_count: Atomic[Int]

    def __init__(
        out self,
        rt_ptr: MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin],
        bound_addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
    ):
        self.rt_ptr = rt_ptr
        self.bound_addr_ptr = bound_addr_ptr
        self.ready_ptr = ready_ptr
        self.ok_count = Atomic[Int](0)


struct _CliTaskArg[P: Proactor](Deinitable, Movable):
    var cid: Int
    var addr: SockAddr
    var ok_count: MutPointer[Atomic[Int], MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        cid: Int,
        addr: SockAddr,
        ok_count: MutPointer[Atomic[Int], MutUnsafeUntrackedOrigin],
    ):
        self.cid = cid
        self.addr = addr.copy()
        self.ok_count = ok_count


def _cli_task_entry[
    P: Proactor
](mut cio: FiberIo[P], var a: _CliTaskArg[P]) raises:
    var tcp = TcpStream.connect(cio, a.addr)
    with tcp^.closing(cio) as c:
        var req_s = String(
            "GET /ping-",
            a.cid,
            " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        _ = c[].send_all(cio, req_s.as_bytes())
        var out = List[UInt8]()
        var buf = List[UInt8](capacity=2048)
        buf.resize(2048, UInt8(0))
        while True:
            var n = c[].read(cio, Span(buf))
            if n <= 0:
                break
            for i in range(n):
                out.append(buf[i])
        var wire = String(from_utf8_lossy=Span(out))
        if Bool(wire.find("shard=")) and Bool(wire.find("peer_port=")):
            _ = a.ok_count[].fetch_add[ordering=Ordering.relaxed](1)


def _client_driver_entry[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = arg_opaque.unsafe_bitcast[_ClientThreadArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.0005)
    var addr = arg[].bound_addr_ptr[].copy()
    var ok_ptr = Pointer(to=arg[].ok_count).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    try:
        var cli_shard = CoreShard[P]()
        var cli_exec = FiberExecutor(cli_shard)

        def _run_clients(mut io: FiberIo[P]) raises {imm addr, imm ok_ptr}:
            var grp = IoGroup.for_io(io)
            for idx in range(6):
                grp.spawn(
                    io,
                    _CliTaskArg[P](idx, addr, ok_ptr),
                    _cli_task_entry[P],
                    usable_stack_bytes=128 * 1024,
                )
            grp^.wait_all_raising(io)

        cli_exec.run_fiber(_run_clients)
    except:
        pass

    arg[].rt_ptr[].request_stop()
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def test_multishard_serve_all_shards_and_nonsend_make_service_teardown() raises:
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor
    with Runtime[P](
        RuntimeConfig(num_p_shards=2, enable_heartbeat=False)
    ) as rt:
        var tracker = _LifecycleTracker()
        var make = _ShardLocalMakeService(
            Pointer(to=tracker).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        var srv = HttpServer(ServerConfig())
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)

        var cli_arg = _ClientThreadArg[P](
            Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var th = Thread.spawn(
            _client_driver_entry[P],
            Pointer(to=cli_arg)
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
        _ = th.join()
        _ = th^
        assert_equal(ready.load[ordering=Ordering.acquire](), UInt8(1))
        assert_true(bound_addr.port() > 0)

        assert_equal(cli_arg.ok_count.load[ordering=Ordering.acquire](), 6)
        assert_equal(
            tracker.total_requests.load[ordering=Ordering.acquire](), 6
        )
        assert_equal(
            tracker.shards_created.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shards_destroyed.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.same_thread_ok.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.zero_inflight_ok.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shard_idx_mask.load[ordering=Ordering.acquire](), 0b11
        )
        assert_equal(
            tracker.shutdown_called.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shutdown_before_deinit_ok.load[ordering=Ordering.acquire](),
            2,
        )
        assert_equal(
            tracker.shutdown_same_thread_ok.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shutdown_zero_inflight_ok.load[ordering=Ordering.acquire](),
            2,
        )


# ===-----------------------------------------------------------------------===#
# SharedMakeService + FnService Smoke Test
# ===-----------------------------------------------------------------------===#


def _ok_fn(var req: Request) -> Response:
    var p = String(from_utf8_lossy=req.uri.path().as_span())
    _ = req^
    var msg = String("shared:", p)
    return Response(
        status=StatusCode.OK,
        body=Body.full(Bytes.copy_from(msg.as_bytes())),
    )


def svc_call_helper[
    I: Io, S: Service & Deinitable
](mut io: I, var svc: S, var req: Request) raises -> Response where (
    S.Request == Request and S.Response == Response and S.Error == HttpError
):
    var s = svc^
    try:
        var raw = s.call(io, rebind_var[S.Request](req^), StopToken())
        return rebind_var[Response](raw^)
    except err:
        var herr = rebind_var[HttpError](err^)
        raise Error(String(herr))


def test_shared_make_service_and_fn_service() raises:
    def _sim_entry(mut io: FiberIo[SimProactor]) raises:
        var sms = SharedMakeService(http_service_fn(_ok_fn))
        var svc0 = sms.make_service(0)
        var svc1 = sms.make_service(1)
        _ = sms^
        var resp0 = svc_call_helper(io, svc0^, Request.get("/ok"))
        var body0 = resp0.body.as_bytes()
        assert_true(Bool(body0))
        assert_equal(
            String(from_utf8_lossy=body0.value().as_span()), "shared:/ok"
        )
        var resp1 = svc_call_helper(io, svc1^, Request.get("/ok2"))
        var body1 = resp1.body.as_bytes()
        assert_true(Bool(body1))
        assert_equal(
            String(from_utf8_lossy=body1.value().as_span()), "shared:/ok2"
        )

    _ = sim_run(_sim_entry, seed=40, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# ClosingHttpConnection, ArcConnectionInfo (PeerAddr + TLS), & Extensions
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ExtTag(Copyable, Deinitable, Movable, Send):
    var label: String


@fieldwise_init
struct _ConnInfoAndExtService(Copyable, Deinitable, Movable, Service):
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
        _ = req.extensions.insert(_ExtTag("checked"))
        var ext_ok = False
        if case .some(ref tag) = req.extensions.get[_ExtTag]():
            ext_ok = tag[].label == "checked"

        var port = UInt16(0)
        var is_tls = False
        var alpn = String("none")
        if case .some(ref ci) = req.connection_info:
            port = ci.peer_addr().port()
            is_tls = ci.is_tls()
            if case .some(ref a) = ci.alpn():
                alpn = a

        _ = req^
        var msg = String(
            "ext=",
            ext_ok,
            ",port_nz=",
            port > 0,
            ",tls=",
            is_tls,
            ",alpn=",
            alpn,
        )
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(msg.as_bytes())),
        )


struct _PlainAcceptArg(Deinitable, Movable):
    var l: TcpListener
    var svc: MutPointer[_ConnInfoAndExtService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var l: TcpListener,
        svc: MutPointer[_ConnInfoAndExtService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin],
    ):
        self.l = l^
        self.svc = svc
        self.dc = dc
        self.cfg = cfg

    def into_listener(deinit self) -> TcpListener:
        return self.l^


def _plain_accept_entry(
    mut sio: FiberIo[SimProactor], var a: _PlainAcceptArg
) raises:
    var svcp = a.svc
    var dcp = a.dc
    var cfgp = a.cfg
    var l = a^.into_listener()
    with l^.closing(sio) as lc:
        var tcp1 = lc[].accept_resilient(sio)
        var ch1 = ClosingHttpConnection.from_tcp(sio, tcp1^)
        ch1^.serve(svcp[], dcp[], cfgp[])

        var tcp2 = lc[].accept_resilient(sio)
        var ch2 = ClosingHttpConnection.from_tcp(sio, tcp2^)
        ch2^.close()


struct _TlsAcceptArg(Deinitable, Movable):
    var l: TcpListener
    var acc: MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin]
    var svc: MutPointer[_ConnInfoAndExtService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var l: TcpListener,
        acc: MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin],
        svc: MutPointer[_ConnInfoAndExtService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin],
    ):
        self.l = l^
        self.acc = acc
        self.svc = svc
        self.dc = dc
        self.cfg = cfg

    def into_listener(deinit self) -> TcpListener:
        return self.l^


def _tls_accept_entry(
    mut sio: FiberIo[SimProactor], var a: _TlsAcceptArg
) raises:
    var accp = a.acc
    var svcp = a.svc
    var dcp = a.dc
    var cfgp = a.cfg
    var l = a^.into_listener()
    with l^.closing(sio) as lc:
        var raw = lc[].accept_resilient(sio)
        var tls = accp[].accept(sio, raw^)
        var ch = ClosingHttpConnection.from_tls(sio, tls^)
        ch^.serve(svcp[], dcp[], cfgp[])


def test_closing_http_connection_conn_info_and_extensions() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var p = io.proactor_ptr()
        var cur_ns = p[].wall_now_ns()
        p[].set_wall_clock_skew_ns(
            Int64(VALID_NOT_BEFORE_SECS + 10_000) * 1_000_000_000 - cur_ns
        )
        var dc = DateCache()
        var svc = _ConnInfoAndExtService()
        var cfg = ServerConfig()

        # 1. Plaintext ClosingHttpConnection.from_tcp().serve(...)
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var grp = IoGroup.for_io(io)
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var cfg_ptr = Pointer(to=cfg).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _PlainAcceptArg(listener^, svc_ptr, dc_ptr, cfg_ptr),
            _plain_accept_entry,
            usable_stack_bytes=256 * 1024,
        )

        var c1 = TcpStream.connect(io, addr)
        with c1^.closing(io) as client:
            _ = client[].send_all(
                io,
                "GET /ci HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " close\r\n\r\n".as_bytes(),
            )
            var out = List[UInt8]()
            var buf = List[UInt8](capacity=2048)
            buf.resize(2048, UInt8(0))
            while True:
                var n = client[].read(io, Span(buf))
                if n <= 0:
                    break
                for i in range(n):
                    out.append(buf[i])
            var wire = String(from_utf8_lossy=Span(out))
            assert_true(
                Bool(wire.find("ext=True,port_nz=True,tls=False,alpn=none"))
            )

        var c2 = TcpStream.connect(io, addr)
        with c2^.closing(io) as client2:
            var buf2 = List[UInt8](capacity=64)
            buf2.resize(64, UInt8(0))
            var n2 = client2[].read(io, Span(buf2))
            assert_equal(n2, 0)

        _ = grp^.wait_all(io)

        # 2. TLS ClosingHttpConnection.from_tls().serve(...)
        var cert = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
        var alpn1 = List[String]()
        alpn1.append("http/1.1")
        var acc = TlsAcceptor(
            TlsServerConfig(
                cert^,
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=alpn1^,
                ),
            )
        )
        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var alpn2 = List[String]()
        alpn2.append("http/1.1")
        var conn = TlsConnector(
            TlsClientConfig(
                root_store=Optional(store^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=alpn2^,
                ),
            )
        )

        var tl = TcpListener.bind(io, SockAddr.localhost(0))
        var taddr = tl.local_addr()
        var tgrp = IoGroup.for_io(io)
        var acc_ptr = Pointer(to=acc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        tgrp.spawn(
            io,
            _TlsAcceptArg(tl^, acc_ptr, svc_ptr, dc_ptr, cfg_ptr),
            _tls_accept_entry,
            usable_stack_bytes=256 * 1024,
        )

        var rtcp = TcpStream.connect(io, taddr)
        var ctls = conn.connect(io, rtcp^, "localhost", taddr.port())
        with ctls^.closing(io) as client3:
            client3[].write_all(
                io,
                "GET /tlsci HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " close\r\n\r\n".as_bytes(),
            )
            var out3 = List[UInt8]()
            var buf3 = List[UInt8](capacity=2048)
            buf3.resize(2048, UInt8(0))
            while True:
                var n = client3[].read(io, Span(buf3))
                if n <= 0:
                    break
                for i in range(n):
                    out3.append(buf3[i])
            var wire3 = String(from_utf8_lossy=Span(out3))
            assert_true(
                Bool(wire3.find("ext=True,port_nz=True,tls=True,alpn=http/1.1"))
            )

        _ = tgrp^.wait_all(io)
        _ = acc^
        _ = svc^
        _ = dc^
        _ = cfg^

    _ = sim_run(_entry, seed=41, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Regression Tests: h2c Sniff Stop/Timeout & H1 In-Flight Stop Drain
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _SlowDrainH1Service(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var entered: MutPointer[LocalNotify, MutUnsafeUntrackedOrigin]
    var hold_ms: Int

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        self.entered[].notify_one()
        try:
            io.sleep(Duration.ms(self.hold_ms))
        except:
            pass
        _ = req^
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from("h1-drained".as_bytes())),
        )


struct _H1SrvSpawnArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_SlowDrainH1Service, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_SlowDrainH1Service, MutUnsafeUntrackedOrigin],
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


def _h1_drain_srv_entry(
    mut sio: FiberIo[SimProactor], var a: _H1SrvSpawnArg
) raises:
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


def test_h2c_sniff_stop_and_header_read_timeout() raises:
    def _entry_timeout(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig(
            header_read_timeout=Optional(Duration.ms(25)),
            enable_h1=True,
            enable_h2=True,
            enable_h2c_prior_knowledge=True,
        )
        var srv = HttpServer(cfg^)
        var n_dummy = LocalNotify()
        var svc = _SlowDrainH1Service(
            Pointer(to=n_dummy).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            0,
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _H1SrvSpawnArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _h1_drain_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        # Idle plaintext client sends nothing -> header_read_timeout closes it.
        var c = TcpStream.connect(io, addr)
        with c^.closing(io) as client:
            var buf = List[UInt8](capacity=64)
            buf.resize(64, UInt8(0))
            var n = client[].read(io, Span(buf))
            assert_equal(n, 0)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^
        _ = n_dummy^

    _ = sim_run(_entry_timeout, seed=42, strict_fds=True)

    def _entry_stop(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig(
            header_read_timeout=Optional(Duration.secs(30)),
            enable_h1=True,
            enable_h2=True,
            enable_h2c_prior_knowledge=True,
        )
        var srv = HttpServer(cfg^)
        var n_dummy = LocalNotify()
        var svc = _SlowDrainH1Service(
            Pointer(to=n_dummy).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            0,
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _H1SrvSpawnArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _h1_drain_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        # Idle plaintext client blocked in h2c sniff -> StopToken unblocks shutdown immediately.
        var c = TcpStream.connect(io, addr)
        io.sleep(Duration.ms(5))
        var t0 = io.io_now_ns()
        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        var elapsed_ns = io.io_now_ns() - t0
        assert_true(elapsed_ns < UInt64(1_000_000_000))
        c^.close(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^
        _ = n_dummy^

    _ = sim_run(_entry_stop, seed=43, strict_fds=True)


def test_h1_inflight_response_finishes_on_stop_drain() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig(
            graceful_shutdown_timeout=Duration.secs(2),
            enable_h1=True,
            enable_h2=True,
            enable_h2c_prior_knowledge=True,
        )
        var srv = HttpServer(cfg^)
        var entered = LocalNotify()
        var svc = _SlowDrainH1Service(
            Pointer(to=entered).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            25,
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _H1SrvSpawnArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _h1_drain_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        var c = TcpStream.connect(io, addr)
        with c^.closing(io) as client:
            _ = client[].send_all(
                io, "GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n".as_bytes()
            )
            _ = io.async_op(entered.notified())
            _ = stop_src.request_stop(io.worker())

            var out = List[UInt8]()
            var buf = List[UInt8](capacity=2048)
            buf.resize(2048, UInt8(0))
            while True:
                var n = client[].read(io, Span(buf))
                if n <= 0:
                    break
                for i in range(n):
                    out.append(buf[i])
            var wire = String(from_utf8_lossy=Span(out))
            assert_true(Bool(wire.find("HTTP/1.1 200")))
            assert_true(Bool(wire.find("connection: close")))
            assert_true(Bool(wire.find("h1-drained")))

        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^
        _ = entered^

    _ = sim_run(_entry, seed=44, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Wave 3: LayeredMakeService `shard_idx` Propagation & Single-Shard Shutdown
# ===-----------------------------------------------------------------------===#


struct _ShardTagService[S: Service](
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    comptime Request = Self.S.Request
    comptime Response = Self.S.Response
    comptime Error = Self.S.Error

    var _inner: Self.S
    var _shard_idx: Int
    var _tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var inner: Self.S,
        shard_idx: Int,
        tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin],
    ):
        self._inner = inner^
        self._shard_idx = shard_idx
        self._tracker = tracker

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Self.S.Request, tok: StopToken
    ) raises Self.S.Error -> Self.S.Response:
        var resp = self._inner.call(io, req^, tok)
        comptime if Self.S.Response == Response:
            var http_resp = rebind_var[Response](resp^)
            var sid_str = String(self._shard_idx)
            http_resp.headers.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static("x-layer-shard"),
                Bytes.copy_from(sid_str.as_bytes()),
            )
            return rebind_var[Self.S.Response](http_resp^)
        return resp^

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        _ = self._tracker[].layer_shutdown_called.fetch_add[
            ordering=Ordering.release
        ](1)
        self._inner.on_shard_shutdown(io)


struct _ShardTagLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    comptime Wrapped[S: Service] = _ShardTagService[S]

    var tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        tracker: MutPointer[_LifecycleTracker, MutUnsafeUntrackedOrigin],
    ):
        self.tracker = tracker

    def layer[S: Service](deinit self, var inner: S) -> Self.Wrapped[S]:
        return _ShardTagService[S](inner^, -1, self.tracker)

    def layer_for_shard[
        S: Service
    ](deinit self, var inner: S, shard_idx: Int) -> Self.Wrapped[S]:
        _ = self.tracker[].layer_shard_mask.fetch_add[
            ordering=Ordering.relaxed
        ](1 << shard_idx)
        return _ShardTagService[S](inner^, shard_idx, self.tracker)


def _layered_cli_task_entry[
    P: Proactor
](mut cio: FiberIo[P], var a: _CliTaskArg[P]) raises:
    var tcp = TcpStream.connect(cio, a.addr)
    with tcp^.closing(cio) as c:
        var req_s = String(
            "GET /layered-",
            a.cid,
            " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        _ = c[].send_all(cio, req_s.as_bytes())
        var out = List[UInt8]()
        var buf = List[UInt8](capacity=2048)
        buf.resize(2048, UInt8(0))
        while True:
            var n = c[].read(cio, Span(buf))
            if n <= 0:
                break
            for i in range(n):
                out.append(buf[i])
        var wire = String(from_utf8_lossy=Span(out))
        var matched_0 = Bool(wire.find("x-layer-shard: 0")) and Bool(
            wire.find("shard=0,")
        )
        var matched_1 = Bool(wire.find("x-layer-shard: 1")) and Bool(
            wire.find("shard=1,")
        )
        if matched_0 or matched_1:
            _ = a.ok_count[].fetch_add[ordering=Ordering.relaxed](1)


def _layered_client_driver_entry[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = arg_opaque.unsafe_bitcast[_ClientThreadArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.0005)
    var addr = arg[].bound_addr_ptr[].copy()
    var ok_ptr = Pointer(to=arg[].ok_count).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    try:
        var cli_shard = CoreShard[P]()
        var cli_exec = FiberExecutor(cli_shard)

        def _run_clients(mut io: FiberIo[P]) raises {imm addr, imm ok_ptr}:
            var grp = IoGroup.for_io(io)
            for idx in range(6):
                grp.spawn(
                    io,
                    _CliTaskArg[P](idx, addr, ok_ptr),
                    _layered_cli_task_entry[P],
                    usable_stack_bytes=128 * 1024,
                )
            grp^.wait_all_raising(io)

        cli_exec.run_fiber(_run_clients)
    except:
        pass

    arg[].rt_ptr[].request_stop()
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


struct _SingleShardSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_ShardLocalService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_ShardLocalService, MutUnsafeUntrackedOrigin],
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


def _single_shard_srv_entry(
    mut sio: FiberIo[SimProactor], var a: _SingleShardSrvArg
) raises:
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


def test_wave3_layered_make_service_shard_idx_and_single_shard_shutdown() raises:
    # A. Multi-shard LayeredMakeService propagates shard_idx + on_shard_shutdown
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor
    with Runtime[P](
        RuntimeConfig(num_p_shards=2, enable_heartbeat=False)
    ) as rt:
        var tracker = _LifecycleTracker()
        var tracker_ptr = Pointer(to=tracker).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var layered: LayeredMakeService[
            _ShardLocalMakeService, _ShardTagLayer
        ] = _ShardLocalMakeService(tracker_ptr).with_layer(
            _ShardTagLayer(tracker_ptr)
        )
        var srv = HttpServer(ServerConfig())
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)

        var cli_arg = _ClientThreadArg[P](
            Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var th = Thread.spawn(
            _layered_client_driver_entry[P],
            Pointer(to=cli_arg)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )

        srv.serve_all_shards(
            rt[],
            SockAddr.localhost(0),
            layered,
            on_bound=Optional(
                Pointer(to=bound_addr).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            ready_flag=Optional(
                Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
        _ = th.join()
        _ = th^
        assert_equal(ready.load[ordering=Ordering.acquire](), UInt8(1))
        assert_true(bound_addr.port() > 0)

        assert_equal(cli_arg.ok_count.load[ordering=Ordering.acquire](), 6)
        assert_equal(
            tracker.total_requests.load[ordering=Ordering.acquire](), 6
        )
        assert_equal(
            tracker.shard_idx_mask.load[ordering=Ordering.acquire](), 0b11
        )
        assert_equal(
            tracker.layer_shard_mask.load[ordering=Ordering.acquire](), 0b11
        )
        assert_equal(
            tracker.layer_shutdown_called.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shutdown_called.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shutdown_before_deinit_ok.load[ordering=Ordering.acquire](),
            2,
        )
        assert_equal(
            tracker.shutdown_same_thread_ok.load[ordering=Ordering.acquire](), 2
        )
        assert_equal(
            tracker.shutdown_zero_inflight_ok.load[ordering=Ordering.acquire](),
            2,
        )
        assert_equal(
            tracker.shards_destroyed.load[ordering=Ordering.acquire](), 2
        )

    # B. Single-shard HttpServer.serve_listener invokes svc.on_shard_shutdown(io)
    def _single_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var tracker = _LifecycleTracker()
        var make = _ShardLocalMakeService(
            Pointer(to=tracker).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        var svc = make.make_service(0)
        var srv = HttpServer(ServerConfig())
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SingleShardSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _single_shard_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        var c = TcpStream.connect(io, addr)
        with c^.closing(io) as client:
            _ = client[].send_all(
                io,
                "GET /single HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " close\r\n\r\n".as_bytes(),
            )
            var out = List[UInt8]()
            var buf = List[UInt8](capacity=512)
            buf.resize(512, UInt8(0))
            while True:
                var n = client[].read(io, Span(buf))
                if n <= 0:
                    break
                for i in range(n):
                    out.append(buf[i])
            var wire = String(from_utf8_lossy=Span(out))
            assert_true(Bool(wire.find("shard=0,")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

        # on_shard_shutdown fired before svc is dropped, with 0 in-flight requests!
        assert_equal(
            tracker.shutdown_called.load[ordering=Ordering.acquire](), 1
        )
        assert_equal(
            tracker.shutdown_zero_inflight_ok.load[ordering=Ordering.acquire](),
            1,
        )
        assert_equal(
            tracker.shards_destroyed.load[ordering=Ordering.acquire](), 0
        )
        _ = svc^
        assert_equal(
            tracker.shards_destroyed.load[ordering=Ordering.acquire](), 1
        )
        assert_equal(
            tracker.shutdown_before_deinit_ok.load[ordering=Ordering.acquire](),
            1,
        )
        _ = srv^
        _ = dc^
        _ = tok^
        _ = make^
        return True

    assert_true(sim_run(_single_entry, seed=45, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# P2-1b / P2-3: ServerConfig.capture_connection_info & capture_tls_connection_info
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ConnInfoInspectSvc(Copyable, Deinitable, Movable, Send, Service):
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
        var summary = String("ci=none")
        if case .some(ref ci) = req.connection_info:
            var has_tls = "1" if Bool(ci.tls()) else "0"
            var is_tls = "1" if ci.is_tls() else "0"
            var alpn = String("none")
            if case .some(ref a) = ci.alpn():
                alpn = a
            var lport = Int(ci.local_addr().port())
            summary = String(
                "ci=some,is_tls=",
                is_tls,
                ",has_tls=",
                has_tls,
                ",alpn=",
                alpn,
                ",lport_nz=",
                "1" if lport > 0 else "0",
            )
        _ = req^
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(summary.as_bytes())),
        )


struct _ConnInfoSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_ConnInfoInspectSvc, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_ConnInfoInspectSvc, MutUnsafeUntrackedOrigin],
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


def _conn_info_srv_entry(
    mut io: FiberIo[SimProactor], var a: _ConnInfoSrvArg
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


def _run_conn_info_mode(
    use_tls: Bool,
    capture_ci: Bool,
    capture_tls_ci: Bool,
) raises -> String:
    def _entry(
        mut io: FiberIo[SimProactor],
    ) raises {use_tls, capture_ci, capture_tls_ci} -> String:
        var cfg = ServerConfig(
            capture_connection_info=capture_ci,
            capture_tls_connection_info=capture_tls_ci,
        )
        if use_tls:
            var alpn = List[String]()
            alpn.append(String("http/1.1"))
            var acc = TlsAcceptor(
                TlsServerConfig(
                    CertKeyPair.from_pem_bytes(
                        server_chain_pem().as_bytes(),
                        SERVER_KEY_PEM.as_bytes(),
                    ),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                )
            )
            cfg.tls_acceptor = Optional(acc^)

        var srv = HttpServer(cfg^)
        var svc = _ConnInfoInspectSvc()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _ConnInfoSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _conn_info_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        var wire: String
        if use_tls:
            var roots = RootCertStore.empty()
            _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
            var alpn_c = List[String]()
            alpn_c.append(String("http/1.1"))
            var conn = TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots^),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn_c^,
                    ),
                )
            )
            var tcp = TcpStream.connect(io, addr)
            var tls = conn.connect(io, tcp^, "localhost")
            with tls^.closing(io) as client:
                _ = client[].write_all(
                    io,
                    "GET /ci HTTP/1.1\r\nHost: localhost\r\nConnection:"
                    " close\r\n\r\n".as_bytes(),
                )
                var out = List[UInt8]()
                var buf = List[UInt8](capacity=512)
                buf.resize(512, UInt8(0))
                while True:
                    var n = client[].read(io, Span(buf))
                    if n <= 0:
                        break
                    for i in range(n):
                        out.append(buf[i])
                wire = String(from_utf8_lossy=Span(out))
        else:
            var c = TcpStream.connect(io, addr)
            with c^.closing(io) as client:
                _ = client[].send_all(
                    io,
                    "GET /ci HTTP/1.1\r\nHost: localhost\r\nConnection:"
                    " close\r\n\r\n".as_bytes(),
                )
                var out = List[UInt8]()
                var buf = List[UInt8](capacity=512)
                buf.resize(512, UInt8(0))
                while True:
                    var n = client[].read(io, Span(buf))
                    if n <= 0:
                        break
                    for i in range(n):
                        out.append(buf[i])
                wire = String(from_utf8_lossy=Span(out))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^
        return wire^

    return sim_run(_entry, seed=71, strict_fds=True).into_value()


def test_capture_connection_info_and_tls_connection_info_flags() raises:
    # 1. Plaintext default (True): ArcConnectionInfo populated
    var plain_on = _run_conn_info_mode(
        use_tls=False, capture_ci=True, capture_tls_ci=True
    )
    assert_true(
        Bool(plain_on.find("ci=some,is_tls=0,has_tls=0,alpn=none,lport_nz=1")),
        plain_on,
    )

    # 2. Plaintext capture_connection_info=False: req.connection_info is None
    var plain_off = _run_conn_info_mode(
        use_tls=False, capture_ci=False, capture_tls_ci=True
    )
    assert_true(Bool(plain_off.find("ci=none")), plain_off)

    # 3. TLS default (True, True): full TlsConnectionInfo populated
    var tls_full = _run_conn_info_mode(
        use_tls=True, capture_ci=True, capture_tls_ci=True
    )
    assert_true(
        Bool(
            tls_full.find("ci=some,is_tls=1,has_tls=1,alpn=http/1.1,lport_nz=1")
        ),
        tls_full,
    )

    # 4. TLS capture_tls_connection_info=False: skips tls.connection_info() but keeps is_tls + alpn!
    var tls_light = _run_conn_info_mode(
        use_tls=True, capture_ci=True, capture_tls_ci=False
    )
    assert_true(
        Bool(
            tls_light.find(
                "ci=some,is_tls=1,has_tls=0,alpn=http/1.1,lport_nz=1"
            )
        ),
        tls_light,
    )

    # 5. TLS capture_connection_info=False: req.connection_info is None
    var tls_off = _run_conn_info_mode(
        use_tls=True, capture_ci=False, capture_tls_ci=False
    )
    assert_true(Bool(tls_off.find("ci=none")), tls_off)


# ===-----------------------------------------------------------------------===#
# P2-15a: HttpServer.serve_all_shards `stats` & `(Service, UpgradeHandler)` Overload
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _UpgradeDemoService(Copyable, Deinitable, Movable, Send, Service):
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
        var is_up = req.headers.contains(HeaderId.UPGRADE)
        _ = req^
        if is_up:
            var resp = Response(status=StatusCode.SWITCHING_PROTOCOLS)
            resp.headers.append("upgrade", "echo")
            resp.headers.append("connection", "Upgrade")
            return resp^
        return Response(status=StatusCode.OK, body=Body.from_static("plain-ok"))


@fieldwise_init
struct _CountingUpgradeHandler(
    Copyable, Deinitable, Movable, Send, UpgradeHandler
):
    var upgrades: MutPointer[Atomic[Int], MutUnsafeUntrackedOrigin]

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
        _ = self.upgrades[].fetch_add(1)
        var buf = List[UInt8](capacity=64)
        buf.resize(64, UInt8(0))
        var n = upgraded.read(io, Span(buf))
        if n > 0:
            upgraded.write_all(io, Span(buf).unsafe_subspan(offset=0, length=n))
        try:
            upgraded.shutdown_write(io)
        except:
            pass
        upgraded^.close(io)


def _stats_upgrade_client_entry[
    P: Proactor
](raw: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = raw.unsafe_bitcast[_ClientThreadArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.002)
    var target = arg[].bound_addr_ptr[].copy()
    try:
        var cli_shard = CoreShard[P]()
        var cli_exec = FiberExecutor(cli_shard)

        def _cli(mut io: FiberIo[P]) raises {imm target} -> Int:
            var ok = 0
            # 1. Two regular H1 requests
            for _ in range(2):
                var c = TcpStream.connect(io, target)
                with c^.closing(io) as s:
                    _ = s[].send_all(
                        io,
                        "GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection:"
                        " close\r\n\r\n".as_bytes(),
                    )
                    var out = List[UInt8]()
                    var buf = List[UInt8](capacity=256)
                    buf.resize(256, UInt8(0))
                    while True:
                        var n: Int
                        try:
                            n = s[].read(io, Span(buf))
                        except:
                            break
                        if n <= 0:
                            break
                        for i in range(n):
                            out.append(buf[i])
                    if Bool(String(from_utf8_lossy=Span(out)).find("plain-ok")):
                        ok += 1

            # 2. One HTTP/1.1 101 Upgrade request + echo payload
            var cu = TcpStream.connect(io, target)
            with cu^.closing(io) as s:
                _ = s[].send_all(
                    io,
                    (
                        "GET /up HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Connection: Upgrade\r\n"
                        "Upgrade: echo\r\n\r\n"
                        "ping-up"
                    ).as_bytes(),
                )
                var out = List[UInt8]()
                var buf = List[UInt8](capacity=256)
                buf.resize(256, UInt8(0))
                while True:
                    var n: Int
                    try:
                        n = s[].read(io, Span(buf))
                    except:
                        break
                    if n <= 0:
                        break
                    for i in range(n):
                        out.append(buf[i])
                    var cur = String(from_utf8_lossy=Span(out))
                    if Bool(cur.find("101 Switching Protocols")) and Bool(
                        cur.find("ping-up")
                    ):
                        break
                var wire = String(from_utf8_lossy=Span(out))
                if Bool(wire.find("101 Switching Protocols")) and Bool(
                    wire.find("ping-up")
                ):
                    ok += 1
            return ok

        var res = cli_exec.run_fiber(_cli)
        deinit(cli_exec^)
        arg[].ok_count.store[ordering=Ordering.release](res)
    except e:
        print("_stats_upgrade_client_entry error:", e)
        arg[].ok_count.store[ordering=Ordering.release](-1)
    arg[].rt_ptr[].request_stop()
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def test_serve_all_shards_stats_and_service_upgrade_overload() raises:
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor
    with Runtime[P](
        RuntimeConfig(num_p_shards=2, enable_heartbeat=False)
    ) as rt:
        var srv = HttpServer(ServerConfig())
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)
        var upgrades = Atomic[Int](0)
        var stats = HttpRuntimeStats()

        var cli_arg = _ClientThreadArg[P](
            Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var th = Thread.spawn(
            _stats_upgrade_client_entry[P],
            Pointer(to=cli_arg)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )

        # Exercise the new (Service, UpgradeHandler) + stats overload!
        srv.serve_all_shards(
            rt[],
            SockAddr.localhost(0),
            _UpgradeDemoService(),
            _CountingUpgradeHandler(
                Pointer(to=upgrades).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            on_bound=Optional(
                Pointer(to=bound_addr).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            ready_flag=Optional(
                Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
            stats=Optional(
                Pointer(to=stats).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
        _ = th.join()
        _ = th^
        assert_equal(ready.load[ordering=Ordering.acquire](), UInt8(1))
        assert_true(bound_addr.port() > 0)

        assert_equal(cli_arg.ok_count.load[ordering=Ordering.acquire](), 3)
        assert_equal(upgrades.load[ordering=Ordering.acquire](), 1)
        assert_equal(stats.connections_accepted, UInt64(3))
        assert_equal(stats.connections_closed, UInt64(3))
        assert_equal(stats.active_connections, UInt64(0))
        assert_equal(stats.h1_requests, UInt64(3))
        assert_equal(stats.upgrades_completed, UInt64(1))
        assert_true(stats.bytes_read > UInt64(0))
        assert_true(stats.bytes_written > UInt64(0))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
