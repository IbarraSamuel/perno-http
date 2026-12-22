"""Downstream `.mojoc` & `pixi-build-mojo` consumer verification suite.

Runs isolated from source `.mojo` files (using only precompiled `perno_http.mojoc`,
`perno_tls.mojoc`, and `perno.mojoc`, zero `-I` source access when installed via
`pixi-build-mojo`) under both `mojo run --Werror` and `mojo build --Werror -O3`
(+ `alloc_spy == 0` steady-state verification).
"""

from std.collections import List
from std.ffi import OwnedDLHandle
from std.memory import MutPointer, Pointer
from std.os import getenv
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
    sim_run,
)
from perno.bytes import Bytes
from perno.sched import RuntimeApp
from perno.service import Layer, Service
from perno.spi import Io, Proactor, Send, SimProactor, with_default_runtime
from perno_tls import MaybeTlsStream
from perno_http import (
    PERNO_HTTP_VERSION,
    Body,
    BodyChannel,
    ClientBuilder,
    DateCache,
    Extensions,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    HttpClient,
    HttpError,
    HttpServer,
    LayeredMakeService,
    LimitsConfig,
    MakeService,
    Method,
    Request,
    Response,
    ServerConfig,
    SharedMakeService,
    StatusCode,
    UpgradedIo,
    Uri,
    Version,
    http_service_fn,
)
from perno_http._compat import PERNO_HTTP_VERSION as COMPAT_VERSION
from perno_http.experimental import HttpRuntimeStats
from perno_http.spi import (
    HTTP_DEFAULT_FIBER_STACK_BYTES,
    Cookie,
    CookieJar,
    CookieJarConfig,
    H1Parser,
    H2Codec,
    H2ExtendedConnectProtocol,
    H2Role,
    H2SettingId,
    HpackDecoder,
    MultipartEvent,
    MultipartForm,
    MultipartLimits,
    MultipartParser,
    MultipartPart,
    parse_byte_range,
    parse_http_date,
)


@fieldwise_init
struct _ConsumerTag(Copyable, Deinitable, Movable, Send):
    var value: Int


def _consumer_handler(var req: Request) -> Response:
    _ = req^
    return Response(
        status=StatusCode.OK,
        body=Body.from_static("mojoc-ok"),
    )


@fieldwise_init
struct _ConsumerService(Copyable, Deinitable, Movable, Send, Service):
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
        _ = req^
        return Response(
            status=StatusCode.OK,
            body=Body.from_static("mojoc-loopback-ok"),
        )


def test_consumer_tiers_primitives_and_extensions() raises:
    assert_equal(PERNO_HTTP_VERSION, COMPAT_VERSION)

    var hdrs = HeaderMap()
    hdrs.append(HeaderId.HOST, "example.com")
    hdrs.append("x-custom", "val1")
    hdrs.append("x-custom", "val2")
    assert_equal(len(hdrs), 3)
    assert_equal(
        String(from_utf8_lossy=hdrs.get(HeaderId.HOST).value().as_span()),
        "example.com",
    )

    var ext = Extensions()
    assert_true(ext.is_empty())
    _ = ext.insert(_ConsumerTag(42))
    assert_equal(ext.get[_ConsumerTag]().value()[].value, 42)
    assert_equal(ext.remove[_ConsumerTag]().value().value, 42)
    assert_true(ext.is_empty())

    var req = (
        Request.builder()
        .method(Method.GET)
        .uri("/api/v1?x=1")
        .version(Version.HTTP_1_1)
        .header(HeaderId.USER_AGENT, "perno-consumer")
        .extension(_ConsumerTag(9))
        .build()
    )
    assert_equal(req.extensions.get[_ConsumerTag]().value()[].value, 9)
    assert_equal(String(from_utf8_lossy=req.uri.path().as_span()), "/api/v1")
    _ = req^

    var resp = Response.text("hello-consumer")
    assert_equal(resp.status, StatusCode.OK)
    _ = resp^

    var stats = HttpRuntimeStats()
    stats.record_h1_request()
    assert_equal(stats.h1_requests, UInt64(1))

    # Exercise Wave-1 Tier-1 & Tier-2 exports across `.mojoc` boundary
    var hdrs_web = HeaderMap()
    hdrs_web.append(HeaderId.X_CONTENT_TYPE_OPTIONS, "nosniff")
    hdrs_web.append(HeaderId.X_ACCEL_BUFFERING, "no")
    assert_equal(len(hdrs_web), 2)

    var cfg_nt = (
        ClientBuilder()
        .no_tls()
        .h1_limits(LimitsConfig())
        .h2_settings(H2SettingsConfig())
        .build()
    )
    assert_true(cfg_nt.tls_disabled)

    var u_sp = Uri.parse(Bytes.from_static("/hello?a=1"))
    assert_equal(String(from_utf8_lossy=u_sp.path_span()), "/hello")
    assert_equal(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT".as_bytes()).value(),
        UInt64(784111777),
    )
    var rng = parse_byte_range("bytes=0-9".as_bytes(), Int64(100))
    assert_true(rng.is_partial())
    var ck = Cookie(name=String("sid"), value=String("ok"))
    assert_true(len(ck.to_set_cookie_bytes()) > 0)

    var tx_c, body_c = BodyChannel.create(capacity=4)
    assert_true(tx_c.try_send_data(Bytes.from_static("chan")))
    tx_c.close()
    _ = body_c^
    assert_true(HTTP_DEFAULT_FIBER_STACK_BYTES >= 64 * 1024)

    var p = H1Parser()
    _ = p^
    var h2 = H2Codec(role=H2Role.SERVER)
    _ = h2^
    var hd = HpackDecoder()
    _ = hd^

    # Exercise v0.2.0 core APIs across `.mojoc` boundary
    assert_equal(PERNO_HTTP_VERSION, "0.2.0")
    assert_equal(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt16(0x8))
    var h2_cfg = H2SettingsConfig()
    h2_cfg.enable_connect_protocol = True
    assert_true(h2_cfg.enable_connect_protocol)
    var ext_proto = H2ExtendedConnectProtocol(Bytes.from_static("websocket"))
    var ext2 = Extensions()
    _ = ext2.insert(ext_proto^)
    assert_equal(
        String(
            from_utf8_lossy=ext2.get[H2ExtendedConnectProtocol]()
            .value()[]
            .value.as_span()
        ),
        "websocket",
    )
    var cj_cfg = CookieJarConfig()
    var jar = CookieJar(cj_cfg)
    assert_equal(len(jar), 0)
    var cfg_ck = ClientBuilder().no_tls().cookie_store(True).build()
    assert_true(Bool(cfg_ck.cookie_jar_config))
    var ck_exp = Cookie(
        name=String("sid"),
        value=String("ok"),
        expires=Optional(UInt64(1893456000)),
    )
    assert_true(Bool(ck_exp.expires))
    var mp_form = MultipartForm.with_boundary("mojocb").text(
        String("a"), String("1")
    )
    var mp_hdrs = HeaderMap()
    mp_hdrs.append(HeaderId.SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate")
    assert_equal(len(mp_hdrs), 1)
    var mp_ct = mp_form.content_type_header()
    assert_true(len(mp_ct) > 0)
    var mp_parser = MultipartParser("mojocb", MultipartLimits())
    _ = mp_parser^
    _ = mp_form^


struct _ConsumerSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_ConsumerService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_ConsumerService, MutUnsafeUntrackedOrigin],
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


def _consumer_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _ConsumerSrvArg) raises:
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


struct _ConsumerFnSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[
        type_of(http_service_fn(_consumer_handler)), MutUnsafeUntrackedOrigin
    ]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[
            type_of(http_service_fn(_consumer_handler)),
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


def _consumer_fn_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _ConsumerFnSrvArg) raises:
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


def test_consumer_sim_proactor_server_client_and_date_cache() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var dc = DateCache()
        var d0 = dc.get_bytes(io)
        assert_equal(len(d0), 29)

        var srv = HttpServer(ServerConfig())
        var svc = _ConsumerService()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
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
            _ConsumerSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _consumer_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = ClientBuilder().http1_only().build_local(io)
            with cli^.closing(io) as c:
                var url = String("http://127.0.0.1:", addr.port(), "/sim")
                var resp = c.get(io, url)
                assert_equal(resp.status, StatusCode.OK)
                var body = resp.take_body().collect(io)
                assert_equal(
                    String(from_utf8_lossy=body.as_span()), "mojoc-loopback-ok"
                )
                assert_true(Bool(resp.headers.get(HeaderId.DATE)))
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=99, strict_fds=True).into_value())


struct _ConsumerLoopbackApp(RuntimeApp):
    comptime Result = Bool
    var spy_active: Bool
    var dl_ptr: MutPointer[OwnedDLHandle, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        spy_active: Bool,
        dl_ptr: MutPointer[OwnedDLHandle, MutUnsafeUntrackedOrigin],
    ):
        self.spy_active = spy_active
        self.dl_ptr = dl_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var spy_active = self.spy_active
        var dl_ptr = self.dl_ptr

        def _entry(
            mut io: FiberIo[P],
        ) raises {imm spy_active, var dl_ptr} -> Bool:
            var srv = HttpServer(ServerConfig())
            var svc = http_service_fn(_consumer_handler)
            var dc = DateCache()
            var listener = TcpListener.bind(io, SockAddr.localhost(0))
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
                _ConsumerFnSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
                _consumer_fn_srv_entry[P],
                usable_stack_bytes=256 * 1024,
            )

            try:
                var cli = ClientBuilder().http1_only().build_local(io)
                with cli^.closing(io) as c:
                    var url_str = String(
                        "http://127.0.0.1:", addr.port(), "/ping"
                    )
                    var uri = Uri.parse(Bytes.copy_from(url_str.as_bytes()))

                    for _ in range(16):
                        var req = Request(method=Method.GET, uri=uri.copy())
                        var resp = c.send(io, req^)
                        assert_equal(resp.status, StatusCode.OK)
                        _ = resp.take_body().collect(io)
                        _ = resp^

                    if spy_active:
                        var f_reset = dl_ptr[].get_function[NoneType](
                            "perno_alloc_spy_reset"
                        )
                        var f_count = dl_ptr[].get_function[UInt64](
                            "perno_alloc_spy_count"
                        )
                        f_reset()
                        for _ in range(64):
                            var req = Request(method=Method.GET, uri=uri.copy())
                            var resp = c.send(io, req^)
                            assert_equal(resp.status, StatusCode.OK)
                            _ = resp.take_body().collect(io)
                            _ = resp^
                        assert_equal(
                            f_count(),
                            UInt64(0),
                            (
                                "mojoc consumer steady-state H1.1 must hit 0"
                                " allocs"
                            ),
                        )
            except err:
                _ = stop_src.request_stop(io.worker())
                _ = grp^.wait_all(io)
                raise err^

            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = srv^
            _ = svc^
            _ = dc^
            return True

        return rt.run_fiber(_entry)


def test_consumer_live_loopback_and_alloc_spy() raises:
    var dl = OwnedDLHandle()
    var spy_active = dl.check_symbol(
        "perno_alloc_spy_count"
    ) and dl.check_symbol("perno_alloc_spy_reset")
    if getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1":
        assert_true(
            spy_active,
            "PERNO_REQUIRE_ALLOC_SPY=1 set but alloc_spy symbols are missing",
        )

    var dl_ptr = Pointer(to=dl).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _ConsumerLoopbackApp(spy_active, dl_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = dl^


@fieldwise_init
struct _ConsumerShardService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var shard_idx: Int
    var shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        _ = req^
        var body = String("shard:", self.shard_idx)
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(body.as_bytes())),
        )

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        _ = io
        self.shutdown_ptr[] += 1


struct _ConsumerMakeService(MakeService, Movable):
    comptime Svc = _ConsumerShardService

    var shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self, shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    ):
        self.shutdown_ptr = shutdown_ptr

    def make_service(mut self, shard_idx: Int) raises -> _ConsumerShardService:
        return _ConsumerShardService(shard_idx, self.shutdown_ptr)


struct _ConsumerTagService[S: Service](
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
    var _layer_shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var inner: Self.S,
        shard_idx: Int,
        layer_shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self._inner = inner^
        self._shard_idx = shard_idx
        self._layer_shutdown_ptr = layer_shutdown_ptr

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Self.S.Request, tok: StopToken
    ) raises Self.S.Error -> Self.S.Response:
        return self._inner.call(io, req^, tok)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._layer_shutdown_ptr[] += 1
        self._inner.on_shard_shutdown(io)


struct _ConsumerTagLayer(Copyable, Deinitable, Layer, Movable):
    comptime Wrapped[S: Service] = _ConsumerTagService[S]

    var _layer_shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self, layer_shutdown_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    ):
        self._layer_shutdown_ptr = layer_shutdown_ptr

    def layer[S: Service](deinit self, var inner: S) -> Self.Wrapped[S]:
        return _ConsumerTagService[S](inner^, -1, self._layer_shutdown_ptr)

    def layer_for_shard[
        S: Service
    ](deinit self, var inner: S, shard_idx: Int) -> Self.Wrapped[S]:
        return _ConsumerTagService[S](
            inner^, shard_idx, self._layer_shutdown_ptr
        )


def test_consumer_wave3_layered_make_service_and_upgraded_io() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # 1. Tier-1 SharedMakeService + LayeredMakeService across `.mojoc` boundary
        var shared = SharedMakeService(_ConsumerService())
        var s0 = shared.make_service(0)
        var r0 = s0.call(io, Request.get("/shared"), StopToken())
        assert_equal(r0.status, StatusCode.OK)
        _ = r0^
        _ = s0^
        _ = shared^

        var inner_sd = 0
        var layer_sd = 0
        var lms = LayeredMakeService(
            _ConsumerMakeService(
                Pointer(to=inner_sd).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            _ConsumerTagLayer(
                Pointer(to=layer_sd).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
        )
        var wrapped = lms.make_service(3)
        assert_equal(wrapped._shard_idx, 3)
        var rw = wrapped.call(io, Request.get("/layered"), StopToken())
        assert_equal(rw.status, StatusCode.OK)
        var bw = rw.take_body().collect(io)
        assert_equal(String(from_utf8_lossy=bw.as_span()), "shard:3")
        lms.on_shard_shutdown(io, wrapped)
        assert_equal(layer_sd, 1)
        assert_equal(inner_sd, 1)
        _ = wrapped^
        _ = lms^

        # 2. Tier-1 UpgradedIo.read_with + into_split(io) + reunite() across `.mojoc`
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var cli = TcpStream.connect(io, addr)
        var srv = listener.accept(io)
        listener^.close(io)

        var upg = UpgradedIo(
            MaybeTlsStream[TcpStream].plain(srv^),
            Bytes.from_static("pre:"),
        )
        var rx = List[UInt8](capacity=16)
        rx.resize(16, UInt8(0))
        var n_pre = upg.read_with(
            io, Span(rx), Optional(Duration.ms(20)), StopToken()
        )
        assert_equal(n_pre, 4)
        assert_equal(
            String(from_utf8_lossy=Span(rx).unsafe_subspan(offset=0, length=4)),
            "pre:",
        )

        var r_half, w_half = upg^.into_split(io)
        _ = cli.send_all(io, "ping".as_bytes())
        var n_net = r_half.read_with(
            io, Span(rx), Optional(Duration.ms(50)), StopToken()
        )
        assert_equal(n_net, 4)
        assert_equal(
            String(from_utf8_lossy=Span(rx).unsafe_subspan(offset=0, length=4)),
            "ping",
        )
        var nw = w_half.write_with(
            io, "pong".as_bytes(), Optional(Duration.ms(50)), StopToken()
        )
        assert_equal(nw, 4)
        var n_cli = cli.read(io, Span(rx))
        assert_equal(n_cli, 4)
        assert_equal(
            String(from_utf8_lossy=Span(rx).unsafe_subspan(offset=0, length=4)),
            "pong",
        )

        var reunited = r_half^.reunite(w_half^)
        reunited^.close(io)
        cli^.close(io)
        return True

    assert_true(sim_run(_entry, seed=100, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
