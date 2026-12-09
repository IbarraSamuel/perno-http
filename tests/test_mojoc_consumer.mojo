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
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    sim_run,
)
from perno.bytes import Bytes
from perno.core.traits import Send
from perno.io.traits import Io, IoGroup
from perno.proactor import SimProactor
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import Proactor, Runtime, with_default_runtime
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
    LimitsConfig,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
    Version,
    http_service_fn,
)
from perno_http._compat import PERNO_HTTP_VERSION as COMPAT_VERSION
from perno_http.experimental import HttpRuntimeStats
from perno_http.spi import (
    HTTP_DEFAULT_FIBER_STACK_BYTES,
    Cookie,
    H1Parser,
    H2Codec,
    H2Role,
    HpackDecoder,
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
struct _ConsumerService(Copyable, Deinitable, Movable, Service):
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


struct _ConsumerSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_ConsumerService, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_ConsumerService, MutUntrackedOrigin],
        dc: MutPointer[DateCache, MutUntrackedOrigin],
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
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[
        type_of(http_service_fn(_consumer_handler)), MutUntrackedOrigin
    ]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[
            type_of(http_service_fn(_consumer_handler)), MutUntrackedOrigin
        ],
        dc: MutPointer[DateCache, MutUntrackedOrigin],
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
        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin]()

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
    var dl_ptr: MutPointer[OwnedDLHandle, MutUntrackedOrigin]

    def __init__(
        out self,
        spy_active: Bool,
        dl_ptr: MutPointer[OwnedDLHandle, MutUntrackedOrigin],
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
                MutUntrackedOrigin
            ]()
            var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var dc_ptr = Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin]()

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

    var dl_ptr = Pointer(to=dl).unsafe_origin_cast[MutUntrackedOrigin]()
    var app = _ConsumerLoopbackApp(spy_active, dl_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = dl^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
