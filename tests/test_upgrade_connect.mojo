"""Tests for HTTP/1.1 `101 Switching Protocols`, `CONNECT` tunnel, `UpgradedIo`, prebuf draining, `into_split`/`reunite`, and linear `Closing*` guards."""

from std.collections import Array
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    IoGroup,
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
    AsyncClose,
    AsyncWriteVectored,
    Io,
    Proactor,
    Runtime,
    Send,
    SimProactor,
    SplittableStream,
    with_default_runtime,
)
from perno.sched import RuntimeApp
from perno_tls import MaybeTlsStream

from perno_http.body import Body
from perno_http.date_cache import DateCache
from perno_http.error import HttpError
from perno_http.headers import HeaderId
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server import HttpServer
from perno_http.server_config import ServerConfig, UpgradeHandler
from perno_http.status import StatusCode
from perno_http.upgrade import UpgradedIo


@fieldwise_init
struct _UpgradeExtTag(Copyable, Deinitable, Movable, Send):
    var token_id: Int


@fieldwise_init
struct _UpgradeTestService(Copyable, Deinitable, Movable, Service):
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
        if req.method == Method.CONNECT:
            _ = req^
            return Response(StatusCode.OK)
        var path = String(from_utf8_lossy=req.uri.path().as_span())
        if path == "/ws":
            _ = req.extensions.insert(_UpgradeExtTag(777))
            _ = req^
            var r = Response(StatusCode.SWITCHING_PROTOCOLS)
            try:
                r.headers.append("upgrade", "websocket")
                r.headers.append("connection", "Upgrade")
            except:
                pass
            return r^
        _ = req^
        var msg = String("http:", path)
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(msg.as_bytes())),
        )


@fieldwise_init
struct _EchoUpgradeHandler(Copyable, Deinitable, Movable, UpgradeHandler):
    var split_mode: Bool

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
        _ = resp^
        _ = stop_token
        if self.split_mode:
            var rh, wh = upgraded^.into_split(io)
            var buf = List[UInt8](capacity=256)
            buf.resize(256, UInt8(0))
            var n = rh.read(io, Span(buf))
            if n > 0:
                var msg = String(
                    "split-tunnel:",
                    String(
                        from_utf8_lossy=Span(buf).unsafe_subspan(
                            offset=0, length=n
                        )
                    ),
                )
                wh.write_all(io, msg.as_bytes())
            var reunited = rh^.reunite(wh^)
            var c = reunited^.closing(io)
            c^.close()
            _ = req^
            return

        var has_pre = upgraded.prebuffered_len() > 0
        var proto_hdr = String("none")
        if case .some(pv) = req.headers.get_span(
            HeaderId.SEC_WEBSOCKET_PROTOCOL
        ):
            proto_hdr = String(from_utf8_lossy=pv)
        var ext_id = 0
        if case .some(ep) = req.extensions.get[_UpgradeExtTag]():
            ext_id = ep[].token_id
        with upgraded^.closing(io) as u:
            var acc = String("pre=")
            acc += "1:" if has_pre else "0:"
            acc += String("proto=", proto_hdr, ":ext=", ext_id, ":")
            var buf = List[UInt8](capacity=256)
            buf.resize(256, UInt8(0))
            var n = u[].read(io, Span(buf))
            if n > 0:
                acc += String(
                    from_utf8_lossy=Span(buf).unsafe_subspan(offset=0, length=n)
                )
            u[].write_all(io, acc.as_bytes())
        _ = req^


def _read_until_close[I: Io](mut io: I, mut s: TcpStream) raises -> String:
    var out = List[UInt8]()
    var buf = List[UInt8](capacity=4096)
    buf.resize(4096, UInt8(0))
    while True:
        var n = s.read(io, Span(buf))
        if n <= 0:
            break
        for i in range(n):
            out.append(buf[i])
    return String(from_utf8_lossy=Span(out))


struct _UpgSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_UpgradeTestService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var uh: _EchoUpgradeHandler
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_UpgradeTestService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        uh: _EchoUpgradeHandler,
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.uh = uh.copy()
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _upg_srv_entry(mut sio: FiberIo[SimProactor], var a: _UpgSrvArg) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var uh = a.uh.copy()
    var tok = a.tok.copy()
    srvp[].serve_listener(
        sio,
        a^.into_listener(),
        svcp[],
        dcp[],
        uh^,
        tok,
        usable_stack_bytes=256 * 1024,
    )


def test_h1_upgrade_prebuf_and_pipelining_stop() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var srv = HttpServer(ServerConfig())
        var svc = _UpgradeTestService()
        var dc = DateCache()
        var uh = _EchoUpgradeHandler(split_mode=False)
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _UpgSrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            uh,
            tok,
        )
        grp.spawn(io, sarg^, _upg_srv_entry, usable_stack_bytes=256 * 1024)

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as client:
            var payload = String(
                "GET /first HTTP/1.1\r\nHost: localhost\r\n\r\nGET /ws"
                " HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol:"
                " chat\r\n\r\nRAW_FRAME_BYTES"
            )
            _ = client[].send_all(io, payload.as_bytes())
            var wire = _read_until_close(io, client[])
            assert_true(Bool(wire.find("http:/first")))
            assert_true(Bool(wire.find("101 Switching Protocols")))
            assert_true(
                Bool(wire.find("pre=1:proto=chat:ext=777:RAW_FRAME_BYTES"))
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = uh^
        _ = tok^

    _ = sim_run(_entry, seed=20, strict_fds=True)


def test_h1_connect_tunnel_split_and_reunite() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var srv = HttpServer(ServerConfig())
        var svc = _UpgradeTestService()
        var dc = DateCache()
        var uh = _EchoUpgradeHandler(split_mode=True)
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _UpgSrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            uh,
            tok,
        )
        grp.spawn(io, sarg^, _upg_srv_entry, usable_stack_bytes=256 * 1024)

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as client:
            var payload = String(
                "CONNECT example.com:443 HTTP/1.1\r\nHost:"
                " example.com:443\r\n\r\nTLS_CLIENT_HELLO"
            )
            _ = client[].send_all(io, payload.as_bytes())
            var wire = _read_until_close(io, client[])
            assert_true(Bool(wire.find("200 OK")))
            assert_true(Bool(wire.find("split-tunnel:TLS_CLIENT_HELLO")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = uh^
        _ = tok^

    _ = sim_run(_entry, seed=21, strict_fds=True)


struct _HoldOpenArg(Deinitable, Movable):
    var listener: TcpListener
    var stop_tok: StopToken

    def __init__(out self, var listener: TcpListener, stop_tok: StopToken):
        self.listener = listener^
        self.stop_tok = stop_tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _hold_open_peer[I: Io](mut sio: I, var a: _HoldOpenArg) raises:
    var tok = a.stop_tok.copy()
    var l = a^.into_listener()
    with l^.closing(sio) as lh:
        while not tok.stop_requested():
            var conn: TcpStream
            try:
                conn = lh[].accept_resilient(sio, tok)
            except:
                break
            with conn^.closing(sio) as ch:
                var tmp = Array[UInt8, 16](fill=UInt8(0))
                try:
                    _ = ch[].read_with(sio, Span(tmp), None, tok)
                except:
                    pass


struct _DelayedStopArg(Deinitable, Movable):
    var ss: MutPointer[StopSource, MutUnsafeUntrackedOrigin]
    var delay_ms: Int

    def __init__(
        out self,
        ss: MutPointer[StopSource, MutUnsafeUntrackedOrigin],
        delay_ms: Int,
    ):
        self.ss = ss
        self.delay_ms = delay_ms


def _delayed_stop_fiber[I: Io](mut io: I, var a: _DelayedStopArg) raises:
    try:
        io.sleep(Duration.ms(a.delay_ms))
    except:
        pass
    _ = a.ss[].request_stop(io.worker())


def _run_upgraded_read_with_suite[I: Io](mut io: I) raises:
    comptime assert conforms_to(UpgradedIo, SplittableStream)
    comptime assert conforms_to(UpgradedIo, AsyncClose)
    comptime assert conforms_to(UpgradedIo, AsyncWriteVectored)

    var listener = TcpListener.bind(io, SockAddr.loopback(0))
    var addr = listener.local_addr()
    var srv_stop = StopSource()
    var srv_tok = srv_stop.token()
    var grp = IoGroup.for_io(io)
    grp.spawn(
        io,
        _HoldOpenArg(listener^, srv_tok),
        _hold_open_peer[I],
        usable_stack_bytes=128 * 1024,
    )

    # 1. UpgradedIo.read_with: prebuf -> TIMED_OUT -> mid-flight STOPPED -> pre-requested STOPPED
    var tcp1 = TcpStream.connect(io, addr)
    var u1 = UpgradedIo(
        MaybeTlsStream[TcpStream].plain(tcp1^),
        Bytes.from_static("PREBUF"),
    )
    var buf = Array[UInt8, 32](fill=UInt8(0))
    var n_pre = u1.read_with(io, Span(buf), Optional(Duration.ms(1)))
    assert_equal(n_pre, 6)
    assert_equal(String(from_utf8_lossy=Span(buf)[0:6]), "PREBUF")

    var timed_out = False
    try:
        _ = u1.read_with(io, Span(buf), Optional(Duration.ms(15)))
    except err:
        timed_out = err == IoError.TIMED_OUT
    assert_true(timed_out, "UpgradedIo.read_with must raise IoError.TIMED_OUT")

    var read_stop1 = StopSource()
    var rtok1 = read_stop1.token()
    var stop_grp1 = IoGroup.for_io(io)
    stop_grp1.spawn(
        io,
        _DelayedStopArg(
            Pointer(to=read_stop1).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            10,
        ),
        _delayed_stop_fiber[I],
        usable_stack_bytes=64 * 1024,
    )
    var got_stopped1 = False
    try:
        _ = u1.read_with(io, Span(buf), Optional(Duration.secs(5)), rtok1)
    except err:
        got_stopped1 = err == IoError.STOPPED
    assert_true(
        got_stopped1,
        "UpgradedIo.read_with must raise IoError.STOPPED mid-flight",
    )
    _ = stop_grp1^.wait_all(io)

    # Pre-requested stop raises STOPPED immediately
    var got_pre_stop1 = False
    try:
        _ = u1.read_with(io, Span(buf), Optional(Duration.secs(5)), rtok1)
    except err:
        got_pre_stop1 = err == IoError.STOPPED
    assert_true(got_pre_stop1)
    _ = rtok1^
    _ = read_stop1^
    u1^.close(io)

    # 2. UpgradedReadHalf.read_with via UpgradedIo.into_split(io): prebuf -> TIMED_OUT -> STOPPED
    var tcp2 = TcpStream.connect(io, addr)
    var u2 = UpgradedIo(
        MaybeTlsStream[TcpStream].plain(tcp2^),
        Bytes.from_static("HALF"),
    )
    var rh, wh = u2^.into_split(io)
    var n_hpre = rh.read_with(io, Span(buf), Optional(Duration.ms(1)))
    assert_equal(n_hpre, 4)
    assert_equal(String(from_utf8_lossy=Span(buf)[0:4]), "HALF")

    var half_timed_out = False
    try:
        _ = rh.read_with(io, Span(buf), Optional(Duration.ms(15)))
    except err:
        half_timed_out = err == IoError.TIMED_OUT
    assert_true(
        half_timed_out,
        "UpgradedReadHalf.read_with must raise IoError.TIMED_OUT",
    )

    var read_stop2 = StopSource()
    var rtok2 = read_stop2.token()
    var stop_grp2 = IoGroup.for_io(io)
    stop_grp2.spawn(
        io,
        _DelayedStopArg(
            Pointer(to=read_stop2).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            10,
        ),
        _delayed_stop_fiber[I],
        usable_stack_bytes=64 * 1024,
    )
    var half_stopped = False
    try:
        _ = rh.read_with(io, Span(buf), Optional(Duration.secs(5)), rtok2)
    except err:
        half_stopped = err == IoError.STOPPED
    assert_true(
        half_stopped,
        "UpgradedReadHalf.read_with must raise IoError.STOPPED mid-flight",
    )
    _ = stop_grp2^.wait_all(io)
    _ = rtok2^
    _ = read_stop2^
    rh^.close(io)
    wh^.close(io)

    # 3. Error path on into_split(io) when stream has an invalid FD (zero FD leak)
    var u3 = UpgradedIo(MaybeTlsStream[TcpStream].plain(TcpStream(Int32(-1))))
    var got_badf = False
    try:
        var r3, w3 = u3^.into_split(io)
        r3^.abort(io)
        w3^.abort(io)
    except err:
        got_badf = err == IoError.BADF
    assert_true(got_badf)

    _ = srv_stop.request_stop(io.worker())
    _ = grp^.wait_all(io)
    _ = srv_tok^
    _ = srv_stop^


def test_upgraded_io_read_with_prebuf_timeout_stop_and_split_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        _run_upgraded_read_with_suite(io)

    _ = sim_run(_entry, seed=22, strict_fds=True)


struct _LiveUpgradeApp(RuntimeApp):
    comptime Result = Bool

    def __init__(out self):
        pass

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            _run_upgraded_read_with_suite(io)
            return True

        return rt.run_fiber(_entry)


def test_upgraded_io_read_with_live_tcp_timeout_and_stop() raises:
    var app = _LiveUpgradeApp()
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
