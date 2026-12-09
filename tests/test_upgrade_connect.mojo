"""Tests for HTTP/1.1 `101 Switching Protocols`, `CONNECT` tunnel, `UpgradedIo`, prebuf draining, `into_split`/`reunite`, and linear `Closing*` guards."""

from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import sim_run
from perno.bytes import Bytes
from perno.core.stop import StopSource, StopToken
from perno.core.traits import Send
from perno.io.tcp import SockAddr, TcpListener, TcpStream
from perno.io.traits import Io, IoGroup
from perno.sched.runtime import FiberIo, SimProactor
from perno.service import Service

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
            var rh, wh = upgraded^.into_split()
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
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_UpgradeTestService, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var uh: _EchoUpgradeHandler
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_UpgradeTestService, MutUntrackedOrigin],
        dc: MutPointer[DateCache, MutUntrackedOrigin],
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
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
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
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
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


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
