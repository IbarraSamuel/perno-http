"""Example 4: HTTP/1.1 `101 Switching Protocols` preserving `req.headers`/`req.extensions` & `UpgradedIo` `into_split(io)` + `read_with`."""

from std.collections import Array
from std.testing import assert_equal, assert_true

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    run,
)
from perno.service import Service
from perno.spi import DefaultProactor, Io, Send
from perno_http import (
    DateCache,
    HeaderId,
    HttpError,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradeHandler,
    UpgradedIo,
)


@fieldwise_init
struct _UpgradeContext(Deinitable, Movable, Send):
    var subprotocol: String


@fieldwise_init
struct _WsHandshakeService(Copyable, Deinitable, Movable, Service):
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
        if req.uri.path_span() == "/ws".as_bytes():
            var subproto = String("raw")
            if case .some(p) = req.header(HeaderId.SEC_WEBSOCKET_PROTOCOL):
                subproto = String(from_utf8_lossy=p.as_span())
            _ = req.extensions.insert(_UpgradeContext(subproto))
            _ = req^
            var resp = Response(StatusCode.SWITCHING_PROTOCOLS)
            resp.headers.append(HeaderId.UPGRADE, "websocket")
            resp.headers.append(HeaderId.CONNECTION, "Upgrade")
            resp.headers.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, subproto)
            return resp^
        _ = req^
        return Response.text("http-only")


@fieldwise_init
struct _EchoTunnelHandler(Copyable, Deinitable, Movable, UpgradeHandler):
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
        # Both req.headers and req.extensions are preserved from Service.call!
        assert_equal(
            String(
                from_utf8_lossy=req.header(HeaderId.SEC_WEBSOCKET_PROTOCOL)
                .value()
                .as_span()
            ),
            "chat.v1",
        )
        assert_equal(
            req.extensions.get[_UpgradeContext]().value()[].subprotocol,
            "chat.v1",
        )
        _ = req^
        _ = resp^

        var rh, wh = upgraded^.into_split(io)
        var buf = Array[UInt8, 128](fill=UInt8(0))
        var n = rh.read_with(
            io, Span(buf), Optional(Duration.secs(2)), stop_token
        )
        if n > 0:
            _ = wh.write_with(
                io, Span(buf)[0:n], Optional(Duration.secs(2)), stop_token
            )
        var reunited = rh^.reunite(wh^)
        reunited^.closing(io).close()


struct _UpgSrvArgs(Deinitable, Movable):
    var listener: TcpListener
    var tok: StopToken

    def __init__(out self, var listener: TcpListener, tok: StopToken):
        self.listener = listener^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.tok^)


def _serve_upg(mut io: FiberIo[DefaultProactor], var args: _UpgSrvArgs) raises:
    var listener, tok = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = _WsHandshakeService()
    var dc = DateCache()
    srv.serve_listener(
        io,
        listener^,
        svc,
        dc,
        _EchoTunnelHandler(),
        stop_token=tok,
        usable_stack_bytes=256 * 1024,
    )


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _UpgSrvArgs(listener^, stop_src.token()),
            _serve_upg,
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as cli:
            var raw = String(
                "GET /ws HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Connection: Upgrade\r\n"
                "Upgrade: websocket\r\n"
                "Sec-WebSocket-Protocol: chat.v1\r\n\r\n"
                "PIPELINED_TUNNEL_FRAME"
            )
            _ = cli[].send_all(io, raw.as_bytes())
            var acc = List[UInt8]()
            var tmp = Array[UInt8, 1024](fill=UInt8(0))
            while True:
                var n = cli[].read(io, Span(tmp))
                if n <= 0:
                    break
                for i in range(n):
                    acc.append(tmp[i])
            var wire = String(from_utf8_lossy=Span(acc))
            assert_true(Bool(wire.find("101 Switching Protocols")))
            assert_true(Bool(wire.find("PIPELINED_TUNNEL_FRAME")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("upgrade_tunnel example OK")
        return True

    _ = run(_entry)
