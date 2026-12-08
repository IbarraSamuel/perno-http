"""Example 1: HTTP/1.1 keep-alive & pipelined server + `ClientConnection` roundtrip."""

from std.memory import MutPointer, Pointer
from std.testing import assert_equal

from perno import (
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    run,
)
from perno.bytes import Bytes
from perno.proactor import DefaultProactor
from perno_http import (
    Body,
    ClientConnection,
    DateCache,
    FnService,
    HeaderId,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    http_service_fn,
)
from perno_tls import MaybeTlsStream


def _handle_request(var req: Request) -> Response:
    var path = req.uri.path()
    if path.as_span() == "/ping".as_bytes():
        _ = req^
        return Response.text("pong")
    _ = req^
    return Response.with_status(
        StatusCode.NOT_FOUND, Body.from_static("not found")
    )


struct _ServerArgs(Deinitable, Movable):
    var listener: TcpListener
    var stop_token: StopToken

    def __init__(out self, var listener: TcpListener, stop_token: StopToken):
        self.listener = listener^
        self.stop_token = stop_token.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.stop_token^)


def _serve_task(mut io: FiberIo[DefaultProactor], var args: _ServerArgs) raises:
    var listener, tok = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = http_service_fn(_handle_request)
    var dc = DateCache()
    srv.serve_listener(
        io,
        listener^,
        svc,
        dc,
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
            _ServerArgs(listener^, stop_src.token()),
            _serve_task,
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        var conn = ClientConnection.handshake_h1(
            io, MaybeTlsStream[TcpStream].plain(tcp^)
        )
        with conn^.closing(io) as cli:
            for _ in range(3):
                var req = (
                    Request.builder()
                    .uri("/ping")
                    .header(HeaderId.HOST, "localhost")
                    .build()
                )
                var resp = cli.send(io, req^)
                assert_equal(resp.status, StatusCode.OK)
                var date_hdr = resp.header(HeaderId.DATE)
                assert_equal(Bool(date_hdr), True)
                var body_bytes = resp.take_body().collect(io)
                assert_equal(
                    String(from_utf8_lossy=body_bytes.as_span()), "pong"
                )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("h1_server example OK")
        return True

    _ = run(_entry)
