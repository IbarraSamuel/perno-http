"""Example 1: HTTP/1.1 keep-alive server with shard-aware `MakeService`, `on_shard_shutdown`, `Uri.path_span()`, and `parse_http_date`."""

from std.memory import MutPointer, Pointer
from std.testing import assert_equal, assert_true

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
from perno.service import Service
from perno.spi import DefaultProactor, Io
from perno_http import (
    Body,
    ClientConnection,
    DateCache,
    HeaderId,
    HttpError,
    HttpServer,
    MakeService,
    Request,
    Response,
    ServerConfig,
    StatusCode,
)
from perno_http.spi import parse_http_date
from perno_tls import MaybeTlsStream


@fieldwise_init
struct _PingService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var shard_idx: Int
    var shutdown_count: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        if req.uri.path_span() == "/ping".as_bytes():
            _ = req^
            return Response.text("pong")
        _ = req^
        return Response.with_status(
            StatusCode.NOT_FOUND, Body.from_static("not found")
        )

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        _ = io
        self.shutdown_count[] += 1


struct _PingMakeService(MakeService, Movable):
    comptime Svc = _PingService

    var shutdown_count: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self, shutdown_count: MutPointer[Int, MutUnsafeUntrackedOrigin]
    ):
        self.shutdown_count = shutdown_count

    def make_service(mut self, shard_idx: Int) raises -> _PingService:
        return _PingService(shard_idx, self.shutdown_count)


struct _ServerArgs(Deinitable, Movable):
    var listener: TcpListener
    var stop_token: StopToken
    var shutdown_count: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var listener: TcpListener,
        stop_token: StopToken,
        shutdown_count: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.listener = listener^
        self.stop_token = stop_token.copy()
        self.shutdown_count = shutdown_count

    def into_parts(
        deinit self,
    ) -> Tuple[
        TcpListener, StopToken, MutPointer[Int, MutUnsafeUntrackedOrigin]
    ]:
        return (self.listener^, self.stop_token^, self.shutdown_count)


def _serve_task(mut io: FiberIo[DefaultProactor], var args: _ServerArgs) raises:
    var listener, tok, shutdown_count = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var make = _PingMakeService(shutdown_count)
    var svc = make.make_service(0)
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
        var shutdown_count = 0
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _ServerArgs(
                listener^,
                stop_src.token(),
                Pointer(to=shutdown_count).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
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
                assert_true(Bool(date_hdr))
                var parsed_date = parse_http_date(date_hdr.value().as_span())
                assert_true(Bool(parsed_date))
                var body_bytes = resp.take_body().collect(io)
                assert_equal(
                    String(from_utf8_lossy=body_bytes.as_span()), "pong"
                )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        assert_equal(shutdown_count, 1)
        print("h1_server example OK")
        return True

    _ = run(_entry)
