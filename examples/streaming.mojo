"""Example 5: Streaming `Body.stream` with trailers and `LinearBody` guard."""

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
from perno.bytes import Bytes
from perno.io.traits import Io
from perno.proactor import DefaultProactor
from perno.service import Service
from perno_http import (
    Body,
    BodyStream,
    ClientConnection,
    DateCache,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
)
from perno_tls import MaybeTlsStream


@fieldwise_init
struct _StreamService(Copyable, Deinitable, Movable, Service):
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
        var chunks: List[Bytes] = [
            Bytes.from_static("chunk-one;"),
            Bytes.from_static("chunk-two"),
        ]
        var trailers = HeaderMap()
        trailers.append("x-checksum", "crc32-ok")
        var stream = BodyStream.from_chunks(chunks^, Optional(trailers^))
        return Response(
            status=StatusCode.OK,
            body=Body.stream(stream^),
        )


struct _StreamSrvArgs(Deinitable, Movable):
    var listener: TcpListener
    var tok: StopToken

    def __init__(out self, var listener: TcpListener, tok: StopToken):
        self.listener = listener^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.tok^)


def _serve_stream(
    mut io: FiberIo[DefaultProactor], var args: _StreamSrvArgs
) raises:
    var listener, tok = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = _StreamService()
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
            _StreamSrvArgs(listener^, stop_src.token()),
            _serve_stream,
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        var conn = ClientConnection.handshake_h1(
            io, MaybeTlsStream[TcpStream].plain(tcp^)
        )
        with conn^.closing(io) as cli:
            var req = (
                Request.builder()
                .uri("/stream")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var resp = cli.send(io, req^)
            assert_equal(resp.status, StatusCode.OK)
            var linear = resp.take_body().into_linear()
            var payload = linear^.collect(io)
            assert_equal(
                String(from_utf8_lossy=payload.as_span()),
                "chunk-one;chunk-two",
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("streaming example OK")
        return True

    _ = run(_entry)
