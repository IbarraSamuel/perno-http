"""Example 6: v0.2.0 Core Showcase under `SimProactor` (`CookieJar`, `MultipartForm`/`MultipartParser`, and RFC 8441 H2 Extended CONNECT).

Uses strictly core `perno_http` + `perno_http.spi` (zero optional sibling imports).
"""

from std.collections import Array, List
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
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Io, SimProactor
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    ClientBuilder,
    ClientConnection,
    DateCache,
    H2SettingsConfig,
    HeaderId,
    HttpError,
    HttpErrorCode,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
    Version,
)
from perno_http.spi import (
    H2ExtendedConnectProtocol,
    H2StreamIo,
    MultipartEvent,
    MultipartForm,
    MultipartParser,
    parse_multipart_boundary,
)
from perno_tls import MaybeTlsStream


# ===-----------------------------------------------------------------------===#
# 1. HTTP/1.1 App: RFC 6265 Set-Cookie Redirect + Sans-I/O MultipartParser
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _H1AppService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var path = String(from_utf8_lossy=req.uri.path_span())
        if path == "/login":
            _ = req^
            var resp = Response(StatusCode.FOUND)
            resp.headers.append(
                HeaderId.SET_COOKIE, "sid=tok42; Path=/; HttpOnly"
            )
            resp.headers.append(HeaderId.LOCATION, "/profile")
            return resp^

        if path == "/profile":
            var cookie_val = String("missing")
            if case .some(ck) = req.header(HeaderId.COOKIE):
                cookie_val = String(from_utf8_lossy=ck.as_span())
            _ = req^
            var out = String("cookie=", cookie_val)
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(out.as_bytes())),
            )

        if path == "/upload":
            var ct = req.header(HeaderId.CONTENT_TYPE).value().copy()
            var boundary = parse_multipart_boundary(ct.as_span())
            var body_bytes = req.take_body().collect(io, stop_token=tok)
            _ = req^

            var parser = MultipartParser(boundary)
            parser.feed(body_bytes.as_span())
            parser.finish_eof()
            var summary = String("")
            var cur_name = String("")
            var cur_data = BytesMut(capacity=64)
            while True:
                var ev = parser.next_event()
                if ev.kind == MultipartEvent.KIND_PART_HEADERS:
                    var meta = ev^.take_meta()
                    cur_name = meta.name
                    cur_data.clear()
                elif ev.kind == MultipartEvent.KIND_PART_DATA:
                    var chunk = ev^.take_data()
                    cur_data.extend(chunk.as_span())
                elif ev.kind == MultipartEvent.KIND_PART_END:
                    if summary.byte_length() > 0:
                        summary += ";"
                    summary += String(
                        cur_name,
                        "=",
                        String(from_utf8_lossy=cur_data.as_span()),
                    )
                elif ev.kind == MultipartEvent.KIND_FINISHED:
                    break
            return Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(summary.as_bytes())),
            )

        _ = req^
        return Response.with_status(StatusCode.NOT_FOUND)


struct _H1SrvArgs(Deinitable, Movable):
    var listener: TcpListener
    var tok: StopToken

    def __init__(out self, var listener: TcpListener, tok: StopToken):
        self.listener = listener^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.tok^)


def _serve_h1(mut io: FiberIo[SimProactor], var args: _H1SrvArgs) raises:
    var listener, tok = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = _H1AppService()
    var dc = DateCache()
    srv.serve_listener(io, listener^, svc, dc, stop_token=tok)


# ===-----------------------------------------------------------------------===#
# 2. HTTP/2 Server: RFC 8441 Extended CONNECT (`H2StreamIo` Echo Tunnel)
# ===-----------------------------------------------------------------------===#


struct _TunnelArg(Deinitable, Movable):
    var stream_io: H2StreamIo

    def __init__(out self, var stream_io: H2StreamIo):
        self.stream_io = stream_io^

    def into_stream(deinit self) -> H2StreamIo:
        return self.stream_io^


def _echo_tunnel(mut io: FiberIo[SimProactor], var arg: _TunnelArg) raises:
    var sio = arg^.into_stream()
    var buf = Array[UInt8, 128](fill=UInt8(0))
    while True:
        var n = sio.read_with(io, Span(buf))
        if n <= 0:
            break
        sio.write_all(io, Span(buf).unsafe_subspan(offset=0, length=n))
    sio^.close(io)


@fieldwise_init
struct _H2ExtConnectService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var grp: MutPointer[IoGroup[FiberIo[SimProactor]], MutUnsafeUntrackedOrigin]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        if req.method == Method.CONNECT:
            if case .some(proto) = req.extensions.get[
                H2ExtendedConnectProtocol
            ]():
                var proto_str = String(from_utf8_lossy=proto[].as_span())
                var tx, resp_body = BodyChannel.open(
                    io, capacity=8, stop_token=tok
                )
                var req_body = req.take_body()
                var in_opt = req_body.take_stream()
                var in_stream = in_opt.unsafe_take()
                var sio = H2StreamIo.from_server_parts(in_stream^, tx^)
                var fio = (
                    Pointer(to=io)
                    .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
                    .unsafe_bitcast[FiberIo[SimProactor]]()
                )
                try:
                    self.grp[].spawn(fio[], _TunnelArg(sio^), _echo_tunnel)
                except:
                    resp_body^.abort()
                    _ = req^
                    raise HttpError.simple(
                        HttpErrorCode.INTERNAL_ERROR, "spawn failed"
                    )
                _ = req^
                var resp = Response(
                    status=StatusCode.OK,
                    version=Version.HTTP_2_0,
                    body=resp_body^,
                )
                resp.headers.append(
                    Bytes.from_static("x-protocol"),
                    Bytes.copy_from(proto_str.as_bytes()),
                )
                return resp^
        _ = req^
        return Response.with_status(StatusCode.NOT_FOUND)


struct _H2SrvArgs(Deinitable, Movable):
    var listener: TcpListener
    var grp: MutPointer[IoGroup[FiberIo[SimProactor]], MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        grp: MutPointer[
            IoGroup[FiberIo[SimProactor]], MutUnsafeUntrackedOrigin
        ],
        tok: StopToken,
    ):
        self.listener = listener^
        self.grp = grp
        self.tok = tok.copy()

    def into_parts(
        deinit self,
    ) -> Tuple[
        TcpListener,
        MutPointer[IoGroup[FiberIo[SimProactor]], MutUnsafeUntrackedOrigin],
        StopToken,
    ]:
        return (self.listener^, self.grp, self.tok^)


def _serve_h2(mut io: FiberIo[SimProactor], var args: _H2SrvArgs) raises:
    var listener, grp, tok = args^.into_parts()
    var h2 = H2SettingsConfig()
    h2.enable_connect_protocol = True
    var srv = HttpServer(
        ServerConfig(
            h2=h2,
            enable_h1=False,
            enable_h2=True,
            enable_h2c_prior_knowledge=True,
        )
    )
    var svc = _H2ExtConnectService(grp)
    var dc = DateCache()
    srv.serve_listener(io, listener^, svc, dc, stop_token=tok)


def main() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var h1_listener = TcpListener.bind(io, SockAddr.loopback(0))
        var h1_port = h1_listener.local_addr().port()
        var h2_listener = TcpListener.bind(io, SockAddr.loopback(0))
        var h2_port = h2_listener.local_addr().port()

        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var grp_ptr = Pointer(to=grp).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        grp.spawn(io, _H1SrvArgs(h1_listener^, stop_src.token()), _serve_h1)
        grp.spawn(
            io, _H2SrvArgs(h2_listener^, grp_ptr, stop_src.token()), _serve_h2
        )

        # Part A: Pooled HttpClient with RFC 6265 CookieJar across redirects + streaming MultipartForm
        var client = (
            ClientBuilder()
            .no_tls()
            .http1_only()
            .cookie_store(True)
            .follow_redirects(max_redirects=3)
            .build_local(io)
        )
        with client^.closing(io) as cli:
            var r_login = cli.get(
                io, String("http://127.0.0.1:", h1_port, "/login")
            )
            assert_equal(r_login.status, StatusCode.OK)
            var b_login = r_login.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b_login.as_span()), "cookie=sid=tok42"
            )

            var chunks = List[Bytes]()
            chunks.append(Bytes.from_static("hello-"))
            chunks.append(Bytes.from_static("multipart"))
            var form = (
                MultipartForm.create(io)
                .text("author", "perno")
                .stream_part(
                    "file",
                    BodyStream.from_chunks(chunks^),
                    Optional(String("note.txt")),
                    Optional(String("text/plain")),
                )
            )
            var upload_uri = Uri.parse(
                Bytes.copy_from(
                    String("http://127.0.0.1:", h1_port, "/upload").as_bytes()
                )
            )
            var upload_req = form^.into_request(io, upload_uri)
            var r_up = cli.send(io, upload_req^)
            assert_equal(r_up.status, StatusCode.OK)
            var b_up = r_up.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b_up.as_span()),
                "author=perno;file=hello-multipart",
            )

        # Part B: RFC 8441 HTTP/2 Extended CONNECT (`H2StreamIo` split halves)
        var sock = TcpStream.connect(io, SockAddr.loopback(h2_port))
        var h2_conn = ClientConnection.handshake_h2(
            io, MaybeTlsStream.plain(sock^), is_https=False
        )
        with h2_conn^.closing(io) as c:
            assert_true(c.wait_peer_settings(io))
            assert_true(c.peer_enable_connect_protocol())
            var ext_req = Request(
                method=Method.CONNECT,
                uri=Uri.from_static("http://tunnel.local/echo"),
            )
            var ext_resp, sio_opt = c.open_extended_connect(
                io, ext_req^, "echo-v1"
            )
            assert_equal(ext_resp.status, StatusCode.OK)
            var rh, wh = sio_opt.unsafe_take().into_split(io)
            wh.write_all(io, "ping-rfc8441".as_bytes())
            var buf = Array[UInt8, 64](fill=UInt8(0))
            var n = rh.read_with(io, Span(buf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(buf).unsafe_subspan(offset=0, length=n)
                ),
                "ping-rfc8441",
            )
            wh.shutdown_write(io)
            assert_equal(rh.read_with(io, Span(buf)), 0)
            rh^.close(io)
            wh^.close(io)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("v02_cookies_multipart_h2_connect example OK")
        return True

    assert_true(sim_run(_entry, seed=7, strict_fds=True).into_value())
