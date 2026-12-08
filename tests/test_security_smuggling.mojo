"""Wire-level security & smuggling regression tests (RFC 9112/9113, CVE-2024-27316, CVE-2023-44487)."""

from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import sim_run
from perno.bytes import Bytes, BytesMut
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopSource, StopToken
from perno.io.tcp import SockAddr, TcpListener, TcpStream
from perno.io.traits import Io, IoGroup
from perno.sched.runtime import FiberIo, SimProactor
from perno.service import Service

from perno_http.body import Body
from perno_http.date_cache import DateCache
from perno_http.error import H2ErrorCode, HttpError
from perno_http.h1_client import H1ClientConn
from perno_http.headers import HeaderMap
from perno_tls.maybe_tls import MaybeTlsStream
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.server import HttpServer
from perno_http.server_config import H2SettingsConfig, ServerConfig
from perno_http.spi.h2_frame import (
    H2_FRAME_HEADER_LEN,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2Setting,
    encode_frame_header,
    encode_headers_and_continuations,
    encode_ping,
    encode_rst_stream,
    encode_settings_frame,
)
from perno_http.spi.hpack import HpackEncoder
from perno_http.spi.simd_scan import H2_CLIENT_PREFACE
from perno_http.status import StatusCode
from perno_http.uri import Uri


@fieldwise_init
struct _SecEchoService(Copyable, Deinitable, Movable, Service):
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
        var ce = String("none")
        if case .some(v) = req.headers.get_span("content-encoding"):
            ce = String(from_utf8_lossy=v)
        var ae = String("none")
        if case .some(v) = req.headers.get_span("accept-encoding"):
            ae = String(from_utf8_lossy=v)
        _ = req^
        var msg = String("ce=", ce, ",ae=", ae)
        var resp = Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(msg.as_bytes())),
        )
        try:
            resp.headers.append("content-encoding", "gzip")
            resp.headers.append("vary", "Accept-Encoding")
            resp.headers.append("etag", '"v1"')
        except:
            pass
        return resp^


def _send_and_recv_eof[
    I: Io
](mut io: I, addr: SockAddr, raw: String) raises -> String:
    var tcp = TcpStream.connect(io, addr)
    var out = List[UInt8]()
    with tcp^.closing(io) as client:
        _ = client[].send_all(io, raw.as_bytes())
        var buf = List[UInt8](capacity=4096)
        buf.resize(4096, UInt8(0))
        while True:
            var n = client[].read(io, Span(buf))
            if n <= 0:
                break
            for i in range(n):
                out.append(buf[i])
    return String(from_utf8_lossy=Span(out))


def _assert_h1_rejected(wire: String) raises:
    assert_true(
        Bool(wire.find("HTTP/1.1 400")) or Bool(wire.find("HTTP/1.1 501"))
    )


struct _SecSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_SecEchoService, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_SecEchoService, MutUntrackedOrigin],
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


def _sec_srv_entry(mut sio: FiberIo[SimProactor], var a: _SecSrvArg) raises:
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


def test_h1_smuggling_rejections_and_encoding_passthrough() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var srv = HttpServer(ServerConfig())
        var svc = _SecEchoService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _SecSrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _sec_srv_entry, usable_stack_bytes=256 * 1024)

        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                (
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length:"
                    " 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                ),
            )
        )
        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                (
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length:"
                    " 5\r\nContent-Length: 10\r\n\r\nhello"
                ),
            )
        )
        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                (
                    "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding:"
                    " gzip\r\n\r\n"
                ),
            )
        )
        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                (
                    "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding:"
                    " chunked, chunked\r\n\r\n0\r\n\r\n"
                ),
            )
        )
        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                "GET / HTTP/1.1\r\nHost: localhost\r\nX-Fold: a\r\n b\r\n\r\n",
            )
        )
        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                "GET / HTTP/1.1\nHost: localhost\n\n",
            )
        )
        _assert_h1_rejected(
            _send_and_recv_eof(
                io,
                addr,
                "GET / HTTP/1.1\r\nHost: localhost\r\nX-Space : bad\r\n\r\n",
            )
        )

        var ok_wire = _send_and_recv_eof(
            io,
            addr,
            (
                "POST /pass HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Content-Encoding: br\r\n"
                "Accept-Encoding: gzip, br, zstd\r\n"
                "Content-Length: 4\r\n"
                "Connection: close\r\n\r\n"
                "raw!"
            ),
        )
        assert_true(Bool(ok_wire.find("200 OK")))
        assert_true(Bool(ok_wire.find("ce=br,ae=gzip, br, zstd")))
        assert_true(Bool(ok_wire.find("content-encoding: gzip")))
        assert_true(Bool(ok_wire.find("vary: Accept-Encoding")))
        assert_true(Bool(ok_wire.find('etag: "v1"')))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=30, strict_fds=True)


def _read_exact_sec[
    I: Io
](mut io: I, mut s: TcpStream, count: Int) raises -> List[UInt8]:
    var out = List[UInt8](capacity=count)
    out.resize(count, UInt8(0))
    var off = 0
    while off < count:
        var n = s.read(
            io, Span(out).unsafe_subspan(offset=off, length=count - off)
        )
        if n <= 0:
            raise IoError.EOF.to_error()
        off += n
    return out^


def _await_goaway_code[
    I: Io
](mut io: I, mut s: TcpStream) raises -> Optional[UInt32]:
    for _ in range(64):
        var hbuf: List[UInt8]
        try:
            hbuf = _read_exact_sec(io, s, H2_FRAME_HEADER_LEN)
        except:
            return None
        var hdr = H2FrameHeader.decode(Span(hbuf))
        var payload = List[UInt8]()
        if hdr.length > 0:
            try:
                payload = _read_exact_sec(io, s, Int(hdr.length))
            except:
                return None
        if hdr.frame_type == H2FrameType.GOAWAY.code and len(payload) >= 8:
            var code = (
                (UInt32(payload[4]) << 24)
                | (UInt32(payload[5]) << 16)
                | (UInt32(payload[6]) << 8)
                | UInt32(payload[7])
            )
            return Optional(code)
    return None


def test_h2_cve_2024_27316_and_2023_44487_mitigations() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var h2cfg = H2SettingsConfig()
        h2cfg.max_continuation_frames = 4
        h2cfg.max_rst_streams_per_window = 5
        h2cfg.max_pings_per_window = 6
        var cfg = ServerConfig(h2=h2cfg)
        var srv = HttpServer(cfg^)
        var svc = _SecEchoService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _SecSrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _sec_srv_entry, usable_stack_bytes=256 * 1024)

        # 1. CVE-2024-27316 CONTINUATION flood
        var tcp1 = TcpStream.connect(io, addr)
        with tcp1^.closing(io) as c1:
            _ = c1[].send_all(io, H2_CLIENT_PREFACE.as_bytes())
            var sb = BytesMut(capacity=32)
            var empty_st = List[H2Setting]()
            encode_settings_frame(sb, Span(empty_st))
            _ = c1[].send_all(io, sb.as_span())

            var enc = HpackEncoder()
            var hscratch = BytesMut(capacity=256)
            var req1 = Request(
                method=Method.GET,
                uri=Uri.from_static("http://localhost/"),
            )
            enc.encode_request(req1, False, hscratch, auto_content_length=False)
            var flood = BytesMut(capacity=512)
            encode_frame_header(
                flood,
                len(hscratch),
                H2FrameType.HEADERS.code,
                H2Flags.END_STREAM,
                UInt32(1),
            )
            flood.extend(hscratch.as_span())
            for _ in range(6):
                encode_frame_header(
                    flood,
                    0,
                    H2FrameType.CONTINUATION.code,
                    UInt8(0),
                    UInt32(1),
                )
            _ = c1[].send_all(io, flood.as_span())
            var code1 = _await_goaway_code(io, c1[])
            assert_true(Bool(code1))
            assert_equal(code1.value(), H2ErrorCode.ENHANCE_YOUR_CALM.code)

        # 2. CVE-2023-44487 rapid RST_STREAM flood
        var tcp2 = TcpStream.connect(io, addr)
        with tcp2^.closing(io) as c2:
            _ = c2[].send_all(io, H2_CLIENT_PREFACE.as_bytes())
            var sb = BytesMut(capacity=32)
            var empty_st = List[H2Setting]()
            encode_settings_frame(sb, Span(empty_st))
            _ = c2[].send_all(io, sb.as_span())

            var enc = HpackEncoder()
            var burst = BytesMut(capacity=2048)
            for idx in range(8):
                var sid = UInt32(idx * 2 + 1)
                var hscratch = BytesMut(capacity=128)
                var reqi = Request(
                    method=Method.GET,
                    uri=Uri.from_static("http://localhost/"),
                )
                enc.encode_request(
                    reqi, False, hscratch, auto_content_length=False
                )
                encode_headers_and_continuations(
                    burst, sid, hscratch.as_span(), end_stream=True
                )
                encode_rst_stream(burst, sid, H2ErrorCode.CANCEL)
            _ = c2[].send_all(io, burst.as_span())
            var code2 = _await_goaway_code(io, c2[])
            assert_true(Bool(code2))
            assert_equal(code2.value(), H2ErrorCode.ENHANCE_YOUR_CALM.code)

        # 3. PING flood
        var tcp3 = TcpStream.connect(io, addr)
        with tcp3^.closing(io) as c3:
            _ = c3[].send_all(io, H2_CLIENT_PREFACE.as_bytes())
            var sb = BytesMut(capacity=32)
            var empty_st = List[H2Setting]()
            encode_settings_frame(sb, Span(empty_st))
            _ = c3[].send_all(io, sb.as_span())

            var pburst = BytesMut(capacity=512)
            for idx in range(10):
                encode_ping(pburst, UInt64(idx + 1), ack=False)
            _ = c3[].send_all(io, pburst.as_span())
            var code3 = _await_goaway_code(io, c3[])
            assert_true(Bool(code3))
            assert_equal(code3.value(), H2ErrorCode.ENHANCE_YOUR_CALM.code)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=31, strict_fds=True)


struct _SplitTrailerListenerArg(Deinitable, Movable):
    var listener: TcpListener

    def __init__(out self, var listener: TcpListener):
        self.listener = listener^

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _split_trailer_srv_entry(
    mut io: FiberIo[SimProactor], var arg: _SplitTrailerListenerArg
) raises:
    var l = arg^.into_listener()
    with l^.closing(io) as listener:
        var s = listener[].accept(io)
        with s^.closing(io) as client:
            var rbuf = List[UInt8](capacity=1024)
            rbuf.resize(1024, UInt8(0))
            _ = client[].read(io, Span(rbuf))
            _ = client[].send_all(
                io,
                String(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding:"
                    " chunked\r\n\r\n5\r\nhello\r\n0\r\nX-First: 1\r\n"
                ).as_bytes(),
            )
            io.sleep(Duration.ms(10))
            _ = client[].send_all(io, String("X-Second: 2\r\n\r\n").as_bytes())


def test_h1_split_trailers_across_reads_preserved() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SplitTrailerListenerArg(listener^),
            _split_trailer_srv_entry,
            usable_stack_bytes=128 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        var req = Request(
            method=Method.GET, uri=Uri.from_static("/split-trailers")
        )
        var conn = H1ClientConn(io, MaybeTlsStream[TcpStream].plain(tcp^))
        var data: Bytes
        var has_first = False
        var has_second = False
        try:
            var resp = conn.send(io, req^)
            var body = resp.take_body()
            var bs_opt = body.take_stream()
            var bs = bs_opt.unsafe_take()
            data = bs.collect_bytes(io)
            if case .some(tr) = bs.trailers():
                has_first = tr[].contains("x-first")
                has_second = tr[].contains("x-second")
            _ = bs^
            _ = resp^
        finally:
            conn^.close(io)
        _ = grp^.wait_all(io)
        assert_equal(data, Bytes.from_static("hello"))
        assert_true(has_first)
        assert_true(has_second)

    _ = sim_run(_entry, seed=32, strict_fds=True)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
