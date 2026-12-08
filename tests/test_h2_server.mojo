"""Tests for HTTP/2 server driver (`h2c` prior knowledge, ALPN `h2`, flow control, CONNECT, trailers, GOAWAY drain, control-frame priority)."""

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
from perno.sync.primitives import LocalNotify
from perno_tls.acceptor import TlsAcceptor
from perno_tls.certs import CertKeyPair, RootCertStore
from perno_tls.config import (
    TlsClientConfig,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
)
from perno_tls.connector import TlsConnector
from perno_tls.stream import TlsStream

from perno_http.body import Body, BodyStream
from perno_http.date_cache import DateCache
from perno_http.error import H2ErrorCode, HttpError
from perno_http.headers import HeaderMap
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
    H2SettingId,
    encode_data_frame_header,
    encode_headers_and_continuations,
    encode_ping,
    encode_settings_ack,
    encode_settings_frame,
    encode_window_update,
)
from perno_http.spi.hpack import HpackDecoder, HpackEncoder, HpackPseudoHeaders
from perno_http.spi.simd_scan import H2_CLIENT_PREFACE
from perno_http.status import StatusCode
from perno_http.uri import Uri
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


# ===-----------------------------------------------------------------------===#
# Wire-Level H2 Client Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _h2_text_resp(msg: String) -> Response:
    return Response(
        status=StatusCode.OK,
        body=Body.full(Bytes.copy_from(msg.as_bytes())),
    )


struct _RawFrame(Copyable, Deinitable, Movable):
    var hdr: H2FrameHeader
    var payload: List[UInt8]

    def __init__(out self, hdr: H2FrameHeader, var payload: List[UInt8]):
        self.hdr = hdr
        self.payload = payload^


def _read_exact_tcp[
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


def _read_h2_frame_tcp[I: Io](mut io: I, mut s: TcpStream) raises -> _RawFrame:
    var hbuf = _read_exact_tcp(io, s, H2_FRAME_HEADER_LEN)
    var hdr = H2FrameHeader.decode(Span(hbuf))
    var payload = List[UInt8]()
    if hdr.length > 0:
        payload = _read_exact_tcp(io, s, Int(hdr.length))
    return _RawFrame(hdr, payload^)


def _read_exact_tls[
    I: Io
](mut io: I, mut s: TlsStream[TcpStream], count: Int) raises -> List[UInt8]:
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


def _read_h2_frame_tls[
    I: Io
](mut io: I, mut s: TlsStream[TcpStream]) raises -> _RawFrame:
    var hbuf = _read_exact_tls(io, s, H2_FRAME_HEADER_LEN)
    var hdr = H2FrameHeader.decode(Span(hbuf))
    var payload = List[UInt8]()
    if hdr.length > 0:
        payload = _read_exact_tls(io, s, Int(hdr.length))
    return _RawFrame(hdr, payload^)


def _encode_client_req_headers(
    mut enc: HpackEncoder,
    stream_id: UInt32,
    method: StaticString,
    path: StaticString,
    end_stream: Bool,
    authority: StaticString = "localhost",
) raises -> Bytes:
    var scratch = BytesMut(capacity=512)
    if method == "CONNECT":
        var req = Request(
            method=Method.CONNECT,
            uri=Uri.from_static(authority),
        )
        enc.encode_request(req, False, scratch, auto_content_length=False)
    else:
        var m = Method.from_static(method)
        var full_uri = String("http://", authority, path)
        var req = Request(
            method=m^,
            uri=Uri.parse(Bytes.copy_from(full_uri.as_bytes())),
        )
        enc.encode_request(req, False, scratch, auto_content_length=False)
    var frames = BytesMut(capacity=512)
    encode_headers_and_continuations(
        frames, stream_id, scratch.as_span(), end_stream=end_stream
    )
    return frames.split().freeze()


def _send_h2_preface_tcp[I: Io](mut io: I, mut s: TcpStream) raises:
    _ = s.send_all(io, H2_CLIENT_PREFACE.as_bytes())
    var b = BytesMut(capacity=64)
    var settings = List[H2Setting]()
    settings.append(H2Setting(H2SettingId.INITIAL_WINDOW_SIZE, UInt32(65535)))
    encode_settings_frame(b, Span(settings))
    _ = s.send_all(io, b.as_span())


def _send_h2_preface_tls[I: Io](mut io: I, mut s: TlsStream[TcpStream]) raises:
    s.write_all(io, H2_CLIENT_PREFACE.as_bytes())
    var b = BytesMut(capacity=64)
    var settings = List[H2Setting]()
    settings.append(H2Setting(H2SettingId.INITIAL_WINDOW_SIZE, UInt32(65535)))
    encode_settings_frame(b, Span(settings))
    s.write_all(io, b.as_span())


def _make_tls_acceptor_h2() raises -> TlsAcceptor:
    var cert = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
    )
    var alpn = List[String]()
    alpn.append("h2")
    alpn.append("http/1.1")
    var tcfg = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=alpn^,
    )
    var scfg = TlsServerConfig(cert^, tls_config=tcfg^)
    return TlsAcceptor(scfg^)


def _make_tls_connector_h2() raises -> TlsConnector:
    var store = RootCertStore.empty()
    _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var alpn = List[String]()
    alpn.append("h2")
    var tcfg = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=alpn^,
    )
    var ccfg = TlsClientConfig(root_store=Optional(store^), tls_config=tcfg^)
    return TlsConnector(ccfg^)


# ===-----------------------------------------------------------------------===#
# Test Service
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _H2SuiteService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        if req.method == Method.CONNECT:
            var bstream = req.body.take_stream()
            var out_msg = String("connect:")
            if bstream:
                var bs = bstream.unsafe_take()
                while True:
                    var ch: Optional[Bytes]
                    try:
                        ch = bs.next_chunk(io)
                    except:
                        break
                    if not ch:
                        break
                    out_msg += String(
                        from_utf8_lossy=ch.unsafe_take().as_span()
                    )
            _ = req^
            var chunks = List[Bytes]()
            chunks.append(Bytes.copy_from(out_msg.as_bytes()))
            var rs = BodyStream.from_chunks(chunks^)
            return Response(status=StatusCode.OK, body=Body.stream(rs^))

        var path = String(from_utf8_lossy=req.uri.path().as_span())
        if path == "/count":
            var bstream = req.body.take_stream()
            var total = 0
            if bstream:
                var bs = bstream.unsafe_take()
                while True:
                    var ch: Optional[Bytes]
                    try:
                        ch = bs.next_chunk(io)
                    except:
                        break
                    if not ch:
                        break
                    total += len(ch.unsafe_take())
            _ = req^
            return _h2_text_resp(String("bytes=", total))

        if path == "/ignore":
            _ = req^
            return _h2_text_resp("ignored-ok")

        if path == "/trailers":
            _ = req^
            var tr = HeaderMap()
            try:
                tr.append("x-end-trailer", "h2ok")
            except:
                pass
            var chunks = List[Bytes]()
            chunks.append(Bytes.copy_from("chunkA-".as_bytes()))
            chunks.append(Bytes.copy_from("chunkB".as_bytes()))
            var rs = BodyStream.from_chunks(chunks^, Optional(tr^))
            return Response(status=StatusCode.OK, body=Body.stream(rs^))

        if path == "/big":
            _ = req^
            var big = List[UInt8](capacity=100_000)
            big.resize(100_000, UInt8(ord("Z")))
            return Response(
                status=StatusCode.OK, body=Body.full(Bytes.copy_from(Span(big)))
            )

        if path == "/hold":
            var bstream = req.body.take_stream()
            var acc = String("held:")
            if bstream:
                var bs = bstream.unsafe_take()
                while True:
                    var ch: Optional[Bytes]
                    try:
                        ch = bs.next_chunk(io)
                    except:
                        break
                    if not ch:
                        break
                    acc += String(from_utf8_lossy=ch.unsafe_take().as_span())
            _ = req^
            return _h2_text_resp(acc)

        var alpn = String("none")
        if case .some(ref ci) = req.connection_info:
            if case .some(ref a) = ci.alpn():
                alpn = a
        _ = req^
        return _h2_text_resp(String("ok:", path, ",alpn=", alpn))


# ===-----------------------------------------------------------------------===#
# Test 1: Multiplexing, Trailers, & Unread-Body RST_STREAM (h2c prior knowledge)
# ===-----------------------------------------------------------------------===#


def _set_sim_wall_secs_h2(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * 1_000_000_000 - cur)


struct _H2SrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_H2SuiteService, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_H2SuiteService, MutUntrackedOrigin],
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


def _h2_srv_entry(mut sio: FiberIo[SimProactor], var a: _H2SrvArg) raises:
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


def test_h2_multiplexing_trailers_and_unread_rst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig()
        var srv = HttpServer(cfg^)
        var svc = _H2SuiteService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _H2SrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _h2_srv_entry, usable_stack_bytes=256 * 1024)

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as client:
            _send_h2_preface_tcp(io, client[])
            var enc = HpackEncoder()

            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 1, "GET", "/alpha", True
                ).as_span(),
            )
            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 3, "GET", "/trailers", True
                ).as_span(),
            )
            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 5, "POST", "/ignore", False
                ).as_span(),
            )
            var dbuf = BytesMut(capacity=1100)
            encode_data_frame_header(dbuf, 5, 1024, False)
            for _ in range(1024):
                dbuf.push(UInt8(ord("a")))
            _ = client[].send_all(io, dbuf.as_span())

            var seen_ack = False
            var s1_body = String()
            var s3_body = String()
            var s3_end_headers = 0
            var s5_headers = False
            var s5_body = String()
            var s5_rst = False
            var hdec = HpackDecoder()

            for _ in range(40):
                if (
                    seen_ack
                    and s1_body == "ok:/alpha,alpn=none"
                    and s3_body == "chunkA-chunkB"
                    and s3_end_headers >= 2
                    and s5_headers
                    and s5_body == "ignored-ok"
                    and s5_rst
                ):
                    break
                var f = _read_h2_frame_tcp(io, client[])
                if f.hdr.frame_type == H2FrameType.SETTINGS.code:
                    if (f.hdr.flags & H2Flags.ACK) != 0:
                        seen_ack = True
                    else:
                        var ack = BytesMut(capacity=16)
                        encode_settings_ack(ack)
                        _ = client[].send_all(io, ack.as_span())
                elif f.hdr.frame_type == H2FrameType.HEADERS.code:
                    if f.hdr.stream_id == 3:
                        s3_end_headers += 1
                        if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                            var hdrs = HeaderMap()
                            var pseudo = HpackPseudoHeaders()
                            hdec.decode_into(Span(f.payload), pseudo, hdrs)
                            if case .some(v) = hdrs.get_span("x-end-trailer"):
                                assert_equal(String(from_utf8_lossy=v), "h2ok")
                    elif f.hdr.stream_id == 5:
                        var hdrs = HeaderMap()
                        var pseudo = HpackPseudoHeaders()
                        hdec.decode_into(Span(f.payload), pseudo, hdrs)
                        assert_equal(
                            String(
                                from_utf8_lossy=pseudo.status.value().as_span()
                            ),
                            "200",
                        )
                        s5_headers = True
                elif f.hdr.frame_type == H2FrameType.DATA.code:
                    var chunk = String(from_utf8_lossy=Span(f.payload))
                    if f.hdr.stream_id == 1:
                        s1_body += chunk
                    elif f.hdr.stream_id == 3:
                        s3_body += chunk
                    elif f.hdr.stream_id == 5:
                        s5_body += chunk
                elif f.hdr.frame_type == H2FrameType.RST_STREAM.code:
                    if f.hdr.stream_id == 5:
                        s5_rst = True

            assert_true(seen_ack)
            assert_equal(s1_body, "ok:/alpha,alpn=none")
            assert_equal(s3_body, "chunkA-chunkB")
            assert_true(s3_end_headers >= 2)
            assert_true(s5_headers)
            assert_equal(s5_body, "ignored-ok")
            assert_true(s5_rst)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=10, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Test 2: Large Flow-Control Upload (>64 KiB) + Large Response (>64 KiB) + PING Priority
# ===-----------------------------------------------------------------------===#


def test_h2_flow_control_large_bodies_and_ctrl_priority() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig()
        var srv = HttpServer(cfg^)
        var svc = _H2SuiteService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _H2SrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _h2_srv_entry, usable_stack_bytes=256 * 1024)

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as client:
            _send_h2_preface_tcp(io, client[])
            var enc = HpackEncoder()

            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 1, "POST", "/count", False
                ).as_span(),
            )
            var sent = 0
            var total_upload = 90_000
            while sent < total_upload:
                var step = 16384 if (total_upload - sent) >= 16384 else (
                    total_upload - sent
                )
                var is_last = (sent + step) == total_upload
                var df = BytesMut(capacity=step + 9)
                encode_data_frame_header(df, 1, step, is_last)
                for _ in range(step):
                    df.push(UInt8(ord("Q")))
                _ = client[].send_all(io, df.as_span())
                sent += step
                if sent == 65536:
                    var wu_seen = False
                    while not wu_seen:
                        var f = _read_h2_frame_tcp(io, client[])
                        if (
                            f.hdr.frame_type == H2FrameType.SETTINGS.code
                            and (f.hdr.flags & H2Flags.ACK) == 0
                        ):
                            var ack = BytesMut(capacity=16)
                            encode_settings_ack(ack)
                            _ = client[].send_all(io, ack.as_span())
                        elif f.hdr.frame_type == H2FrameType.WINDOW_UPDATE.code:
                            wu_seen = True

            var s1_resp = String()
            var s1_done = False
            while not s1_done:
                var f = _read_h2_frame_tcp(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.SETTINGS.code
                    and (f.hdr.flags & H2Flags.ACK) == 0
                ):
                    var ack = BytesMut(capacity=16)
                    encode_settings_ack(ack)
                    _ = client[].send_all(io, ack.as_span())
                elif (
                    f.hdr.frame_type == H2FrameType.DATA.code
                    and f.hdr.stream_id == 1
                ):
                    s1_resp += String(from_utf8_lossy=Span(f.payload))
                    if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                        s1_done = True
            assert_equal(s1_resp, "bytes=90000")

            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 3, "GET", "/big", True
                ).as_span(),
            )
            var ping_buf = BytesMut(capacity=32)
            encode_ping(ping_buf, UInt64(0x1011121314151617), ack=False)
            _ = client[].send_all(io, ping_buf.as_span())

            var got_big = 0
            var got_ping_ack = False
            var big_done = False
            while not (big_done and got_ping_ack):
                var f = _read_h2_frame_tcp(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.PING.code
                    and (f.hdr.flags & H2Flags.ACK) != 0
                ):
                    got_ping_ack = True
                elif (
                    f.hdr.frame_type == H2FrameType.DATA.code
                    and f.hdr.stream_id == 3
                ):
                    got_big += len(f.payload)
                    var wu = BytesMut(capacity=32)
                    encode_window_update(wu, 0, UInt32(len(f.payload)))
                    encode_window_update(wu, 3, UInt32(len(f.payload)))
                    _ = client[].send_all(io, wu.as_span())
                    if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                        big_done = True
            assert_equal(got_big, 100_000)
            assert_true(got_ping_ack)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=11, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Test 3: H2 CONNECT Tunnel + Two-Phase GOAWAY Graceful Drain
# ===-----------------------------------------------------------------------===#


def test_h2_connect_and_two_phase_goaway_drain() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var cfg = ServerConfig()
        cfg.h2.goaway_grace_ns = 100_000_000
        cfg.graceful_shutdown_timeout = Duration.secs(2)
        var srv = HttpServer(cfg^)
        var svc = _H2SuiteService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _H2SrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _h2_srv_entry, usable_stack_bytes=256 * 1024)

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as client:
            _send_h2_preface_tcp(io, client[])
            var enc = HpackEncoder()

            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc,
                    1,
                    "CONNECT",
                    "",
                    False,
                    authority="tunnel.internal:443",
                ).as_span(),
            )
            var d1 = BytesMut(capacity=32)
            encode_data_frame_header(d1, 1, 4, True)
            d1.extend("ping".as_bytes())
            _ = client[].send_all(io, d1.as_span())

            var conn_resp = String()
            var s1_done = False
            while not s1_done:
                var f = _read_h2_frame_tcp(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.SETTINGS.code
                    and (f.hdr.flags & H2Flags.ACK) == 0
                ):
                    var ack = BytesMut(capacity=16)
                    encode_settings_ack(ack)
                    _ = client[].send_all(io, ack.as_span())
                elif (
                    f.hdr.frame_type == H2FrameType.DATA.code
                    and f.hdr.stream_id == 1
                ):
                    conn_resp += String(from_utf8_lossy=Span(f.payload))
                    if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                        s1_done = True
            assert_equal(conn_resp, "connect:ping")

            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 3, "POST", "/hold", False
                ).as_span(),
            )
            var d3_part = BytesMut(capacity=32)
            encode_data_frame_header(d3_part, 3, 2, False)
            d3_part.extend("hi".as_bytes())
            _ = client[].send_all(io, d3_part.as_span())

            io.sleep(Duration.ms(5))
            _ = stop_src.request_stop(io.worker())

            var got_phase1_goaway = False
            while not got_phase1_goaway:
                var f = _read_h2_frame_tcp(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.GOAWAY.code
                    and len(f.payload) >= 8
                ):
                    var last_sid = (
                        (UInt32(f.payload[0] & 0x7F) << 24)
                        | (UInt32(f.payload[1]) << 16)
                        | (UInt32(f.payload[2]) << 8)
                        | UInt32(f.payload[3])
                    )
                    if last_sid == UInt32(0x7FFFFFFF):
                        got_phase1_goaway = True
            assert_true(got_phase1_goaway)

            var d3_end = BytesMut(capacity=32)
            encode_data_frame_header(d3_end, 3, 1, True)
            d3_end.push(UInt8(ord("!")))
            _ = client[].send_all(io, d3_end.as_span())

            var s3_resp = String()
            var s3_done = False
            while not s3_done:
                var f = _read_h2_frame_tcp(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.DATA.code
                    and f.hdr.stream_id == 3
                ):
                    s3_resp += String(from_utf8_lossy=Span(f.payload))
                    if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                        s3_done = True
            assert_equal(s3_resp, "held:hi!")

        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=12, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Test 4: TLS 1.3 ALPN "h2" over SimProactor
# ===-----------------------------------------------------------------------===#


def test_h2_tls13_alpn_h2() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        _set_sim_wall_secs_h2(io, Int64(VALID_NOT_BEFORE_SECS + 10_000))
        var acc = _make_tls_acceptor_h2()
        var conn = _make_tls_connector_h2()
        var cfg = ServerConfig(tls_acceptor=Optional(acc^))
        var srv = HttpServer(cfg^)
        var svc = _H2SuiteService()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()

        var sarg = _H2SrvArg(
            Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _h2_srv_entry, usable_stack_bytes=256 * 1024)

        var tcp = TcpStream.connect(io, addr)
        var tls = conn.connect(io, tcp^, "localhost", addr.port())
        with tls^.closing(io) as client:
            assert_equal(client[].connection_info().alpn.value(), "h2")
            _send_h2_preface_tls(io, client[])
            var enc = HpackEncoder()
            client[].write_all(
                io,
                _encode_client_req_headers(
                    enc, 1, "GET", "/tls2", True
                ).as_span(),
            )
            var body = String()
            var done = False
            while not done:
                var f = _read_h2_frame_tls(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.SETTINGS.code
                    and (f.hdr.flags & H2Flags.ACK) == 0
                ):
                    var ack = BytesMut(capacity=16)
                    encode_settings_ack(ack)
                    client[].write_all(io, ack.as_span())
                elif (
                    f.hdr.frame_type == H2FrameType.DATA.code
                    and f.hdr.stream_id == 1
                ):
                    body += String(from_utf8_lossy=Span(f.payload))
                    if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                        done = True
            assert_equal(body, "ok:/tls2,alpn=h2")

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=13, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# Test 5: In-Flight H2 Large Response Finishes on StopToken Graceful Drain
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _H2SlowBigService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var entered: MutPointer[LocalNotify, MutUntrackedOrigin]

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        self.entered[].notify_one()
        try:
            io.sleep(Duration.ms(20))
        except:
            pass
        _ = req^
        var big = List[UInt8](capacity=100_000)
        big.resize(100_000, UInt8(ord("D")))
        return Response(
            status=StatusCode.OK, body=Body.full(Bytes.copy_from(Span(big)))
        )


struct _H2SlowSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_H2SlowBigService, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_H2SlowBigService, MutUntrackedOrigin],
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


def _h2_slow_srv_entry(
    mut sio: FiberIo[SimProactor], var a: _H2SlowSrvArg
) raises:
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


def test_h2_inflight_large_response_finishes_on_stop_drain() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var h2cfg = H2SettingsConfig()
        h2cfg.goaway_grace_ns = 10_000_000
        var cfg = ServerConfig(
            h2=h2cfg, graceful_shutdown_timeout=Duration.secs(2)
        )
        var srv = HttpServer(cfg^)
        var entered = LocalNotify()
        var svc = _H2SlowBigService(
            Pointer(to=entered).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _H2SlowSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
                tok,
            ),
            _h2_slow_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        with tcp^.closing(io) as client:
            _send_h2_preface_tcp(io, client[])
            var enc = HpackEncoder()
            _ = client[].send_all(
                io,
                _encode_client_req_headers(
                    enc, 1, "GET", "/slowbig", True
                ).as_span(),
            )
            _ = io.async_op(entered.notified())
            _ = stop_src.request_stop(io.worker())

            var got_bytes = 0
            var s1_done = False
            var saw_goaway = False
            while not s1_done:
                var f = _read_h2_frame_tcp(io, client[])
                if (
                    f.hdr.frame_type == H2FrameType.SETTINGS.code
                    and (f.hdr.flags & H2Flags.ACK) == 0
                ):
                    var ack = BytesMut(capacity=16)
                    encode_settings_ack(ack)
                    _ = client[].send_all(io, ack.as_span())
                elif f.hdr.frame_type == H2FrameType.PING.code:
                    if (f.hdr.flags & H2Flags.ACK) == 0 and len(f.payload) == 8:
                        var opq = UInt64(0)
                        for k in range(8):
                            opq = (opq << 8) | UInt64(f.payload[k])
                        var pack = BytesMut(capacity=24)
                        encode_ping(pack, opq, ack=True)
                        _ = client[].send_all(io, pack.as_span())
                elif f.hdr.frame_type == H2FrameType.GOAWAY.code:
                    saw_goaway = True
                elif (
                    f.hdr.frame_type == H2FrameType.DATA.code
                    and f.hdr.stream_id == 1
                ):
                    got_bytes += len(f.payload)
                    if (f.hdr.flags & H2Flags.END_STREAM) != 0:
                        s1_done = True
                    elif len(f.payload) > 0:
                        var wu = BytesMut(capacity=32)
                        encode_window_update(wu, 0, UInt32(len(f.payload)))
                        encode_window_update(wu, 1, UInt32(len(f.payload)))
                        _ = client[].send_all(io, wu.as_span())
            assert_true(saw_goaway)
            assert_equal(got_bytes, 100_000)

        _ = grp^.wait_all(io)
        _ = srv^
        _ = svc^
        _ = dc^
        _ = tok^
        _ = entered^

    _ = sim_run(_entry, seed=14, strict_fds=True)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
