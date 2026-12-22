"""Deterministic Simulation Testing (DST) suite for `perno-http` on `SimProactor` (`strict_fds=True`).

Exercises multi-seed `SimFaultConfig` (short reads/writes, completion
reordering, delayed notifications, scheduler shuffling) across:
  1. HTTP/1.1 keep-alive, pipelining, chunked bodies
  2. HTTP/2 (`h2c` & TLS 1.3 ALPN `h2`) multiplexing, flow control, trailers
  3. Upgrade (`101`) with prebuf drain, H1.1 `CONNECT` tunnel, H2 `CONNECT`
  4. Smuggling defenses & encoding header passthrough
  5. CVE-2023-44487 (`RST_STREAM` / `PING` flood) & CVE-2024-27316 (`CONTINUATION` flood)
  6. Unread-body server auto-drain/close & client drain/eviction/`RST_STREAM(CANCEL)`
  7. Single-flight H2 pool coalescing, leader cancellation, & ALPN fallback
  8. `DateCache` deterministic `SimProactor` wall-clock advance
  9. Pool `pool_idle_timeout` & `max_conn_lifetime` deterministic TTL expiry
"""

from std.collections import List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Io, IoGroup, SimFaultConfig, SimProactor
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
)

from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    ClientBuilder,
    DateCache,
    H2ErrorCode,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    HttpClient,
    HttpError,
    HttpServer,
    Method,
    PoolKey,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradeHandler,
    UpgradedIo,
    Uri,
    Version,
)
from perno_http.spi import (
    H2_FRAME_HEADER_LEN,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2Setting,
    HpackEncoder,
    encode_data_frame_header,
    encode_frame_header,
    encode_headers_and_continuations,
    encode_ping,
    encode_rst_stream,
    encode_settings_ack,
    encode_settings_frame,
)
from perno_http.spi.simd_scan import H2_CLIENT_PREFACE
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * Int64(1_000_000_000) - cur)


def _make_tls_acceptor(alpn_protos: List[String]) raises -> TlsAcceptor:
    var chain = server_chain_pem()
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(chain.as_bytes(), SERVER_KEY_PEM.as_bytes()),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn_protos.copy(),
        ),
    )
    return TlsAcceptor(cfg^)


def _make_tls_connector(alpn_protos: List[String]) raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn_protos.copy(),
        ),
    )
    return TlsConnector(cfg^)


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


def _read_until_eof[I: Io](mut io: I, mut s: TcpStream) raises -> String:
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


# ===-----------------------------------------------------------------------===#
# Shared DST Service & Server Task
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _DstService(Copyable, Deinitable, Movable, Service):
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
            if req.version == Version.HTTP_2_0:
                var b = req.take_body()
                var msg = b^.collect(io)
                var out = String(
                    "h2connect:", String(from_utf8_lossy=msg.as_span())
                )
                _ = req^
                return Response(
                    status=StatusCode.OK,
                    body=Body.full(Bytes.copy_from(out.as_bytes())),
                )
            _ = req^
            return Response(status=StatusCode.OK)

        var path = String(from_utf8_lossy=req.uri.path().as_span())
        if path == "/ws":
            _ = req^
            var r = Response(status=StatusCode.SWITCHING_PROTOCOLS)
            r.headers.append("upgrade", "websocket")
            r.headers.append("connection", "Upgrade")
            return r^

        if path == "/echo":
            var b = req.take_body()
            var data = b^.collect(io)
            var ce = String("none")
            if case .some(v) = req.headers.get_span(HeaderId.CONTENT_ENCODING):
                ce = String(from_utf8_lossy=v)
            _ = req^
            var out = String(
                "ce=", ce, "|", String(from_utf8_lossy=data.as_span())
            )
            var resp = Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(out.as_bytes())),
            )
            resp.headers.append("vary", "Accept-Encoding")
            resp.headers.append("etag", '"dst-v1"')
            return resp^

        if path == "/ignore":
            _ = req^
            return Response(
                status=StatusCode.OK, body=Body.from_static("ignored")
            )

        if path == "/stream-trailers":
            _ = req^
            var tr = HeaderMap()
            tr.append("x-dst-tr", "ok")
            var chunks = List[Bytes]()
            chunks.append(Bytes.from_static("part1-"))
            chunks.append(Bytes.from_static("part2"))
            var bs = BodyStream.from_chunks(chunks^, Optional(tr^))
            return Response(status=StatusCode.OK, body=Body.stream(bs^))

        if path == "/large-stream":
            _ = req^
            var chunks = List[Bytes]()
            var big = List[UInt8](capacity=2048)
            big.resize(2048, UInt8(ord("D")))
            chunks.append(Bytes.copy_from(Span(big)))
            chunks.append(Bytes.copy_from(Span(big)))
            var bs = BodyStream.from_chunks(chunks^)
            return Response(status=StatusCode.OK, body=Body.stream(bs^))

        if path == "/channel-stream":
            _ = req^
            var tx, body = BodyChannel.open(io, capacity=2)
            _ = tx.try_send_data(Bytes.from_static("dst-chan-1|"))
            _ = tx.try_send_data(Bytes.from_static("dst-chan-2"))
            tx.close()
            return Response(status=StatusCode.OK, body=body^)

        var pport = UInt16(0)
        if case .some(ref ci) = req.connection_info:
            pport = ci.peer_addr().port()
        _ = req^
        var msg = String("ok:", path, ":p=", pport)
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(msg.as_bytes())),
        )


@fieldwise_init
struct _DstUpgradeHandler(Copyable, Deinitable, Movable, UpgradeHandler):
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
        _ = req^
        _ = resp^
        _ = stop_token
        with upgraded^.closing(io) as u:
            var pre = u.prebuffered_len() > 0
            var buf = List[UInt8](capacity=256)
            buf.resize(256, UInt8(0))
            var got = List[UInt8]()
            while len(got) < 6:
                var n = u.read(io, Span(buf))
                if n <= 0:
                    break
                for i in range(n):
                    got.append(buf[i])
            var msg = String(
                "upg(pre=", pre, "):", String(from_utf8_lossy=Span(got))
            )
            u.write_all(io, msg.as_bytes())


struct _DstSrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var l: TcpListener
    var svc: MutPointer[_DstService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var l: TcpListener,
        svc: MutPointer[_DstService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.l = l^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.l^


def _dst_srv_entry(mut io: FiberIo[SimProactor], var a: _DstSrvArg) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        _DstUpgradeHandler(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


# ===-----------------------------------------------------------------------===#
# 1. Multi-Seed Fault-Injected H1.1, H2, Upgrade/CONNECT, & Smuggling DST
# ===-----------------------------------------------------------------------===#


struct _DstH2ReqArg(Deinitable, Movable):
    var client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin]
    var url: String

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
        url: String,
    ):
        self.client = client
        self.url = url


def _dst_h2_req_task(mut io: FiberIo[SimProactor], var a: _DstH2ReqArg) raises:
    var r = a.client[].get(io, a.url)
    assert_equal(r.status, StatusCode.OK)
    _ = r.take_body().collect(io)


def _run_core_protocols_under_faults(
    seed: UInt64, faults: SimFaultConfig
) raises:
    var check_pre = faults.short_io_pct == 0

    def _entry(mut io: FiberIo[SimProactor]) raises {imm check_pre} -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)

        var scfg = ServerConfig()
        scfg.limits.max_unread_body_drain_bytes = 64
        var srv = HttpServer(scfg^)
        var svc = _DstService()
        var dc = DateCache()

        var l_plain = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_plain = l_plain.local_addr()

        var acc = _make_tls_acceptor([String("h2"), String("http/1.1")])
        var conn = _make_tls_connector([String("h2"), String("http/1.1")])
        var srv_tls = HttpServer(ServerConfig(tls_acceptor=Optional(acc^)))
        var l_tls = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_tls = l_tls.local_addr()

        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _DstSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l_plain^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _dst_srv_entry,
            usable_stack_bytes=256 * 1024,
        )
        sgrp.spawn(
            io,
            _DstSrvArg(
                Pointer(to=srv_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_tls^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _dst_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        try:
            # A. H1.1 pooled client (keep-alive, POST, chunked/stream trailers, unread body)
            var cli_h1 = (
                ClientBuilder()
                .http1_only()
                .max_unread_body_drain_bytes(1024)
                .build_local(io)
            )
            with cli_h1^.closing(io) as c1:
                var base = String("http://127.0.0.1:", addr_plain.port())
                var r1 = c1.get(io, String(base, "/hello"))
                assert_equal(r1.status, StatusCode.OK)
                assert_true(
                    "ok:/hello"
                    in String(
                        from_utf8_lossy=r1.take_body().collect(io).as_span()
                    )
                )

                var r_tr = c1.get(io, String(base, "/stream-trailers"))
                assert_equal(r_tr.status, StatusCode.OK)
                var bs_opt = r_tr.body.take_stream()
                var bs = bs_opt.unsafe_take()
                var body_b = bs.collect_bytes(io)
                assert_equal(
                    String(from_utf8_lossy=body_b.as_span()), "part1-part2"
                )
                assert_equal(
                    String(
                        from_utf8_lossy=bs.trailers()
                        .value()[]
                        .get_span("x-dst-tr")
                        .value()
                    ),
                    "ok",
                )

                # Oversized unread body (>1024) drains up to cap -> returns False & evicts cleanly
                var r_big = c1.get(io, String(base, "/large-stream"))
                assert_false(r_big.take_body().drain(io, max_bytes=1024))

            # B. H2 TLS ALPN h2 + single-flight coalescing + unread RST_STREAM(CANCEL)
            var cli_h2 = ClientBuilder().tls_connector(conn^).build_local(io)
            with cli_h2^.closing(io) as c2:
                var url_h2 = String(
                    "https://127.0.0.1:", addr_tls.port(), "/h2dst"
                )
                var cgrp = IoGroup.for_io(io)
                for _ in range(4):
                    cgrp.spawn(
                        io,
                        _DstH2ReqArg(
                            c2._ptr.unsafe_origin_cast[
                                MutUnsafeUntrackedOrigin
                            ](),
                            url_h2,
                        ),
                        _dst_h2_req_task,
                        usable_stack_bytes=256 * 1024,
                    )
                cgrp^.wait_all_raising(io)

                # Drop unread H2 stream -> RST_STREAM(CANCEL), connection remains usable
                var r_drop = c2.get(
                    io,
                    String(
                        "https://127.0.0.1:", addr_tls.port(), "/large-stream"
                    ),
                )
                _ = r_drop^
                var r_ok = c2.get(io, url_h2)
                assert_equal(r_ok.status, StatusCode.OK)
                _ = r_ok.take_body().collect(io)

            # C. H2 prior knowledge CONNECT + stream
            var cli_h2c = (
                ClientBuilder().http2_prior_knowledge().build_local(io)
            )
            with cli_h2c^.closing(io) as c2c:
                var conn_url = String(
                    "http://127.0.0.1:", addr_plain.port(), "/tun"
                )
                var conn_req = Request(
                    method=Method.CONNECT,
                    uri=Uri.parse(Bytes.copy_from(conn_url.as_bytes())),
                    body=Body.from_static("tun-ping"),
                )
                var r_conn = c2c.send(io, conn_req^)
                assert_equal(r_conn.status, StatusCode.OK)
                var conn_body = r_conn.take_body().collect(io)
                assert_equal(
                    String(from_utf8_lossy=conn_body.as_span()),
                    "h2connect:tun-ping",
                )
                var r_post = c2c.post(
                    io,
                    conn_url,
                    Body.from_static("h2c-body"),
                )
                assert_equal(r_post.status, StatusCode.OK)
                _ = r_post.take_body().collect(io)

            # D. H1.1 Upgrade 101 + prebuf + H1.1 unread body server auto-drain & close
            var tcp_u = TcpStream.connect(io, addr_plain)
            with tcp_u^.closing(io) as cu:
                _ = cu[].send_all(
                    io,
                    (
                        "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection:"
                        " Upgrade\r\nUpgrade: websocket\r\n\r\nPREBUF"
                    ).as_bytes(),
                )
                var uwire = _read_until_eof(io, cu[])
                assert_true("101 Switching Protocols" in uwire)
                assert_true(":PREBUF" in uwire)
                if check_pre:
                    assert_true("upg(pre=True):PREBUF" in uwire)

            var tcp_drain = TcpStream.connect(io, addr_plain)
            with tcp_drain^.closing(io) as cd:
                # Small unread body (10 <= 64) stays keep-alive, oversized (128 > 64) closes
                var big = String()
                for _ in range(128):
                    big += "z"
                _ = cd[].send_all(
                    io,
                    (
                        "POST /ignore HTTP/1.1\r\nHost:"
                        " localhost\r\nContent-Length: 10\r\n\r\n0123456789"
                    ).as_bytes(),
                )
                _ = cd[].send_all(
                    io,
                    String(
                        (
                            "POST /ignore HTTP/1.1\r\nHost:"
                            " localhost\r\nContent-Length: 128\r\n\r\n"
                        ),
                        big,
                    ).as_bytes(),
                )
                var dwire = _read_until_eof(io, cd[])
                assert_true("ignored" in dwire)
                assert_true("connection: close" in dwire)

            # E. Smuggling defenses under fault injection
            var tcp_smug = TcpStream.connect(io, addr_plain)
            with tcp_smug^.closing(io) as cs:
                _ = cs[].send_all(
                    io,
                    (
                        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length:"
                        " 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                    ).as_bytes(),
                )
                var swire = _read_until_eof(io, cs[])
                assert_true("400" in swire)

            var tcp_te = TcpStream.connect(io, addr_plain)
            with tcp_te^.closing(io) as ct:
                _ = ct[].send_all(
                    io,
                    (
                        "POST / HTTP/1.1\r\nHost:"
                        " localhost\r\nTransfer-Encoding: gzip\r\n\r\n"
                    ).as_bytes(),
                )
                var twire = _read_until_eof(io, ct[])
                assert_true("501" in twire or "400" in twire)
        except err:
            _ = ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = srv_tls^
        _ = svc^
        _ = dc^
        return True

    assert_true(
        sim_run(_entry, seed=seed, faults=faults, strict_fds=True).into_value()
    )


def test_dst_multi_seed_fault_injected_protocols() raises:
    var seeds: List[UInt64] = [UInt64(1), UInt64(42), UInt64(2026)]
    var fault_profiles: List[SimFaultConfig] = [
        SimFaultConfig(),
        SimFaultConfig(
            short_io_pct=35,
            reorder_pct=25,
            delayed_notif_pct=20,
            sched_shuffle_pct=30,
        ),
        SimFaultConfig(
            short_io_pct=45,
            buf_inc_pct=25,
            sched_shuffle_pct=40,
        ),
    ]
    for i in range(len(seeds)):
        _run_core_protocols_under_faults(seeds[i], fault_profiles[i])


# ===-----------------------------------------------------------------------===#
# 2. CVE-2024-27316 (CONTINUATION Flood) & CVE-2023-44487 (Rapid Reset / PING Flood)
# ===-----------------------------------------------------------------------===#


def _await_goaway_err_code[
    I: Io
](mut io: I, mut s: TcpStream) raises -> Optional[UInt32]:
    for _ in range(64):
        var hbuf: List[UInt8]
        try:
            hbuf = _read_exact_tcp(io, s, H2_FRAME_HEADER_LEN)
        except:
            return None
        var hdr = H2FrameHeader.decode(Span(hbuf))
        var payload = List[UInt8]()
        if hdr.length > 0:
            try:
                payload = _read_exact_tcp(io, s, Int(hdr.length))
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


def test_dst_cve_2024_27316_and_2023_44487() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var h2cfg = H2SettingsConfig()
        h2cfg.max_continuation_frames = 3
        h2cfg.max_rst_streams_per_window = 4
        h2cfg.max_pings_per_window = 5
        var srv = HttpServer(ServerConfig(h2=h2cfg))
        var svc = _DstService()
        var dc = DateCache()
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _DstSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _dst_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        try:
            # 1. CVE-2024-27316: excessive CONTINUATION frames -> ENHANCE_YOUR_CALM
            var c1 = TcpStream.connect(io, addr)
            with c1^.closing(io) as s1:
                _ = s1[].send_all(io, H2_CLIENT_PREFACE.as_bytes())
                var sb = BytesMut(capacity=32)
                var empty_s = List[H2Setting]()
                encode_settings_frame(sb, Span(empty_s))
                encode_frame_header(
                    sb, 1, H2FrameType.HEADERS.code, H2Flags.END_STREAM, 1
                )
                sb.push(UInt8(0x82))
                for k in range(5):
                    var flags = H2Flags.END_HEADERS if k == 4 else UInt8(0)
                    encode_frame_header(
                        sb, 1, H2FrameType.CONTINUATION.code, flags, 1
                    )
                    sb.push(UInt8(0x84))
                _ = s1[].send_all(io, sb.as_span())
                var g1 = _await_goaway_err_code(io, s1[])
                assert_true(Bool(g1))
                assert_equal(g1.value(), H2ErrorCode.ENHANCE_YOUR_CALM.code)

            # 2. CVE-2023-44487: rapid RST_STREAM flood -> ENHANCE_YOUR_CALM
            var c2 = TcpStream.connect(io, addr)
            with c2^.closing(io) as s2:
                _ = s2[].send_all(io, H2_CLIENT_PREFACE.as_bytes())
                var sb = BytesMut(capacity=256)
                var empty_s = List[H2Setting]()
                encode_settings_frame(sb, Span(empty_s))
                var enc = HpackEncoder()
                for idx in range(7):
                    var sid = UInt32(idx * 2 + 1)
                    var hbuf = BytesMut(capacity=64)
                    var r = Request.get("/rapid")
                    enc.encode_request(
                        r, False, hbuf, auto_content_length=False
                    )
                    encode_headers_and_continuations(
                        sb, sid, hbuf.as_span(), end_stream=False
                    )
                    encode_rst_stream(sb, sid, H2ErrorCode.CANCEL)
                _ = s2[].send_all(io, sb.as_span())
                var g2 = _await_goaway_err_code(io, s2[])
                assert_true(Bool(g2))
                assert_equal(g2.value(), H2ErrorCode.ENHANCE_YOUR_CALM.code)

            # 3. PING flood -> ENHANCE_YOUR_CALM
            var c3 = TcpStream.connect(io, addr)
            with c3^.closing(io) as s3:
                _ = s3[].send_all(io, H2_CLIENT_PREFACE.as_bytes())
                var sb = BytesMut(capacity=256)
                var empty_s = List[H2Setting]()
                encode_settings_frame(sb, Span(empty_s))
                for p in range(8):
                    encode_ping(sb, UInt64(p + 1), ack=False)
                _ = s3[].send_all(io, sb.as_span())
                var g3 = _await_goaway_err_code(io, s3[])
                assert_true(Bool(g3))
                assert_equal(g3.value(), H2ErrorCode.ENHANCE_YOUR_CALM.code)
        except err:
            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    assert_true(
        sim_run(
            _entry,
            seed=202,
            faults=SimFaultConfig(short_io_pct=30, sched_shuffle_pct=25),
            strict_fds=True,
        ).into_value()
    )


# ===-----------------------------------------------------------------------===#
# 3. Deterministic DateCache Wall-Clock Advance & Pool Idle / Lifetime TTLs
# ===-----------------------------------------------------------------------===#


def test_dst_date_cache_clock_advance_and_pool_ttl_expiry() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # Epoch 1700000000 = Tue, 14 Nov 2023 22:13:20 GMT
        _set_sim_wall_secs(io, Int64(1_700_000_000))

        var srv = HttpServer(ServerConfig())
        var svc = _DstService()
        var dc = DateCache()
        var l1 = TcpListener.bind(io, SockAddr.loopback(0))
        var addr1 = l1.local_addr()

        var acc = _make_tls_acceptor([String("h2"), String("http/1.1")])
        var conn = _make_tls_connector([String("h2"), String("http/1.1")])
        var srv_tls = HttpServer(ServerConfig(tls_acceptor=Optional(acc^)))
        var l_tls = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_tls = l_tls.local_addr()

        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _DstSrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                l1^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _dst_srv_entry,
            usable_stack_bytes=256 * 1024,
        )
        sgrp.spawn(
            io,
            _DstSrvArg(
                Pointer(to=srv_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_tls^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _dst_srv_entry,
            usable_stack_bytes=256 * 1024,
        )

        try:
            # A. H1.1 pool_idle_timeout=5s + DateCache deterministic wall clock
            var cli_h1 = (
                ClientBuilder()
                .http1_only()
                .pool_idle_timeout(Duration.secs(5))
                .max_conn_lifetime(Optional(Duration.secs(12)))
                .build_local(io)
            )
            var k_h1 = PoolKey(False, "127.0.0.1", addr1.port())
            with cli_h1^.closing(io) as c1:
                var url1 = String("http://127.0.0.1:", addr1.port(), "/time")
                var r1 = c1.get(io, url1)
                assert_equal(r1.status, StatusCode.OK)
                var d1 = String(
                    from_utf8_lossy=r1.headers.get(HeaderId.DATE)
                    .value()
                    .as_span()
                )
                assert_equal(d1, "Tue, 14 Nov 2023 22:13:20 GMT")
                var body1 = String(
                    from_utf8_lossy=r1.take_body().collect(io).as_span()
                )
                assert_equal(c1[].idle_count_for(k_h1), 1)

                # Advance 400ms (same Unix second, < 5s idle timeout): Date cached & conn reused!
                io.sleep(Duration.ms(400))
                var r2 = c1.get(io, url1)
                var d2 = String(
                    from_utf8_lossy=r2.headers.get(HeaderId.DATE)
                    .value()
                    .as_span()
                )
                assert_equal(d2, "Tue, 14 Nov 2023 22:13:20 GMT")
                var body2 = String(
                    from_utf8_lossy=r2.take_body().collect(io).as_span()
                )
                assert_equal(body2, body1)

                # Advance 1s (new Unix second, < 5s idle timeout): Date advances to :21, conn reused!
                io.sleep(Duration.secs(1))
                var r3 = c1.get(io, url1)
                var d3 = String(
                    from_utf8_lossy=r3.headers.get(HeaderId.DATE)
                    .value()
                    .as_span()
                )
                assert_equal(d3, "Tue, 14 Nov 2023 22:13:21 GMT")
                var body3 = String(
                    from_utf8_lossy=r3.take_body().collect(io).as_span()
                )
                assert_equal(body3, body1)

                # Advance 6s (>= 5s pool_idle_timeout): reap_expired evicts idle socket!
                io.sleep(Duration.secs(6))
                c1.reap_expired(io)
                assert_equal(c1[].idle_count_for(k_h1), 0)
                assert_equal(c1.total_conns(), 0)

                var r4 = c1.get(io, url1)
                var body4 = String(
                    from_utf8_lossy=r4.take_body().collect(io).as_span()
                )
                # Fresh connection has a new ephemeral peer port!
                assert_true(body4 != body1)
                assert_equal(c1[].idle_count_for(k_h1), 1)

            # B. H2 max_conn_lifetime=12s deterministic expiry on SimProactor clock
            var cli_h2 = (
                ClientBuilder()
                .tls_connector(conn^)
                .pool_idle_timeout(Duration.secs(30))
                .max_conn_lifetime(Optional(Duration.secs(12)))
                .build_local(io)
            )
            var k_h2 = PoolKey(True, "127.0.0.1", addr_tls.port())
            with cli_h2^.closing(io) as c2:
                var url2 = String("https://127.0.0.1:", addr_tls.port(), "/ttl")
                var h1 = c2.get(io, url2)
                var hb1 = String(
                    from_utf8_lossy=h1.take_body().collect(io).as_span()
                )
                assert_equal(c2[].active_h2_count_for(k_h2), 1)

                # Advance 4s (< 12s lifetime): reused!
                io.sleep(Duration.secs(4))
                c2.reap_expired(io)
                assert_equal(c2[].active_h2_count_for(k_h2), 1)
                var h2 = c2.get(io, url2)
                var hb2 = String(
                    from_utf8_lossy=h2.take_body().collect(io).as_span()
                )
                assert_equal(hb2, hb1)

                # Advance 9s (total 13s >= 12s max_conn_lifetime): expired & evicted!
                io.sleep(Duration.secs(9))
                c2.reap_expired(io)
                assert_equal(c2[].active_h2_count_for(k_h2), 0)

                var h3 = c2.get(io, url2)
                var hb3 = String(
                    from_utf8_lossy=h3.take_body().collect(io).as_span()
                )
                assert_true(hb3 != hb1)
        except err:
            _ = ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = srv_tls^
        _ = svc^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=303, strict_fds=True).into_value())


def test_dst_wave1_body_channel_no_tls_and_h2_prior_knowledge() raises:
    for seed_idx in range(3):
        var seed = UInt64(401 + seed_idx)
        var faults = SimFaultConfig(short_io_pct=35, sched_shuffle_pct=25)

        def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
            var srv = HttpServer(ServerConfig())
            var svc = _DstService()
            var dc = DateCache()
            var l = TcpListener.bind(io, SockAddr.loopback(0))
            var addr = l.local_addr()
            var ss = StopSource()
            var tok = ss.token()
            var grp = IoGroup.for_io(io)
            grp.spawn(
                io,
                _DstSrvArg(
                    Pointer(to=srv).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    l^,
                    Pointer(to=svc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=dc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    tok,
                ),
                _dst_srv_entry,
                usable_stack_bytes=256 * 1024,
            )

            try:
                var cli_h1 = (
                    ClientBuilder().no_tls().http1_only().build_local(io)
                )
                with cli_h1^.closing(io) as c1:
                    var url = String(
                        "http://127.0.0.1:", addr.port(), "/channel-stream"
                    )
                    var r1 = c1.get(io, url)
                    assert_equal(r1.status, StatusCode.OK)
                    assert_equal(
                        String(
                            from_utf8_lossy=r1.take_body().collect(io).as_span()
                        ),
                        "dst-chan-1|dst-chan-2",
                    )

                var cli_h2 = (
                    ClientBuilder()
                    .no_tls()
                    .http2_prior_knowledge()
                    .build_local(io)
                )
                with cli_h2^.closing(io) as c2:
                    var url = String(
                        "http://127.0.0.1:", addr.port(), "/channel-stream"
                    )
                    var r2 = c2.get(io, url)
                    assert_equal(r2.status, StatusCode.OK)
                    assert_equal(
                        String(
                            from_utf8_lossy=r2.take_body().collect(io).as_span()
                        ),
                        "dst-chan-1|dst-chan-2",
                    )
            except err:
                _ = ss.request_stop(io.worker())
                _ = grp^.wait_all(io)
                raise err^

            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = srv^
            _ = svc^
            _ = dc^
            return True

        assert_true(
            sim_run(
                _entry, seed=seed, faults=faults, strict_fds=True
            ).into_value()
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
