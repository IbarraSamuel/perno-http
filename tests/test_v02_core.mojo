"""Comprehensive v0.2.0 core tests for `perno_http` (RFC 8441 Extended CONNECT, H2StreamIo, ClientConnection.send_upgrade, CookieJar, and Multipart SPI)."""

from std.collections import Array, List, Span
from std.memory import MutPointer, Pointer
from std.sys import size_of
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno import (
    Duration,
    FiberIo,
    IoError,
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
from perno.spi import Io, Send, SimProactor, WaitNode, WorkerHandle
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
    PERNO_HTTP_VERSION,
    Body,
    BodyChannel,
    BodyStream,
    ClientBuilder,
    ClientConnection,
    DateCache,
    H2ErrorCode,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    HttpClient,
    HttpError,
    HttpErrorCode,
    HttpServer,
    Method,
    RedirectPolicy,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradedIo,
    UpgradeHandler,
    Uri,
    Version,
)
from perno_http.spi import (
    Cookie,
    CookieJar,
    CookieJarConfig,
    H2_DEFAULT_MAX_FRAME_SIZE,
    H2Codec,
    H2Config,
    H2ExtendedConnectProtocol,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2Role,
    H2Setting,
    H2SettingId,
    H2StepEvent,
    H2StepEventKind,
    H2StreamIo,
    HpackDecoder,
    HpackEncoder,
    HpackPseudoHeaders,
    MultipartEvent,
    MultipartForm,
    MultipartLimits,
    MultipartPart,
    MultipartParser,
    encode_headers_and_continuations,
    encode_settings_frame,
    parse_multipart_boundary,
)
from perno_http.spi.h2_frame import parse_settings_frame
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


# ===-----------------------------------------------------------------------===#
# 1. Version, Size Invariant, HeaderId, & RFC 8441 Sans-I/O Codec Tests
# ===-----------------------------------------------------------------------===#


def test_version_request_size_and_new_header_ids() raises:
    assert_equal(String(PERNO_HTTP_VERSION), "1.3.4")
    assert_true(size_of[Request]() <= 1152)

    assert_equal(
        HeaderId.from_span("Sec-Fetch-Site".as_bytes()),
        HeaderId.SEC_FETCH_SITE,
    )
    assert_equal(
        String(HeaderId.SEC_FETCH_SITE.as_static_string()), "sec-fetch-site"
    )
    assert_equal(
        HeaderId.from_span("X-CSRF-Token".as_bytes()), HeaderId.X_CSRF_TOKEN
    )
    assert_equal(
        String(HeaderId.X_CSRF_TOKEN.as_static_string()), "x-csrf-token"
    )
    assert_equal(
        HeaderId.from_span("Sec-WebSocket-Extensions".as_bytes()),
        HeaderId.SEC_WEBSOCKET_EXTENSIONS,
    )
    assert_equal(
        String(HeaderId.SEC_WEBSOCKET_EXTENSIONS.as_static_string()),
        "sec-websocket-extensions",
    )


def test_rfc8441_settings_and_hpack_protocol_validation() raises:
    assert_equal(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt16(0x8))

    # parse_settings_frame accepts 0 and 1, rejects >1 with PROTOCOL_ERROR
    var parsed = List[H2Setting]()
    var s_ok = BytesMut()
    var arr_ok: Array[H2Setting, 2] = [
        H2Setting(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt32(0)),
        H2Setting(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt32(1)),
    ]
    encode_settings_frame(s_ok, Span(arr_ok))
    var is_ack = parse_settings_frame(
        H2Flags.NONE,
        UInt32(0),
        s_ok.as_span().unsafe_subspan(offset=9, length=12),
        parsed,
    )
    assert_false(is_ack)
    assert_equal(len(parsed), 2)

    var s_bad = BytesMut()
    var arr_bad: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt32(2))
    ]
    encode_settings_frame(s_bad, Span(arr_bad))
    var rejected_gt1 = False
    try:
        _ = parse_settings_frame(
            H2Flags.NONE,
            UInt32(0),
            s_bad.as_span().unsafe_subspan(offset=9, length=6),
            parsed,
        )
    except err:
        rejected_gt1 = err.to_h2_error() == H2ErrorCode.PROTOCOL_ERROR
    assert_true(rejected_gt1)

    # Monotonic 0 -> 1 -> 0 rejected by H2Codec with PROTOCOL_ERROR
    var cli = H2Codec(role=H2Role.CLIENT)
    var buf = BytesMut()
    var ev = H2StepEvent()
    var ctrl = BytesMut()
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()

    var init_s: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt32(1))
    ]
    encode_settings_frame(buf, Span(init_s))
    assert_true(cli.step(buf, UInt64(1), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_RECEIVED)
    assert_true(cli.peer_settings_received)
    assert_true(cli.peer_enable_connect_protocol)

    # Downgrade 1 -> 0 must fail connection with PROTOCOL_ERROR
    var down_s: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt32(0))
    ]
    encode_settings_frame(buf, Span(down_s))
    assert_true(cli.step(buf, UInt64(2), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.CONNECTION_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # HPACK :protocol decode, duplicate rejection, and 1*tchar check
    var enc = HpackEncoder()
    var dec = HpackDecoder()
    var blk = BytesMut()
    enc.encode_pseudo_span(":method", "CONNECT".as_bytes(), blk)
    enc.encode_pseudo_span(":protocol", "websocket".as_bytes(), blk)
    enc.encode_pseudo_span(":scheme", "https".as_bytes(), blk)
    enc.encode_pseudo_span(":path", "/chat".as_bytes(), blk)
    enc.encode_pseudo_span(":authority", "example.com".as_bytes(), blk)
    dec.decode_into(blk.as_span(), pseudo, hdrs)
    assert_true(Bool(pseudo.protocol))
    assert_equal(
        String(from_utf8_lossy=pseudo.protocol.value().as_span()), "websocket"
    )

    # Duplicate :protocol rejected
    var blk_dup = BytesMut()
    enc.encode_pseudo_span(":protocol", "websocket".as_bytes(), blk_dup)
    enc.encode_pseudo_span(":protocol", "webtransport".as_bytes(), blk_dup)
    var dup_err = False
    try:
        dec.decode_into(blk_dup.as_span(), pseudo, hdrs)
    except err:
        dup_err = err.code == HttpErrorCode.PROTOCOL_ERROR
    assert_true(dup_err)

    # Invalid :protocol (non-tchar space/slash) rejected
    var blk_inv = BytesMut()
    enc.encode_pseudo_span(":protocol", "bad/proto".as_bytes(), blk_inv)
    var inv_err = False
    try:
        dec.decode_into(blk_inv.as_span(), pseudo, hdrs)
    except err:
        inv_err = err.code == HttpErrorCode.PROTOCOL_ERROR
    assert_true(inv_err)


def test_rfc8441_codec_accept_and_reject_rules() raises:
    # Helper: server with enable_connect_protocol=False must reject :protocol
    var srv_off_cfg = H2Config()
    srv_off_cfg.enable_connect_protocol = False
    var srv_off = H2Codec(role=H2Role.SERVER, config=srv_off_cfg)
    var cli_enc = HpackEncoder()

    var req = Request(
        method=Method.CONNECT,
        uri=Uri.from_static("https://example.com/ws?room=1"),
    )
    _ = req.extensions.insert(
        H2ExtendedConnectProtocol.from_static("websocket")
    )

    var wire = BytesMut()
    var cli_tmp = H2Codec(role=H2Role.CLIENT)
    cli_tmp.encode_local_initial_settings(wire, include_client_preface=True)
    var hblk = BytesMut()
    cli_enc.encode_request(
        req, is_https=True, dst=hblk, auto_content_length=False
    )
    encode_headers_and_continuations(
        wire, UInt32(1), hblk.as_span(), end_stream=False
    )

    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()
    var ctrl = BytesMut()
    assert_true(srv_off.step(wire, UInt64(1), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_RECEIVED)
    assert_true(srv_off.step(wire, UInt64(2), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # Server with enable_connect_protocol=True accepts valid Extended CONNECT
    var srv_on_cfg = H2Config()
    srv_on_cfg.enable_connect_protocol = True
    var srv_on = H2Codec(role=H2Role.SERVER, config=srv_on_cfg)
    var srv_init = BytesMut()
    srv_on.encode_local_initial_settings(srv_init)
    var srv_parsed = List[H2Setting]()
    _ = parse_settings_frame(
        H2Flags.NONE,
        UInt32(0),
        srv_init.as_span().unsafe_subspan(offset=9, length=len(srv_init) - 9),
        srv_parsed,
    )
    var found_ext = False
    for i in range(len(srv_parsed)):
        if srv_parsed[
            i
        ].id == H2SettingId.ENABLE_CONNECT_PROTOCOL and srv_parsed[
            i
        ].value == UInt32(
            1
        ):
            found_ext = True
    assert_true(found_ext)

    var wire2 = BytesMut()
    cli_tmp.encode_local_initial_settings(wire2, include_client_preface=True)
    var hblk2 = BytesMut()
    var enc2 = HpackEncoder()
    enc2.encode_request(
        req, is_https=True, dst=hblk2, auto_content_length=False
    )
    encode_headers_and_continuations(
        wire2, UInt32(1), hblk2.as_span(), end_stream=False
    )
    assert_true(srv_on.step(wire2, UInt64(1), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_RECEIVED)
    assert_true(srv_on.step(wire2, UInt64(2), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.HEADERS)
    assert_true(ev.is_connect)
    assert_true(ev.is_extended_connect)
    assert_equal(
        String(from_utf8_lossy=pseudo.protocol.value().as_span()), "websocket"
    )
    assert_equal(
        String(from_utf8_lossy=pseudo.path.value().as_span()), "/ws?room=1"
    )

    # :protocol on non-CONNECT (GET) must be rejected with PROTOCOL_ERROR
    var hblk_get = BytesMut()
    enc2.encode_pseudo_span(":method", "GET".as_bytes(), hblk_get)
    enc2.encode_pseudo_span(":protocol", "websocket".as_bytes(), hblk_get)
    enc2.encode_pseudo_span(":scheme", "https".as_bytes(), hblk_get)
    enc2.encode_pseudo_span(":path", "/ws".as_bytes(), hblk_get)
    enc2.encode_pseudo_span(":authority", "example.com".as_bytes(), hblk_get)
    encode_headers_and_continuations(
        wire2, UInt32(3), hblk_get.as_span(), end_stream=True
    )
    assert_true(srv_on.step(wire2, UInt64(3), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # :protocol in response rejected on CLIENT role
    var cli_resp = H2Codec(role=H2Role.CLIENT)
    _ = cli_resp.open_client_stream(end_stream=False, is_connect=True)
    var rwire = BytesMut()
    var s0: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_CONNECT_PROTOCOL, UInt32(1))
    ]
    encode_settings_frame(rwire, Span(s0))
    var rblk = BytesMut()
    var renc = HpackEncoder()
    renc.encode_pseudo_span(":status", "200".as_bytes(), rblk)
    renc.encode_pseudo_span(":protocol", "websocket".as_bytes(), rblk)
    encode_headers_and_continuations(
        rwire, UInt32(1), rblk.as_span(), end_stream=False
    )
    assert_true(cli_resp.step(rwire, UInt64(1), pseudo, hdrs, ev, ctrl))
    assert_true(cli_resp.step(rwire, UInt64(2), pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)


# ===-----------------------------------------------------------------------===#
# 2. Live SimProactor & TLS 1.3 RFC 8441 Extended CONNECT + H2StreamIo Tests
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ExtConnectEchoService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var path = String(from_utf8_lossy=req.uri.path().as_span())
        if req.method == Method.CONNECT:
            var proto_opt = req.extensions.get[H2ExtendedConnectProtocol]()
            if not proto_opt:
                _ = req^
                return Response(
                    status=StatusCode.BAD_REQUEST,
                    version=Version.HTTP_2_0,
                    body=Body.from_static("missing protocol"),
                )
            var proto = String(from_utf8_lossy=proto_opt.value()[].as_span())
            if path == "/reject":
                _ = req^
                return Response(
                    status=StatusCode.FORBIDDEN,
                    version=Version.HTTP_2_0,
                    body=Body.from_static("denied-ext-connect"),
                )
            var host = String(
                from_utf8_lossy=req.headers.get(HeaderId.HOST)
                .or_else(Bytes())
                .as_span()
            )
            var tx, resp_body = BodyChannel.open(io, capacity=16)
            var req_body = req.take_body()
            var bs_opt = req_body.take_stream()
            var bstream = bs_opt.unsafe_take()
            var stream_io = H2StreamIo.from_server_parts(bstream^, tx^)

            _ = tok
            var arg = _EchoTunnelArg.allocate(
                stream_io^,
                String(proto, ":", path, "@", host),
            )
            var wn_ptr = Pointer(to=arg[].wait_node).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            try:
                io.io_spawn_raw(
                    _echo_tunnel_fiber[I],
                    arg.unsafe_bitcast[NoneType](),
                    wn_ptr,
                )
            except:
                _EchoTunnelArg.free_box(arg)
                resp_body^.abort()
                raise HttpError.simple(
                    HttpErrorCode.INTERNAL_ERROR, "spawn failed"
                )

            var r = Response(
                status=StatusCode.CREATED if path
                == "/created" else StatusCode.OK,
                version=Version.HTTP_2_0,
                body=resp_body^,
            )
            r.headers.append(
                Bytes.from_static("x-ext-proto"),
                Bytes.copy_from(proto.as_bytes()),
            )
            return r^

        _ = req^
        return Response(
            status=StatusCode.OK,
            version=Version.HTTP_2_0,
            body=Body.from_static("plain-http"),
        )


struct _EchoTunnelArg(Deinitable, not Movable):
    var wait_node: WaitNode
    var stream_io: Optional[H2StreamIo]
    var banner: String

    def __init__(out self, var stream_io: H2StreamIo, var banner: String):
        self.wait_node = WaitNode()
        self.stream_io = Optional(stream_io^)
        self.banner = banner^

    @staticmethod
    def allocate(
        var stream_io: H2StreamIo, var banner: String
    ) -> MutPointer[Self, MutUnsafeUntrackedOrigin]:
        from std.memory import Layout, alloc
        from perno_http._compat import forget_deinit

        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()
        var s_ptr = Pointer(to=stream_io).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var b_ptr = Pointer(to=banner).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        def _mk() {imm s_ptr, imm b_ptr} -> _EchoTunnelArg:
            return _EchoTunnelArg(
                s_ptr.unsafe_take_pointee(), b_ptr.unsafe_take_pointee()
            )

        ptr.unsafe_write(init_with=_mk)
        ptr[].wait_node.resume_fn = _echo_tunnel_free_on_done
        forget_deinit(stream_io^)
        forget_deinit(banner^)
        return ptr

    @staticmethod
    def free_box(ptr: MutPointer[Self, MutUnsafeUntrackedOrigin]):
        from std.memory import Allocation, Layout, dealloc

        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


def _echo_tunnel_free_on_done(
    wn: MutPointer[WaitNode, MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box = wn.unsafe_bitcast[_EchoTunnelArg]()
    _EchoTunnelArg.free_box(box)


def _echo_tunnel_fiber[
    I: Io
](
    io_opaque: MutPointer[NoneType, MutUnsafeUntrackedOrigin],
    arg_opaque: MutPointer[NoneType, MutUnsafeUntrackedOrigin],
):
    ref io = io_opaque.unsafe_bitcast[I]()[]
    var arg = arg_opaque.unsafe_bitcast[_EchoTunnelArg]()
    var sio = arg[].stream_io.unsafe_take()
    var banner = arg[].banner
    var ok = True
    try:
        sio.write_all(io, banner.as_bytes())
        var buf = Array[UInt8, 128](fill=UInt8(0))
        while True:
            var n = sio.read_with(io, Span(buf))
            if n <= 0:
                break
            var sp = Span(buf).unsafe_subspan(offset=0, length=n)
            sio.write_all(io, sp)
    except:
        ok = False
    if ok:
        try:
            sio^.close(io)
        except:
            pass
    else:
        sio^.abort(io)


struct _H2ExtServerArg(Deinitable, Movable):
    var listener: TcpListener
    var cfg: ServerConfig
    var stop_tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        var cfg: ServerConfig,
        stop_tok: StopToken,
    ):
        self.listener = listener^
        self.cfg = cfg^
        self.stop_tok = stop_tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, ServerConfig, StopToken]:
        return (self.listener^, self.cfg^, self.stop_tok^)


def _run_h2_ext_server[I: Io](mut io: I, var arg: _H2ExtServerArg) raises:
    var listener, cfg, stop_tok = arg^.into_parts()
    var srv = HttpServer(cfg^)
    var svc = _ExtConnectEchoService()
    var dc = DateCache()
    srv.serve_listener(io, listener^, svc, dc, stop_tok)


def test_rfc8441_extended_connect_h2_stream_io_dst() raises:
    def _scenario(mut io: FiberIo[SimProactor]) raises:
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var port = listener.local_addr().port()
        var stop_src = StopSource()

        var h2cfg = H2SettingsConfig()
        h2cfg.enable_connect_protocol = True
        var srv_cfg = ServerConfig(
            h2=h2cfg,
            enable_h1=False,
            enable_h2=True,
            enable_h2c_prior_knowledge=True,
        )

        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _H2ExtServerArg(listener^, srv_cfg^, stop_src.token()),
            _run_h2_ext_server[FiberIo[SimProactor]],
        )

        var sock = TcpStream.connect(io, SockAddr.loopback(port))
        var conn = ClientConnection.handshake_h2(
            io, MaybeTlsStream.plain(sock^), is_https=False
        )
        with conn^.closing(io) as c:
            assert_true(c.wait_peer_settings(io))
            assert_true(c.peer_enable_connect_protocol())

            # 1. Successful RFC 8441 Extended CONNECT + full-duplex + non-aborting timeout + split halves
            var req = Request(
                method=Method.CONNECT,
                uri=Uri.from_static("http://chat.local/ws?room=7"),
            )
            var resp, sio_opt = c.open_extended_connect(io, req^, "websocket")
            assert_equal(resp.status, StatusCode.OK)
            assert_equal(
                String(
                    from_utf8_lossy=resp.headers.get("x-ext-proto")
                    .value()
                    .as_span()
                ),
                "websocket",
            )
            assert_true(Bool(sio_opt))
            var sio = sio_opt.unsafe_take()

            # Split halves!
            var rh, wh = sio^.into_split(io)
            var rbuf = Array[UInt8, 128](fill=UInt8(0))
            var bn = rh.read_with(io, Span(rbuf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(rbuf).unsafe_subspan(
                        offset=0, length=bn
                    )
                ),
                "websocket:/ws@chat.local",
            )

            # Non-aborting read timeout must raise TIMED_OUT and keep stream alive!
            var timed_out = False
            try:
                _ = rh.read_with(
                    io, Span(rbuf), timeout=Optional(Duration.ms(5))
                )
            except err:
                timed_out = err == IoError.TIMED_OUT
            assert_true(timed_out)

            # Write and verify echo still works cleanly after read timeout!
            wh.write_all(io, "hello-rfc8441".as_bytes())
            var en = rh.read_with(io, Span(rbuf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(rbuf).unsafe_subspan(
                        offset=0, length=en
                    )
                ),
                "hello-rfc8441",
            )
            wh.shutdown_write(io)
            var eof_n = rh.read_with(io, Span(rbuf))
            assert_equal(eof_n, 0)
            rh^.close(io)
            wh^.close(io)

            # 1b. Non-200 2xx (201 Created) Extended CONNECT per RFC 8441 / RFC 9110
            var req_201 = Request(
                method=Method.CONNECT,
                uri=Uri.from_static("http://chat.local/created"),
            )
            var resp_201, sio_201_opt = c.open_extended_connect(
                io, req_201^, "websocket"
            )
            assert_equal(resp_201.status, StatusCode.CREATED)
            assert_true(Bool(sio_201_opt))
            var sio_201 = sio_201_opt.unsafe_take()
            var bn_201 = sio_201.read_with(io, Span(rbuf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(rbuf).unsafe_subspan(
                        offset=0, length=bn_201
                    )
                ),
                "websocket:/created@chat.local",
            )
            sio_201.write_all(io, "ping-201".as_bytes())
            var en_201 = sio_201.read_with(io, Span(rbuf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(rbuf).unsafe_subspan(
                        offset=0, length=en_201
                    )
                ),
                "ping-201",
            )
            sio_201.shutdown_write(io)
            var eof_201 = sio_201.read_with(io, Span(rbuf))
            assert_equal(eof_201, 0)
            sio_201^.close(io)

            # 2. Rejected Extended CONNECT (403 Forbidden -> None H2StreamIo + readable error body)
            var rej_req = Request(
                method=Method.CONNECT,
                uri=Uri.from_static("http://chat.local/reject"),
            )
            var rej_resp, rej_sio = c.open_extended_connect(
                io, rej_req^, "websocket"
            )
            assert_equal(rej_resp.status, StatusCode.FORBIDDEN)
            assert_false(Bool(rej_sio))
            var err_body = rej_resp.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=err_body.as_span()), "denied-ext-connect"
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

    _ = sim_run(_scenario, seed=42, strict_fds=True)


def test_rfc8441_extended_connect_tls13_alpn_h2_dst() raises:
    def _scenario(mut io: FiberIo[SimProactor]) raises:
        var p = io.proactor_ptr()
        var cur = p[].wall_now_ns()
        p[].set_wall_clock_skew_ns(
            Int64(VALID_NOT_BEFORE_SECS + 10_000) * 1_000_000_000 - cur
        )
        var pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
        var alpn_s = List[String]()
        alpn_s.append(String("h2"))
        var tls_srv_cfg = TlsServerConfig(
            pair^,
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY,
                alpn_protocols=alpn_s^,
            ),
        )
        var acceptor = TlsAcceptor(tls_srv_cfg^)

        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var alpn_c = List[String]()
        alpn_c.append(String("h2"))
        var tls_cli_cfg = TlsClientConfig(
            root_store=Optional(roots^),
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY,
                alpn_protocols=alpn_c^,
            ),
        )
        var connector = TlsConnector(tls_cli_cfg^)

        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var port = listener.local_addr().port()
        var stop_src = StopSource()

        var h2cfg = H2SettingsConfig()
        h2cfg.enable_connect_protocol = True
        var srv_cfg = ServerConfig(
            h2=h2cfg,
            enable_h1=False,
            enable_h2=True,
            tls_acceptor=Optional(acceptor^),
        )

        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _H2ExtServerArg(listener^, srv_cfg^, stop_src.token()),
            _run_h2_ext_server[FiberIo[SimProactor]],
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, SockAddr.loopback(port))
        var tls = connector.connect(io, tcp^, "localhost", port)
        assert_equal(tls.connection_info().alpn.or_else(String("")), "h2")
        var conn = ClientConnection.handshake(io, MaybeTlsStream.tls(tls^))
        with conn^.closing(io) as c:
            assert_true(c.is_h2())
            var req = Request(
                method=Method.CONNECT,
                uri=Uri.from_static("https://localhost/ws"),
            )
            var resp, sio_opt = c.open_extended_connect(io, req^, "websocket")
            assert_equal(resp.status, StatusCode.OK)
            var sio = sio_opt.unsafe_take()
            var buf = Array[UInt8, 128](fill=UInt8(0))
            var n1 = sio.read_with(io, Span(buf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(buf).unsafe_subspan(
                        offset=0, length=n1
                    )
                ),
                "websocket:/ws@localhost",
            )
            sio.write_all(io, "tls13-h2-ext".as_bytes())
            var n2 = sio.read_with(io, Span(buf))
            assert_equal(
                String(
                    from_utf8_lossy=Span(buf).unsafe_subspan(
                        offset=0, length=n2
                    )
                ),
                "tls13-h2-ext",
            )
            sio^.close_with(io, Optional(Duration.secs(2)))

        # Also verify implicit drop of an owned `into_extended_connect` H2StreamIo
        # shuts down the supervisor/reader/writer fibers and closes its fd cleanly
        # without UAF or fd/memory leaks (verified by `strict_fds=True` + ASan/LSan).
        var req_drop = Request(
            method=Method.CONNECT,
            uri=Uri.from_static("https://localhost/ws-drop"),
        )
        var tcp_drop = TcpStream.connect(io, SockAddr.loopback(port))
        var tls_drop = connector.connect(io, tcp_drop^, "localhost", port)
        var drop_conn = ClientConnection.handshake(
            io, MaybeTlsStream.tls(tls_drop^)
        )
        var resp_drop, sio_drop_opt = drop_conn^.into_extended_connect(
            io, req_drop^, "websocket"
        )
        assert_equal(resp_drop.status, StatusCode.OK)
        var sio_drop = sio_drop_opt.unsafe_take()
        var drop_buf = Array[UInt8, 64](fill=UInt8(0))
        var nd = sio_drop.read_with(io, Span(drop_buf))
        assert_true(nd > 0)
        # Drop `sio_drop` implicitly WITHOUT calling `.close(io)` or `.abort(io)`!
        _ = sio_drop^
        # Yield briefly so the detached supervisor finishes closing the TCP fd
        io.sleep(Duration.ms(20))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

    _ = sim_run(_scenario, seed=43, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# 3. ClientConnection.send_upgrade (Prebuf Preservation & Rejection Cleanup)
# ===-----------------------------------------------------------------------===#


struct _RawUpgradeSrvArg(Deinitable, Movable):
    var listener: TcpListener
    var reject_mode: Bool

    def __init__(out self, var listener: TcpListener, reject_mode: Bool):
        self.listener = listener^
        self.reject_mode = reject_mode

    def into_parts(deinit self) -> Tuple[TcpListener, Bool]:
        return (self.listener^, self.reject_mode)


def _raw_upgrade_server[I: Io](mut io: I, var arg: _RawUpgradeSrvArg) raises:
    var listener, reject_mode = arg^.into_parts()
    var peer = listener.accept(io)
    var rbuf = Array[UInt8, 512](fill=UInt8(0))
    _ = peer.read(io, Span(rbuf))
    if reject_mode:
        var resp = (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\n"
            "Connection: close\r\n\r\nno-upgrade"
        )
        _ = peer.send_all(io, resp.as_bytes())
        peer^.close(io)
        listener^.close(io)
        return
    # Send 101 Switching Protocols + immediately-pipelined raw bytes in ONE write!
    var resp_and_prebuf = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n\r\n"
        "PREBUF-FRAME"
    )
    _ = peer.send_all(io, resp_and_prebuf.as_bytes())
    var n = peer.read(io, Span(rbuf))
    if n > 0:
        _ = peer.send_all(io, Span(rbuf).unsafe_subspan(offset=0, length=n))
    peer^.close(io)
    listener^.close(io)


def test_client_connection_send_upgrade_prebuf_and_rejection() raises:
    def _scenario(mut io: FiberIo[SimProactor]) raises:
        # 1. 101 Switching Protocols preserving pipelined prebuf
        var l1 = TcpListener.bind(io, SockAddr.loopback(0))
        var p1 = l1.local_addr().port()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _RawUpgradeSrvArg(l1^, False),
            _raw_upgrade_server[FiberIo[SimProactor]],
        )

        var req = Request(method=Method.GET, uri=Uri.from_static("/ws"))
        req.headers.append(HeaderId.HOST, "localhost")
        req.headers.append(HeaderId.UPGRADE, "websocket")
        req.headers.append(HeaderId.CONNECTION, "Upgrade")
        var sock = TcpStream.connect(io, SockAddr.loopback(p1))
        var conn = ClientConnection.handshake_h1(
            io, MaybeTlsStream.plain(sock^)
        )

        var resp, up_opt = conn^.send_upgrade(io, req^)
        assert_equal(resp.status, StatusCode.SWITCHING_PROTOCOLS)
        assert_true(Bool(up_opt))
        var up = up_opt.unsafe_take()
        assert_equal(up.prebuffered_len(), 12)
        var buf = Array[UInt8, 64](fill=UInt8(0))
        var n1 = up.read_with(io, Span(buf))
        assert_equal(
            String(
                from_utf8_lossy=Span(buf).unsafe_subspan(offset=0, length=n1)
            ),
            "PREBUF-FRAME",
        )
        up.write_all(io, "ping-up".as_bytes())
        var n2 = up.read_with(io, Span(buf))
        assert_equal(
            String(
                from_utf8_lossy=Span(buf).unsafe_subspan(offset=0, length=n2)
            ),
            "ping-up",
        )
        up^.close(io)

        # 2. Rejected upgrade (403) returns None + materialized body cleanly
        var l2 = TcpListener.bind(io, SockAddr.loopback(0))
        var p2 = l2.local_addr().port()
        grp.spawn(
            io,
            _RawUpgradeSrvArg(l2^, True),
            _raw_upgrade_server[FiberIo[SimProactor]],
        )
        var req2 = Request(method=Method.GET, uri=Uri.from_static("/ws"))
        req2.headers.append(HeaderId.HOST, "localhost")
        var sock2 = TcpStream.connect(io, SockAddr.loopback(p2))
        var conn2 = ClientConnection.handshake_h1(
            io, MaybeTlsStream.plain(sock2^)
        )
        var resp2, up2 = conn2^.send_upgrade(io, req2^)
        assert_equal(resp2.status, StatusCode.FORBIDDEN)
        assert_false(Bool(up2))
        var b2 = resp2.take_body().collect(io)
        assert_equal(String(from_utf8_lossy=b2.as_span()), "no-upgrade")

        _ = grp^.wait_all(io)

    _ = sim_run(_scenario, seed=44, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# 4. RFC 6265 Cookie.expires, CookieJar Bounds/Security, & Redirect Loop DST
# ===-----------------------------------------------------------------------===#


def test_cookie_expires_and_cookie_jar_security_lru() raises:
    # 1. Cookie.parse_set_cookie parses Expires (IMF-fixdate) + Max-Age
    var c = Cookie.parse_set_cookie(
        "sid=abc; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/; Secure"
        .as_bytes()
    )
    assert_equal(c.name, "sid")
    assert_equal(c.value, "abc")
    assert_true(Bool(c.expires))
    assert_equal(c.expires.value(), UInt64(1445412480))
    assert_true(c.secure)

    var serialized = c.to_set_cookie_bytes()
    var c2 = Cookie.parse_set_cookie(serialized.as_span())
    assert_equal(c2.expires.value(), UInt64(1445412480))

    # 2. CookieJar security enforcement
    var jar = CookieJar()
    var t0: UInt64 = UInt64(1_700_000_000) * UInt64(1_000_000_000)
    var https_uri = Uri.from_static("https://app.example.com/api/v1")
    var http_uri = Uri.from_static("http://app.example.com/api/v1")
    var ip_uri = Uri.from_static("http://127.0.0.1:8080/login")

    # Reject IP-literal Domain=
    assert_false(
        jar.store_set_cookie(ip_uri, "bad=1; Domain=127.0.0.1".as_bytes(), t0)
    )
    # Host-only cookie on IP literal IS allowed
    assert_true(jar.store_set_cookie(ip_uri, "ok=1; Path=/".as_bytes(), t0))
    assert_equal(
        String(
            from_utf8_lossy=jar.cookie_header_for(ip_uri, t0).value().as_span()
        ),
        "ok=1",
    )

    # Reject bare TLD Domain=
    assert_false(
        jar.store_set_cookie(https_uri, "tld=1; Domain=com".as_bytes(), t0)
    )
    assert_false(
        jar.store_set_cookie(https_uri, "tld2=1; Domain=.com".as_bytes(), t0)
    )
    # Reject cross-domain mismatch
    assert_false(
        jar.store_set_cookie(
            https_uri, "evil=1; Domain=other.com".as_bytes(), t0
        )
    )
    # Reject Secure cookie over http://
    assert_false(jar.store_set_cookie(http_uri, "sec=1; Secure".as_bytes(), t0))
    # Reject __Secure- without Secure or over http://
    assert_false(jar.store_set_cookie(https_uri, "__Secure-s=1".as_bytes(), t0))
    assert_false(
        jar.store_set_cookie(http_uri, "__Secure-s=1; Secure".as_bytes(), t0)
    )
    assert_true(
        jar.store_set_cookie(
            https_uri, "__Secure-s=ok; Secure; Path=/".as_bytes(), t0
        )
    )
    # Reject __Host- with Domain=, non-/ Path, or missing Secure
    assert_false(
        jar.store_set_cookie(
            https_uri,
            "__Host-h=1; Secure; Path=/; Domain=example.com".as_bytes(),
            t0,
        )
    )
    assert_false(
        jar.store_set_cookie(
            https_uri, "__Host-h=1; Secure; Path=/api".as_bytes(), t0
        )
    )
    assert_true(
        jar.store_set_cookie(
            https_uri, "__Host-h=ok; Secure; Path=/".as_bytes(), t0
        )
    )

    # Secure cookies sent ONLY over https://, NEVER http://
    assert_false(Bool(jar.cookie_header_for(http_uri, t0)))
    var hdr_https = String(
        from_utf8_lossy=jar.cookie_header_for(https_uri, t0).value().as_span()
    )
    assert_equal(hdr_https, "__Secure-s=ok; __Host-h=ok")

    # Max-Age overrides Expires; Max-Age=0 deletes
    assert_true(
        jar.store_set_cookie(
            https_uri,
            "temp=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=60; Path=/"
            .as_bytes(),
            t0,
        )
    )
    var t_plus_30 = t0 + UInt64(30) * UInt64(1_000_000_000)
    var t_plus_61 = t0 + UInt64(61) * UInt64(1_000_000_000)
    assert_true(
        "temp=1"
        in String(
            from_utf8_lossy=jar.cookie_header_for(https_uri, t_plus_30)
            .value()
            .as_span()
        )
    )
    assert_false(
        "temp=1"
        in String(
            from_utf8_lossy=jar.cookie_header_for(https_uri, t_plus_61)
            .value()
            .as_span()
        )
    )

    # Deterministic LRU eviction & max_cookie_bytes enforcement
    var tiny_cfg = CookieJarConfig(
        max_total_cookies=3,
        max_cookies_per_domain=2,
        max_cookie_bytes=32,
    )
    var lru_jar = CookieJar(tiny_cfg)
    var u1 = Uri.from_static("http://a.example.com/")
    var u2 = Uri.from_static("http://b.example.com/")
    assert_false(
        lru_jar.store_set_cookie(
            u1, "huge=123456789012345678901234567890".as_bytes(), t0
        )
    )
    assert_true(lru_jar.store_set_cookie(u1, "c1=1; Path=/".as_bytes(), t0))
    assert_true(lru_jar.store_set_cookie(u1, "c2=2; Path=/".as_bytes(), t0))
    # Access c1 & c2, then update c1 so c2 is LRU for a.example.com
    assert_true(lru_jar.store_set_cookie(u1, "c1=1b; Path=/".as_bytes(), t0))
    assert_true(lru_jar.store_set_cookie(u1, "c3=3; Path=/".as_bytes(), t0))
    var a_hdr = String(
        from_utf8_lossy=lru_jar.cookie_header_for(u1, t0).value().as_span()
    )
    assert_equal(a_hdr, "c1=1b; c3=3")
    # Global cap=3: adding 2 on b.example.com evicts LRU globally
    assert_true(lru_jar.store_set_cookie(u2, "b1=1; Path=/".as_bytes(), t0))
    assert_true(lru_jar.store_set_cookie(u2, "b2=2; Path=/".as_bytes(), t0))
    assert_equal(len(lru_jar), 3)


@fieldwise_init
struct _CookieRedirectService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var peer_port: UInt16

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        var path = String(from_utf8_lossy=req.uri.path().as_span())
        var cookie_in = String(
            from_utf8_lossy=req.headers.get(HeaderId.COOKIE)
            .or_else(Bytes())
            .as_span()
        )
        if path == "/login":
            var r = Response(status=StatusCode.FOUND)
            r.headers.append(
                HeaderId.SET_COOKIE, "session=xyz; Path=/; Max-Age=10"
            )
            r.headers.append(HeaderId.LOCATION, "/dashboard")
            _ = req^
            return r^
        if path == "/bounce-cross":
            var r = Response(status=StatusCode.FOUND)
            r.headers.append(
                HeaderId.LOCATION,
                Bytes.copy_from(
                    String(
                        "http://127.0.0.1:", self.peer_port, "/target"
                    ).as_bytes()
                ),
            )
            _ = req^
            return r^
        _ = req^
        return Response(
            status=StatusCode.OK,
            body=Body.full(
                Bytes.copy_from(String(path, "|", cookie_in).as_bytes())
            ),
        )


struct _CookieSrvArg(Deinitable, Movable):
    var listener: TcpListener
    var peer_port: UInt16
    var stop_tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        peer_port: UInt16,
        stop_tok: StopToken,
    ):
        self.listener = listener^
        self.peer_port = peer_port
        self.stop_tok = stop_tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, UInt16, StopToken]:
        return (self.listener^, self.peer_port, self.stop_tok^)


def _run_cookie_server[I: Io](mut io: I, var arg: _CookieSrvArg) raises:
    var listener, peer_port, stop_tok = arg^.into_parts()
    var srv = HttpServer(ServerConfig(enable_h1=True, enable_h2=False))
    var svc = _CookieRedirectService(peer_port=peer_port)
    var dc = DateCache()
    srv.serve_listener(io, listener^, svc, dc, stop_tok)


def test_http_client_cookie_jar_redirects_and_virtual_clock_dst() raises:
    def _scenario(mut io: FiberIo[SimProactor]) raises:
        var l1 = TcpListener.bind(io, SockAddr.loopback(0))
        var l2 = TcpListener.bind(io, SockAddr.loopback(0))
        var p1 = l1.local_addr().port()
        var p2 = l2.local_addr().port()
        var stop_src = StopSource()

        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _CookieSrvArg(l1^, p2, stop_src.token()),
            _run_cookie_server[FiberIo[SimProactor]],
        )
        grp.spawn(
            io,
            _CookieSrvArg(l2^, p1, stop_src.token()),
            _run_cookie_server[FiberIo[SimProactor]],
        )

        var client = (
            ClientBuilder()
            .no_tls()
            .http1_only()
            .cookie_store(True)
            .follow_redirects(max_redirects=5)
            .build_local(io)
        )
        with client^.closing(io) as c:
            assert_true(c.has_cookie_jar())
            # 1. Login sets Set-Cookie + 302 to /dashboard; redirect hop receives Cookie!
            var r1 = c.get(io, String("http://127.0.0.1:", p1, "/login"))
            assert_equal(r1.status, StatusCode.OK)
            var b1 = r1.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b1.as_span()), "/dashboard|session=xyz"
            )

            # 2. Cross-origin redirect strips manual Cookie header!
            var req_cross = Request(
                method=Method.GET,
                uri=Uri.parse(
                    Bytes.copy_from(
                        String(
                            "http://127.0.0.1:", p1, "/bounce-cross"
                        ).as_bytes()
                    )
                ),
            )
            req_cross.headers.append(HeaderId.COOKIE, "manual=secret")
            var r2 = c.send(io, req_cross^)
            assert_equal(r2.status, StatusCode.OK)
            var b2 = r2.take_body().collect(io)
            # Note: RFC 6265 cookies are host-scoped (not port-scoped), so jar cookie
            # `session=xyz` matches 127.0.0.1, while manual `manual=secret` is stripped!
            assert_equal(
                String(from_utf8_lossy=b2.as_span()), "/target|session=xyz"
            )

            # 3. Advance virtual clock past Max-Age=10s -> cookie expires!
            io.sleep(Duration.secs(12))
            var r3 = c.get(io, String("http://127.0.0.1:", p1, "/dashboard"))
            var b3 = r3.take_body().collect(io)
            assert_equal(String(from_utf8_lossy=b3.as_span()), "/dashboard|")

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

    _ = sim_run(_scenario, seed=45, strict_fds=True)


# ===-----------------------------------------------------------------------===#
# 5. Shared Sans-I/O MultipartParser & Streaming MultipartForm Upload Tests
# ===-----------------------------------------------------------------------===#


def test_multipart_parser_1byte_chunks_and_limits() raises:
    var raw = (
        "--B123\r\n"
        'Content-Disposition: form-data; name="title"\r\n'
        "\r\n"
        "hello world\r\n"
        "--B123\r\n"
        'Content-Disposition: form-data; name="file"; filename="a.bin"\r\n'
        "Content-Type: application/octet-stream\r\n"
        "\r\n"
        "bin\r\n--B123notaboundary!\x00\xff\r\n"
        "--B123--\r\n"
    )
    var boundary = parse_multipart_boundary(
        "multipart/form-data; boundary=B123".as_bytes()
    )
    assert_equal(boundary, "B123")

    var parser = MultipartParser(boundary)
    var names = List[String]()
    var filenames = List[String]()
    var payloads = List[Bytes]()
    var cur_buf = BytesMut()
    var raw_b = raw.as_bytes()
    for i in range(len(raw_b)):
        parser.feed(raw_b.unsafe_subspan(offset=i, length=1))
        while True:
            var ev = parser.next_event()
            if ev.kind == MultipartEvent.KIND_NEED_MORE:
                break
            elif ev.kind == MultipartEvent.KIND_PART_HEADERS:
                var meta = ev^.take_meta()
                names.append(meta.name)
                filenames.append(meta.filename.or_else(String("")))
                cur_buf.clear()
            elif ev.kind == MultipartEvent.KIND_PART_DATA:
                cur_buf.extend(ev^.take_data().as_span())
            elif ev.kind == MultipartEvent.KIND_PART_END:
                payloads.append(cur_buf.split().freeze())
            elif ev.kind == MultipartEvent.KIND_FINISHED:
                break
    parser.finish_eof()
    var end_ev = parser.next_event()
    assert_equal(end_ev.kind, MultipartEvent.KIND_FINISHED)
    assert_equal(len(names), 2)
    assert_equal(names[0], "title")
    assert_equal(filenames[0], "")
    assert_equal(String(from_utf8_lossy=payloads[0].as_span()), "hello world")
    assert_equal(names[1], "file")
    assert_equal(filenames[1], "a.bin")
    assert_equal(
        payloads[1],
        Bytes.copy_from("bin\r\n--B123notaboundary!\x00\xff".as_bytes()),
    )

    # Limit enforcement: max_field_bytes
    var lim = MultipartLimits(
        max_body_bytes=1024,
        max_parts=4,
        max_part_headers=4,
        max_part_header_bytes=512,
        max_field_bytes=4,
    )
    var p2 = MultipartParser("X", lim)
    p2.feed(
        "--X\r\nContent-Disposition: form-data;"
        ' name="k"\r\n\r\n12345\r\n--X--\r\n'.as_bytes()
    )
    var ev_h = p2.next_event()
    assert_equal(ev_h.kind, MultipartEvent.KIND_PART_HEADERS)
    var hit_field_limit = False
    try:
        _ = p2.next_event()
    except err:
        hit_field_limit = err.code == HttpErrorCode.BODY_TOO_LARGE
    assert_true(hit_field_limit)


@fieldwise_init
struct _MultipartEchoService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var ct = req.headers.get(HeaderId.CONTENT_TYPE).or_else(Bytes())
        var boundary = parse_multipart_boundary(ct.as_span())
        var body_bytes = req.take_body().collect(io, stop_token=tok)
        var parser = MultipartParser(boundary)
        parser.feed(body_bytes.as_span())
        parser.finish_eof()
        var summary = String()
        var cur = BytesMut()
        var cur_name = String()
        var cur_file = String()
        while True:
            var ev = parser.next_event()
            if ev.kind == MultipartEvent.KIND_PART_HEADERS:
                var m = ev^.take_meta()
                cur_name = m.name
                cur_file = m.filename.or_else(String("-"))
                cur.clear()
            elif ev.kind == MultipartEvent.KIND_PART_DATA:
                cur.extend(ev^.take_data().as_span())
            elif ev.kind == MultipartEvent.KIND_PART_END:
                if summary.byte_length() > 0:
                    summary += ";"
                summary += cur_name
                summary += "("
                summary += cur_file
                summary += ")="
                summary += String(from_utf8_lossy=cur.as_span())
            elif ev.kind == MultipartEvent.KIND_FINISHED:
                break
            else:
                break
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(summary.as_bytes())),
        )


struct _MpSrvArg(Deinitable, Movable):
    var listener: TcpListener
    var stop_tok: StopToken

    def __init__(out self, var listener: TcpListener, stop_tok: StopToken):
        self.listener = listener^
        self.stop_tok = stop_tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.stop_tok^)


def _run_mp_server[I: Io](mut io: I, var arg: _MpSrvArg) raises:
    var listener, stop_tok = arg^.into_parts()
    var srv = HttpServer(ServerConfig(enable_h1=True, enable_h2=False))
    var svc = _MultipartEchoService()
    var dc = DateCache()
    srv.serve_listener(io, listener^, svc, dc, stop_tok)


def test_multipart_form_upload_inmem_and_streaming_httpclient_dst() raises:
    def _scenario(mut io: FiberIo[SimProactor]) raises:
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var port = listener.local_addr().port()
        var stop_src = StopSource()

        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _MpSrvArg(listener^, stop_src.token()),
            _run_mp_server[FiberIo[SimProactor]],
        )

        var client = ClientBuilder().no_tls().http1_only().build_local(io)
        with client^.closing(io) as c:
            var target = Uri.parse(
                Bytes.copy_from(
                    String("http://127.0.0.1:", port, "/upload").as_bytes()
                )
            )

            # 1. In-memory MultipartForm with io_fill_random boundary + RFC 7578 escaping
            var form1 = (
                MultipartForm.create(io)
                .text("note", "hello")
                .file_bytes(
                    "doc",
                    'a"b\r\nc.txt',
                    Bytes.from_static("file-payload"),
                    Optional(String("text/plain")),
                )
            )
            assert_true(form1.is_replayable())
            var req1 = form1^.into_request(io, target)
            var resp1 = c.send(io, req1^)
            assert_equal(resp1.status, StatusCode.OK)
            var b1 = resp1.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b1.as_span()),
                "note(-)=hello;doc(a%22b%0D%0Ac.txt)=file-payload",
            )

            # 2. Streaming MultipartForm (BodyStream -> BodyChannel -> HttpClient chunked upload)
            var chunks = List[Bytes]()
            chunks.append(Bytes.from_static("chunk-one-"))
            chunks.append(Bytes.from_static("chunk-two"))
            var stream = BodyStream.from_chunks(chunks^)
            var form2 = (
                MultipartForm.create(io)
                .text("k", "v")
                .stream_part(
                    "blob",
                    stream^,
                    Optional(String("stream.bin")),
                    Optional(String("application/octet-stream")),
                )
            )
            assert_false(form2.is_replayable())
            var req2 = form2^.into_request(io, target)
            var resp2 = c.send(io, req2^)
            assert_equal(resp2.status, StatusCode.OK)
            var b2 = resp2.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b2.as_span()),
                "k(-)=v;blob(stream.bin)=chunk-one-chunk-two",
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

    _ = sim_run(_scenario, seed=46, strict_fds=True)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
