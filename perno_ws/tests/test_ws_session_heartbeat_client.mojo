"""End-to-end DST & live OS tests for `perno_ws`: H1.1 `101`, RFC 8441 H2 + TLS 1.3 `h2` ALPN, RFC 7692, `into_split`, and `WsHeartbeat`."""

from std.collections import Array, List, Span
from std.memory import MutPointer, Pointer
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import (
    Io,
    Proactor,
    Runtime,
    Send,
    SimProactor,
    with_default_runtime,
)
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    ClientConnection,
    DateCache,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradedIo,
    UpgradeHandler,
    Version,
)
from perno_http.spi import H2StreamIo
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
)
from perno_ws import (
    ClosingWebSocket,
    ClosingWsReadHalf,
    ClosingWsWriteHalf,
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    WebSocket,
    WsClient,
    WsClientConfig,
    WsCloseCode,
    WsConfig,
    WsErrorCode,
    WsHeartbeat,
    WsHeartbeatConfig,
    WsMessage,
    WsReadHalf,
    WsTransportMode,
    WsWriteHalf,
)
from perno_ws.spi import (
    WS_OPCODE_CLOSE,
    WS_OPCODE_PING,
    WS_OPCODE_TEXT,
    WsFrameCodec,
    WsServerHandshake,
    WsTransport,
    compute_ws_accept,
    validate_h1_ws_upgrade,
    validate_h2_ws_connect,
)
from tests.support.ws_test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


# ===-----------------------------------------------------------------------===#
# Shared Test Server Fixtures (H1 101 + RFC 8441 H2 WebSocket Echo & Heartbeat)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _WsEchoService(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var deflate_cfg: PerMessageDeflateConfig

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        # Handle HTTP/1.1 101 Switching Protocols
        if req.version == Version.HTTP_1_1 and req.method == Method.GET:
            try:
                var hs = validate_h1_ws_upgrade(
                    req.method, req.version, req.headers, self.deflate_cfg
                )
                var allow: Array[StaticString, 2] = ["chat.v1", "echo"]
                _ = hs.select_protocol(Span(allow))
                var resp_hdrs = hs.build_response_headers()
                _ = req.extensions.insert(hs^)
                return Response(
                    status=StatusCode.SWITCHING_PROTOCOLS,
                    version=Version.HTTP_1_1,
                    headers=resp_hdrs^,
                    body=Body.empty(),
                )
            except:
                _ = req^
                return Response(
                    status=StatusCode.BAD_REQUEST,
                    body=Body.from_static("h1 ws handshake failed"),
                )

        _ = req^
        return Response(status=StatusCode.NOT_FOUND, body=Body.empty())


struct _WsServerFiberArg(Deinitable, Movable):
    var ws: WebSocket
    var mode: Int  # 0 = echo, 1 = delayed_hb, 2 = hang_close

    def __init__(out self, var ws: WebSocket, mode: Int = 0):
        self.ws = ws^
        self.mode = mode

    def __init__(out self, *, deinit move: Self):
        self.ws = move.ws^
        self.mode = move.mode

    def into_parts(deinit self) -> Tuple[WebSocket, Int]:
        return (self.ws^, self.mode)


def _ws_server_echo_fiber[I: Io](mut io: I, var arg: _WsServerFiberArg) raises:
    var ws, mode = arg^.into_parts()
    try:
        if mode == 1:
            # Wait for 2 client pings (auto-ponging them via recv), then send app msg!
            var pings_seen = 0
            while pings_seen < 2:
                var m_opt = ws.recv(io)
                if not m_opt:
                    break
                var m = m_opt.unsafe_take()
                if m.is_ping():
                    pings_seen += 1
                elif m.is_close():
                    break
            ws.send_text(io, "h2-hb-ok")
            # Wait for client close
            while True:
                var m2 = ws.recv(io)
                if not m2 or m2.value().is_close():
                    break
        elif mode == 2:
            # Unresponsive peer for bounded H2 close() test: never echo Close or
            # send END_STREAM until the server's stop_token cancels us!
            ws.send_text(io, "ready-to-hang")
            while not ws._stop_token.stop_requested():
                io.sleep(Duration.ms(10))
        else:
            while True:
                var m_opt = ws.recv(io)
                if not m_opt:
                    break
                var m = m_opt.unsafe_take()
                if m.is_close():
                    break
                if m.is_text():
                    var echo = String("echo:", m.as_text())
                    ws.send_text(io, echo)
                elif m.is_binary():
                    ws.send_binary(io, m.data.as_span())
    except:
        pass
    try:
        ws^.close(io)
    except:
        pass


struct _WsH1UpgradeHandler(Copyable, Deinitable, Movable, Send, UpgradeHandler):
    var deflate_cfg: PerMessageDeflateConfig
    var silent_close_code_out: Optional[
        MutPointer[UInt16, MutUnsafeUntrackedOrigin]
    ]
    var rsv1_wire_lens_out: Optional[
        MutPointer[List[Int], MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        deflate_cfg: PerMessageDeflateConfig,
        silent_close_code_out: Optional[
            MutPointer[UInt16, MutUnsafeUntrackedOrigin]
        ] = None,
        rsv1_wire_lens_out: Optional[
            MutPointer[List[Int], MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self.deflate_cfg = deflate_cfg
        self.silent_close_code_out = silent_close_code_out
        self.rsv1_wire_lens_out = rsv1_wire_lens_out

    def __init__(out self, *, copy: Self):
        self.deflate_cfg = copy.deflate_cfg
        self.silent_close_code_out = copy.silent_close_code_out
        self.rsv1_wire_lens_out = copy.rsv1_wire_lens_out

    def __init__(out self, *, deinit move: Self):
        self.deflate_cfg = move.deflate_cfg
        self.silent_close_code_out = move.silent_close_code_out
        self.rsv1_wire_lens_out = move.rsv1_wire_lens_out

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
        var neg: Optional[NegotiatedPerMessageDeflate] = None
        var proto: Optional[String] = None
        if case .some(hs_ptr) = req.extensions.get[WsServerHandshake]():
            neg = hs_ptr[].negotiated_deflate
            proto = hs_ptr[].selected_protocol.copy()
        var path = String(from_utf8_lossy=req.uri.path_span())
        _ = req^

        # Raw wire spy route: reads 2 compressed frames directly from UpgradedIo,
        # asserts RSV1=1 (0x40) on the wire, records their raw payload lengths,
        # and decodes them with WsFrameCodec to echo back!
        if path == "/raw-rsv1":
            var codec = WsFrameCodec(
                config=WsConfig(permessage_deflate=self.deflate_cfg),
                is_server=True,
                negotiated_deflate=neg,
            )
            var raw_buf = Array[UInt8, 4096](fill=UInt8(0))
            var seen_msgs = 0
            try:
                while seen_msgs < 2:
                    var n = upgraded.read_with(
                        io, Span(raw_buf), None, stop_token
                    )
                    if n <= 0:
                        break
                    # Check RSV1 bit (0x40) on the first wire byte of each frame
                    if (raw_buf[0] & 0x40) != 0:
                        if case .some(out_p) = self.rsv1_wire_lens_out:
                            out_p[].append(n)
                    codec.feed(Span(raw_buf).unsafe_subspan(offset=0, length=n))
                    while True:
                        var m_opt = codec.next_message()
                        if not m_opt:
                            break
                        var m = m_opt.unsafe_take()
                        if m.is_text():
                            seen_msgs += 1
                            var reply = String("raw:", m.as_text())
                            var out_wire = BytesMut(capacity=256)
                            WsFrameCodec.encode_frame(
                                out_wire,
                                True,
                                0x01,
                                reply.as_bytes(),
                                None,
                                rsv1=False,
                            )
                            upgraded.write_all(
                                io, out_wire.as_span(), stop_token=stop_token
                            )
            except:
                pass
            try:
                upgraded^.close(io)
            except:
                pass
            return

        var auto_pong = path != "/silent"
        var ws_cfg = WsConfig(
            auto_pong=auto_pong,
            permessage_deflate=self.deflate_cfg,
        )
        var ws = WebSocket.from_upgraded(
            upgraded^,
            config=ws_cfg,
            stop_token=stop_token,
            protocol=proto^,
            is_server=True,
            negotiated_deflate=neg,
        )
        try:
            if path == "/hb":
                # Auto-pong 3 client pings, then send delayed text
                var pings = 0
                while pings < 3:
                    var m_opt = ws.recv(io)
                    if not m_opt:
                        break
                    var m = m_opt.unsafe_take()
                    if m.is_ping():
                        pings += 1
                    elif m.is_close():
                        break
                ws.send_text(io, "after-3-pings")
                while True:
                    var m2 = ws.recv(io)
                    if not m2 or m2.value().is_close():
                        break
            elif path == "/silent":
                # Never auto-pong; record the peer's close code when it arrives
                while True:
                    var m_opt = ws.recv(io)
                    if not m_opt:
                        break
                    var m = m_opt.unsafe_take()
                    if m.is_close():
                        if case .some(code_p) = self.silent_close_code_out:
                            code_p[] = m.close_code
                        break
            else:
                while True:
                    var m_opt = ws.recv(io)
                    if not m_opt:
                        break
                    var m = m_opt.unsafe_take()
                    if m.is_close():
                        break
                    if m.is_text():
                        var echo = String("echo:", m.as_text())
                        ws.send_text(io, echo)
                    elif m.is_binary():
                        ws.send_binary(io, m.data.as_span())
        except:
            pass
        try:
            ws^.close(io)
        except:
            pass


# ===-----------------------------------------------------------------------===#
# Server-Side H2 WebSocket Echo via BodyChannel + Non-Blocking IoGroup Helper
# ===-----------------------------------------------------------------------===#


# Note: In `HttpServer` H2 `Service.call`, returning `Response(body=resp_body^)`
# immediately sends `200 OK` HEADERS to the client so the client can start
# sending WebSocket frames! Therefore the server's WebSocket echo loop must run
# on a sibling fiber spawned in a long-lived `IoGroup` (owned by the server
# scope, NOT awaited inside `Service.call` before returning `200 OK`!).
@fieldwise_init
struct _H2WsService[P: Proactor](Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var grp: MutPointer[IoGroup[FiberIo[Self.P]], MutUnsafeUntrackedOrigin]
    var deflate_cfg: PerMessageDeflateConfig

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        # Handle H2 Extended CONNECT (:protocol = websocket)
        if req.version == Version.HTTP_2_0 and req.method == Method.CONNECT:
            try:
                var hs = validate_h2_ws_connect(
                    req.method,
                    req.version,
                    req.headers,
                    req.extensions,
                    self.deflate_cfg,
                )
                var allow: Array[StaticString, 2] = ["chat.v1", "echo"]
                _ = hs.select_protocol(Span(allow))
                var resp_hdrs = hs.build_response_headers()
                var neg = hs.negotiated_deflate
                var sel_proto = hs.selected_protocol.copy()
                var path = String(from_utf8_lossy=req.uri.path_span())
                var req_body = req.take_body()
                var bs_opt = req_body.take_stream()
                var req_stream = bs_opt.unsafe_take()
                var conn_info = req.connection_info.copy()
                _ = req^

                var tx, resp_body = BodyChannel.open(
                    io, capacity=16, stop_token=tok
                )
                var h2_io = H2StreamIo.from_server_parts(
                    req_stream^, tx^, conn_info^
                )
                var ws_cfg = WsConfig(permessage_deflate=self.deflate_cfg)
                var ws = WebSocket.from_h2_stream(
                    h2_io^,
                    config=ws_cfg,
                    stop_token=tok,
                    protocol=sel_proto^,
                    is_server=True,
                    negotiated_deflate=neg,
                )

                # Spawn echo fiber in server-scoped IoGroup so 200 OK returns immediately!
                var fio_ptr = (
                    Pointer(to=io)
                    .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
                    .unsafe_bitcast[FiberIo[Self.P]]()
                )
                var fiber_mode = 0
                if path == "/h2-hb":
                    fiber_mode = 1
                elif path == "/hang-close":
                    fiber_mode = 2
                self.grp[].spawn(
                    fio_ptr[],
                    _WsServerFiberArg(ws^, fiber_mode),
                    _ws_server_echo_fiber[FiberIo[Self.P]],
                    usable_stack_bytes=256 * 1024,
                )
                return Response(
                    status=StatusCode.OK,
                    version=Version.HTTP_2_0,
                    headers=resp_hdrs^,
                    body=resp_body^,
                )
            except:
                _ = req^
                return Response(
                    status=StatusCode.BAD_REQUEST,
                    body=Body.from_static("h2 ws handshake failed"),
                )

        # Handle H1.1 Upgrade too (for H2_THEN_H1 fallback test!)
        if req.version == Version.HTTP_1_1 and req.method == Method.GET:
            try:
                var hs = validate_h1_ws_upgrade(
                    req.method, req.version, req.headers, self.deflate_cfg
                )
                var allow: Array[StaticString, 2] = ["chat.v1", "echo"]
                _ = hs.select_protocol(Span(allow))
                var resp_hdrs = hs.build_response_headers()
                _ = req.extensions.insert(hs^)
                return Response(
                    status=StatusCode.SWITCHING_PROTOCOLS,
                    version=Version.HTTP_1_1,
                    headers=resp_hdrs^,
                    body=Body.empty(),
                )
            except:
                _ = req^
                return Response(
                    status=StatusCode.BAD_REQUEST,
                    body=Body.from_static("h1 ws handshake failed"),
                )

        _ = req^
        return Response(status=StatusCode.NOT_FOUND, body=Body.empty())


struct _PlainSrvArg[P: Proactor](Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_WsEchoService, MutUnsafeUntrackedOrigin]
    var upg: MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_WsEchoService, MutUnsafeUntrackedOrigin],
        upg: MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.upg = upg
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _plain_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _PlainSrvArg[P]) raises:
    var srvp = a.srv
    var svcp = a.svc
    var upgp = a.upg
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        upgp[].copy(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


struct _TlsH2SrvArg[P: Proactor](Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var acceptor: MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin]
    var svc: MutPointer[_H2WsService[Self.P], MutUnsafeUntrackedOrigin]
    var upg: MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        acceptor: MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin],
        svc: MutPointer[_H2WsService[Self.P], MutUnsafeUntrackedOrigin],
        upg: MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.acceptor = acceptor
        self.svc = svc
        self.upg = upg
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _tls_h2_srv_entry[
    P: Proactor
](mut io: FiberIo[P], var a: _TlsH2SrvArg[P]) raises:
    var srvp = a.srv
    var accp = a.acceptor
    var svcp = a.svc
    var upgp = a.upg
    var dcp = a.dc
    var tok = a.tok.copy()
    var tls_listener = TlsListener(a^.into_listener(), accp[].copy())
    srvp[].serve_tls_listener(
        io,
        tls_listener^,
        svcp[],
        dcp[],
        upgp[].copy(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


def _make_tls_acceptor_and_connector(
    server_alpn: List[String], client_alpn: List[String]
) raises -> Tuple[TlsAcceptor, TlsConnector]:
    var chain = server_chain_pem()
    var pair = CertKeyPair.from_pem_bytes(
        chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
    )
    var srv_tls = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=server_alpn.copy(),
    )
    var srv_cfg = TlsServerConfig(
        pair^,
        tls_config=srv_tls^,
    )
    var acceptor = TlsAcceptor(srv_cfg^)

    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cli_tls = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=client_alpn.copy(),
    )
    var cli_cfg = TlsClientConfig(
        root_store=Optional(roots^),
        tls_config=cli_tls^,
    )
    var connector = TlsConnector(cli_cfg^)
    return (acceptor^, connector^)


struct _SplitWriterArg(Deinitable, Movable):
    var wh: WsWriteHalf
    var count: Int

    def __init__(out self, var wh: WsWriteHalf, count: Int):
        self.wh = wh^
        self.count = count

    def into_parts(deinit self) -> Tuple[WsWriteHalf, Int]:
        return (self.wh^, self.count)


def _split_writer_fiber[I: Io](mut io: I, var arg: _SplitWriterArg) raises:
    var wh, count = arg^.into_parts()
    for i in range(count):
        var msg = String(
            "split-msg-", i, "-repeated-text-for-deflate-compression"
        )
        wh.send_text(io, msg)
    wh.close_frame(io, WsCloseCode.NORMAL, "bye")
    wh^.close(io)


# ===-----------------------------------------------------------------------===#
# Test 1: H1.1 101 Upgrade + RFC 7692 permessage-deflate + into_split (DST)
# ===-----------------------------------------------------------------------===#


def test_ws_client_h1_upgrade_deflate_and_split_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var def_cfg = PerMessageDeflateConfig(
            enabled=True, min_compress_bytes=16
        )
        var srv = HttpServer(ServerConfig())
        var svc = _WsEchoService(def_cfg)
        var upg = _WsH1UpgradeHandler(def_cfg)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        grp.spawn(
            io,
            _PlainSrvArg[SimProactor](
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=upg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _plain_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var protos = List[String]()
            protos.append(String("chat.v1"))
            var cli_cfg = WsClientConfig(
                ws=WsConfig(permessage_deflate=def_cfg),
                transport_mode=WsTransportMode.H1_ONLY,
                protocols=protos^,
            )
            var cli = WsClient(cli_cfg^)
            var url = String("ws://127.0.0.1:", addr.port(), "/chat?room=42")
            var ws = cli.connect(io, url)
            assert_false(ws.is_h2())
            assert_false(ws.is_tls())
            assert_true(ws.is_deflate_enabled())
            assert_equal(ws.protocol().value(), "chat.v1")

            # Direct text + binary exchange
            ws.send_text(
                io,
                "hello-h1-permessage-deflate-repeated-repeated-repeated",
            )
            var r1 = ws.recv(io).value().copy()
            assert_true(r1.is_text())
            assert_equal(
                r1.as_text(),
                "echo:hello-h1-permessage-deflate-repeated-repeated-repeated",
            )

            # Split full-duplex concurrent read + write fibers
            var rh, wh = ws^.into_split(io)
            var sub_grp = IoGroup.for_io(io)
            sub_grp.spawn(
                io,
                _SplitWriterArg(wh^, 4),
                _split_writer_fiber[FiberIo[SimProactor]],
                usable_stack_bytes=128 * 1024,
            )
            var received = 0
            while True:
                var m_opt = rh.recv(io)
                if not m_opt:
                    break
                var m = m_opt.unsafe_take()
                if m.is_close():
                    break
                assert_true(m.is_text())
                assert_equal(
                    m.as_text(),
                    String(
                        "echo:split-msg-",
                        received,
                        "-repeated-text-for-deflate-compression",
                    ),
                )
                received += 1
            assert_equal(received, 4)
            rh^.close(io)
            _ = sub_grp^.wait_all(io)
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = upg^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=42, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 2: RFC 8441 H2 Extended CONNECT over TLS 1.3 `h2` ALPN + Multiplex + Split
# ===-----------------------------------------------------------------------===#


def test_ws_client_h2_extended_connect_tls13_alpn_and_multiplex_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var def_cfg = PerMessageDeflateConfig(
            enabled=True, min_compress_bytes=16
        )
        var alpn_both = List[String]()
        alpn_both.append(String("h2"))
        alpn_both.append(String("http/1.1"))
        var alpn_h2 = List[String]()
        alpn_h2.append(String("h2"))
        var acceptor, connector = _make_tls_acceptor_and_connector(
            alpn_both, alpn_h2
        )

        var h2_cfg = H2SettingsConfig()
        h2_cfg.enable_connect_protocol = True
        var srv_cfg = ServerConfig(h2=h2_cfg)
        var srv = HttpServer(srv_cfg^)
        var ws_grp = IoGroup.for_io(io)
        var svc = _H2WsService[SimProactor](
            Pointer(to=ws_grp).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            def_cfg,
        )
        var upg = _WsH1UpgradeHandler(def_cfg)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var srv_grp = IoGroup.for_io(io)

        srv_grp.spawn(
            io,
            _TlsH2SrvArg[SimProactor](
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=upg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _tls_h2_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            # 2a. One-shot WsClient.connect over TLS 1.3 ALPN h2 + RFC 8441 + RFC 7692 + into_split
            var protos = List[String]()
            protos.append(String("echo"))
            var cli_cfg = WsClientConfig(
                ws=WsConfig(permessage_deflate=def_cfg),
                transport_mode=WsTransportMode.H2_ONLY,
                protocols=protos^,
                tls_connector=Optional(connector.copy()),
            )
            var cli = WsClient(cli_cfg^)
            var url = String("wss://127.0.0.1:", addr.port(), "/h2ws")
            var ws = cli.connect(io, url)
            assert_true(ws.is_h2())
            assert_true(ws.is_tls())
            assert_true(ws.is_deflate_enabled())
            assert_equal(ws.protocol().value(), "echo")

            ws.send_text(io, "hello-rfc8441-tls13-h2-websocket-compressed-msg")
            var m1 = ws.recv(io).value().copy()
            assert_true(m1.is_text())
            assert_equal(
                m1.as_text(),
                "echo:hello-rfc8441-tls13-h2-websocket-compressed-msg",
            )

            # Split full-duplex over H2StreamIo (owning the underlying H2 connection!)
            var rh, wh = ws^.into_split(io)
            assert_true(rh.is_h2())
            assert_true(wh.is_h2())
            var sub_grp = IoGroup.for_io(io)
            sub_grp.spawn(
                io,
                _SplitWriterArg(wh^, 3),
                _split_writer_fiber[FiberIo[SimProactor]],
                usable_stack_bytes=128 * 1024,
            )
            var got = 0
            while True:
                var mm = rh.recv(io)
                if not mm:
                    break
                var msg = mm.unsafe_take()
                if msg.is_close():
                    break
                assert_equal(
                    msg.as_text(),
                    String(
                        "echo:split-msg-",
                        got,
                        "-repeated-text-for-deflate-compression",
                    ),
                )
                got += 1
            assert_equal(got, 3)
            rh^.close(io)
            _ = sub_grp^.wait_all(io)

            # 2b. Multiplex TWO simultaneous WebSockets onto ONE ClientConnection!
            var tls_stream = connector.connect_addr(io, addr, "localhost")
            var h2_conn = ClientConnection.handshake_h2(
                io, MaybeTlsStream[TcpStream].tls(tls_stream^), is_https=True
            )
            with h2_conn^.closing(io) as conn:
                var ws_a = cli.connect_h2_on(
                    io, conn, String("localhost:", addr.port()), "/ws-a"
                )
                var ws_b = cli.connect_h2_on(
                    io, conn, String("localhost:", addr.port()), "/ws-b"
                )
                ws_a.send_text(io, "stream-A-payload-compressed-compressed")
                ws_b.send_text(io, "stream-B-payload-compressed-compressed")
                assert_equal(
                    ws_a.recv(io).value().as_text(),
                    "echo:stream-A-payload-compressed-compressed",
                )
                assert_equal(
                    ws_b.recv(io).value().as_text(),
                    "echo:stream-B-payload-compressed-compressed",
                )
                ws_a^.close(io)
                ws_b^.close(io)
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = srv_grp^.wait_all(io)
            _ = ws_grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = srv_grp^.wait_all(io)
        _ = ws_grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = upg^
        _ = dc^
        _ = acceptor^
        _ = connector^
        return True

    assert_true(sim_run(_entry, seed=43, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 3: H2_THEN_H1 Automatic Fallback when Server Lacks RFC 8441
# ===-----------------------------------------------------------------------===#


def test_ws_client_h2_then_h1_fallback_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var alpn_both = List[String]()
        alpn_both.append(String("h2"))
        alpn_both.append(String("http/1.1"))
        var acceptor, connector = _make_tls_acceptor_and_connector(
            alpn_both, alpn_both
        )

        # Server defaults: enable_connect_protocol = False!
        var srv = HttpServer(ServerConfig())
        var ws_grp = IoGroup.for_io(io)
        var svc = _H2WsService[SimProactor](
            Pointer(to=ws_grp).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            PerMessageDeflateConfig(),
        )
        var upg = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var srv_grp = IoGroup.for_io(io)

        srv_grp.spawn(
            io,
            _TlsH2SrvArg[SimProactor](
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=upg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _tls_h2_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            # First dial negotiates ALPN h2, sees enable_connect_protocol=0,
            # closes H2 cleanly, and falls back to HTTP/1.1!
            var roots = RootCertStore.empty()
            _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
            var h1_alpn = List[String]()
            h1_alpn.append(String("http/1.1"))
            var h1_cli_cfg = TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=h1_alpn^,
                ),
            )
            var h1_connector = TlsConnector(h1_cli_cfg^)
            # Test H2_ONLY fails cleanly with HANDSHAKE_FAILED
            var h2_only = WsClient(
                WsClientConfig(
                    transport_mode=WsTransportMode.H2_ONLY,
                    tls_connector=Optional(connector.copy()),
                )
            )
            var h2_failed = False
            try:
                var bad_ws = h2_only.connect(
                    io, String("wss://127.0.0.1:", addr.port(), "/ws")
                )
                bad_ws^.abort(io)
            except err:
                assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
                h2_failed = True
            assert_true(h2_failed)

            # And H2_THEN_H1 over TLS 1.3 detects enable_connect_protocol=0 on h2
            # and falls back automatically to HTTP/1.1 101 Switching Protocols!
            var fb_cli = WsClient(
                WsClientConfig(
                    transport_mode=WsTransportMode.H2_THEN_H1,
                    tls_connector=Optional(connector.copy()),
                    h1_tls_connector=Optional(h1_connector^),
                )
            )
            var ws = fb_cli.connect(
                io, String("wss://127.0.0.1:", addr.port(), "/ws")
            )
            assert_false(ws.is_h2())
            assert_true(ws.is_tls())
            ws.send_text(io, "tls-h2-then-h1-fallback-ok")
            assert_equal(
                ws.recv(io).value().as_text(),
                "echo:tls-h2-then-h1-fallback-ok",
            )
            ws^.close(io)
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = srv_grp^.wait_all(io)
            _ = ws_grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = srv_grp^.wait_all(io)
        _ = ws_grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = upg^
        _ = dc^
        _ = acceptor^
        _ = connector^
        return True

    assert_true(sim_run(_entry, seed=44, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 4: WsHeartbeat Virtual-Clock DST over BOTH H1 UpgradedIo & H2 H2StreamIo
# ===-----------------------------------------------------------------------===#


def test_ws_heartbeat_virtual_clock_h1_and_h2_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # Part A: H1 keepalive (3 virtual pings -> app message) + silent peer timeout
        var srv = HttpServer(ServerConfig())
        var svc = _WsEchoService(PerMessageDeflateConfig())
        var silent_close_code: UInt16 = 0
        var upg = _WsH1UpgradeHandler(
            PerMessageDeflateConfig(),
            silent_close_code_out=Optional(
                Pointer(to=silent_close_code).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        grp.spawn(
            io,
            _PlainSrvArg[SimProactor](
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=upg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _plain_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = WsClient(
                WsClientConfig(transport_mode=WsTransportMode.H1_ONLY)
            )
            # A1: Healthy peer auto-pongs 3 pings at 10s virtual intervals
            var t0 = io.io_now_ns()
            var ws1 = cli.connect(
                io, String("ws://127.0.0.1:", addr.port(), "/hb")
            )
            var hb1 = WsHeartbeat.start(
                io,
                WsHeartbeatConfig(
                    ping_interval=Duration.secs(10),
                    pong_timeout=Duration.secs(4),
                ),
            )
            var msg1 = hb1.next_message(ws1, io).value().copy()
            var elapsed1 = io.io_now_ns() - t0
            assert_true(msg1.is_text())
            assert_equal(msg1.as_text(), "after-3-pings")
            assert_true(hb1.pings_sent() >= UInt64(3))
            assert_true(hb1.pongs_received() >= UInt64(3))
            assert_true(elapsed1 >= Duration.secs(30).as_ns())
            ws1^.close(io)

            # A2: Silent peer fails deterministically after ping_interval + pong_timeout (14s virtual!)
            var t1 = io.io_now_ns()
            var ws2 = cli.connect(
                io, String("ws://127.0.0.1:", addr.port(), "/silent")
            )
            var hb2 = WsHeartbeat.start(
                io,
                WsHeartbeatConfig(
                    ping_interval=Duration.secs(10),
                    pong_timeout=Duration.secs(4),
                ),
            )
            var timed_out = False
            try:
                _ = hb2.next_message(ws2, io)
            except err:
                assert_equal(err.code, WsErrorCode.TIMEOUT)
                timed_out = True
            var elapsed2 = io.io_now_ns() - t1
            assert_true(timed_out)
            assert_equal(hb2.pings_sent(), UInt64(1))
            assert_equal(hb2.pongs_received(), UInt64(0))
            assert_true(elapsed2 >= Duration.secs(14).as_ns())
            ws2^.close(io)
            # Yield briefly so server processes the 1001 Close frame
            io.sleep(Duration.ms(20))
            assert_equal(silent_close_code, WsCloseCode.GOING_AWAY)
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)

        # Part B: WsHeartbeat over RFC 8441 H2 H2StreamIo (verifies non-aborting H2 read timeouts!)
        var alpn_h2 = List[String]()
        alpn_h2.append(String("h2"))
        var acceptor, connector = _make_tls_acceptor_and_connector(
            alpn_h2, alpn_h2
        )
        var h2_cfg = H2SettingsConfig()
        h2_cfg.enable_connect_protocol = True
        var srv2 = HttpServer(ServerConfig(h2=h2_cfg))
        var ws_grp2 = IoGroup.for_io(io)
        var svc2 = _H2WsService[SimProactor](
            Pointer(to=ws_grp2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            PerMessageDeflateConfig(),
        )
        var upg2 = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc2 = DateCache()
        var listener2 = TcpListener.bind(io, SockAddr.localhost(0))
        var addr2 = listener2.local_addr()
        var stop_src2 = StopSource()
        var tok2 = stop_src2.token()
        var srv_grp2 = IoGroup.for_io(io)

        srv_grp2.spawn(
            io,
            _TlsH2SrvArg[SimProactor](
                Pointer(to=srv2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener2^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=upg2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc2).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok2,
            ),
            _tls_h2_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli2 = WsClient(
                WsClientConfig(
                    transport_mode=WsTransportMode.H2_ONLY,
                    tls_connector=Optional(connector.copy()),
                )
            )
            var t2 = io.io_now_ns()
            var ws_h2 = cli2.connect(
                io, String("wss://127.0.0.1:", addr2.port(), "/h2-hb")
            )
            assert_true(ws_h2.is_h2())
            var hb_h2 = WsHeartbeat.start(
                io,
                WsHeartbeatConfig(
                    ping_interval=Duration.secs(5),
                    pong_timeout=Duration.secs(2),
                ),
            )
            var mh2 = hb_h2.next_message(ws_h2, io).value().copy()
            var elapsed_h2 = io.io_now_ns() - t2
            assert_true(mh2.is_text())
            assert_equal(mh2.as_text(), "h2-hb-ok")
            assert_true(hb_h2.pings_sent() >= UInt64(2))
            assert_true(hb_h2.pongs_received() >= UInt64(2))
            assert_true(elapsed_h2 >= Duration.secs(10).as_ns())
            ws_h2^.close(io)
        except err:
            _ = stop_src2.request_stop(io.worker())
            _ = srv_grp2^.wait_all(io)
            _ = ws_grp2^.wait_all(io)
            raise err^

        _ = stop_src2.request_stop(io.worker())
        _ = srv_grp2^.wait_all(io)
        _ = ws_grp2^.wait_all(io)
        _ = tok^
        _ = tok2^
        _ = srv^
        _ = srv2^
        _ = svc^
        _ = svc2^
        _ = upg^
        _ = upg2^
        _ = dc^
        _ = dc2^
        _ = acceptor^
        _ = connector^
        return True

    assert_true(sim_run(_entry, seed=45, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 5: Live OS Runtime TLS 1.3 `h2` ALPN RFC 8441 WebSocket Round-Trip
# ===-----------------------------------------------------------------------===#


struct _LiveWsApp(RuntimeApp):
    comptime Result = Bool

    def __init__(out self):
        pass

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            var def_cfg = PerMessageDeflateConfig(
                enabled=True, min_compress_bytes=16
            )
            var alpn_h2 = List[String]()
            alpn_h2.append(String("h2"))
            var acceptor, connector = _make_tls_acceptor_and_connector(
                alpn_h2, alpn_h2
            )
            var h2_cfg = H2SettingsConfig()
            h2_cfg.enable_connect_protocol = True
            var srv = HttpServer(ServerConfig(h2=h2_cfg))
            var ws_grp = IoGroup.for_io(io)
            var svc = _H2WsService[P](
                Pointer(to=ws_grp).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                def_cfg,
            )
            var upg = _WsH1UpgradeHandler(def_cfg)
            var dc = DateCache()
            var listener = TcpListener.bind(io, SockAddr.localhost(0))
            var addr = listener.local_addr()
            var stop_src = StopSource()
            var tok = stop_src.token()
            var srv_grp = IoGroup.for_io(io)

            srv_grp.spawn(
                io,
                _TlsH2SrvArg[P](
                    Pointer(to=srv).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    listener^,
                    Pointer(to=acceptor).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=svc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=upg).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=dc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    tok,
                ),
                _tls_h2_srv_entry[P],
                usable_stack_bytes=256 * 1024,
            )

            try:
                var cli = WsClient(
                    WsClientConfig(
                        ws=WsConfig(permessage_deflate=def_cfg),
                        transport_mode=WsTransportMode.H2_ONLY,
                        tls_connector=Optional(connector.copy()),
                    )
                )
                var ws = cli.connect(
                    io, String("wss://127.0.0.1:", addr.port(), "/live")
                )
                assert_true(ws.is_h2())
                assert_true(ws.is_tls())
                assert_true(ws.is_deflate_enabled())
                ws.send_text(
                    io, "live-os-tls13-rfc8441-permessage-deflate-roundtrip"
                )
                assert_equal(
                    ws.recv(io).value().as_text(),
                    "echo:live-os-tls13-rfc8441-permessage-deflate-roundtrip",
                )
                ws^.close(io)
            except err:
                _ = stop_src.request_stop(io.worker())
                _ = srv_grp^.wait_all(io)
                _ = ws_grp^.wait_all(io)
                raise err^

            _ = stop_src.request_stop(io.worker())
            _ = srv_grp^.wait_all(io)
            _ = ws_grp^.wait_all(io)
            _ = tok^
            _ = srv^
            _ = svc^
            _ = upg^
            _ = dc^
            _ = acceptor^
            _ = connector^
            return True

        return rt.run_fiber(_entry)


def test_ws_live_os_tls13_h2_roundtrip() raises:
    var app = _LiveWsApp()
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))


# ===-----------------------------------------------------------------------===#
# Test 6: Verifier Guards — Owned H2 Drop, Bounded H2 Close, Close->Data,
#         Context Takeover + Wire RSV1, H2->H1 Single-Connector & Bad 101s
# ===-----------------------------------------------------------------------===#


struct _RawBad101SrvArg(Deinitable, Movable):
    var listener: TcpListener
    var mode: Int  # 0 = bad Accept, 1 = missing Upgrade token

    def __init__(out self, var listener: TcpListener, mode: Int):
        self.listener = listener^
        self.mode = mode

    def into_parts(deinit self) -> Tuple[TcpListener, Int]:
        return (self.listener^, self.mode)


def _raw_bad_101_server[I: Io](mut io: I, var arg: _RawBad101SrvArg) raises:
    var listener, mode = arg^.into_parts()
    try:
        var peer = listener.accept(io)
        var buf = Array[UInt8, 1024](fill=UInt8(0))
        _ = peer.read(io, Span(buf))
        var resp: String
        if mode == 0:
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n"
            )
        else:
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            )
        _ = peer.send_all(io, resp.as_bytes())
        peer^.close(io)
    except:
        pass
    listener^.close(io)


def test_ws_v02_verifier_guards_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # 1. Owned H2 WebSocket implicit drop (unsplit + both split-half orders)
        #    AND bounded H2 close() against /hang-close
        #    AND end-to-end RFC 7692 context takeover (no_context_takeover=False)
        var ct_cfg = PerMessageDeflateConfig(
            enabled=True,
            server_no_context_takeover=False,
            client_no_context_takeover=False,
            min_compress_bytes=16,
        )
        var alpn_h2 = List[String]()
        alpn_h2.append(String("h2"))
        var acceptor, connector = _make_tls_acceptor_and_connector(
            alpn_h2, alpn_h2
        )
        var h2_cfg = H2SettingsConfig()
        h2_cfg.enable_connect_protocol = True
        var srv = HttpServer(ServerConfig(h2=h2_cfg))
        var ws_grp = IoGroup.for_io(io)
        var svc = _H2WsService[SimProactor](
            Pointer(to=ws_grp).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            ct_cfg,
        )
        var upg = _WsH1UpgradeHandler(ct_cfg)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var srv_grp = IoGroup.for_io(io)

        srv_grp.spawn(
            io,
            _TlsH2SrvArg[SimProactor](
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=upg).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _tls_h2_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = WsClient(
                WsClientConfig(
                    ws=WsConfig(
                        close_timeout=Duration.ms(250),
                        permessage_deflate=ct_cfg,
                    ),
                    transport_mode=WsTransportMode.H2_ONLY,
                    tls_connector=Optional(connector.copy()),
                )
            )
            var url_echo = String("wss://127.0.0.1:", addr.port(), "/echo")

            # 1a. Drop unsplit owned H2 WebSocket WITHOUT close()/abort()
            var ws_drop = cli.connect(io, url_echo)
            assert_true(ws_drop.is_h2())
            ws_drop.send_text(io, "drop-me-without-close-1234567890")
            assert_equal(
                ws_drop.recv(io).value().as_text(),
                "echo:drop-me-without-close-1234567890",
            )
            _ = ws_drop^  # implicit __deinit__!

            # 1b. Split owned H2 WebSocket: close read half, drop write half
            var ws_sp1 = cli.connect(io, url_echo)
            var r1, w1 = ws_sp1^.into_split(io)
            w1.send_text(io, "split-drop-write-1234567890")
            assert_equal(
                r1.recv(io).value().as_text(),
                "echo:split-drop-write-1234567890",
            )
            r1^.close(io)
            _ = w1^  # implicit __deinit__!

            # 1c. Split owned H2 WebSocket: close write half, drop read half
            var ws_sp2 = cli.connect(io, url_echo)
            var r2, w2 = ws_sp2^.into_split(io)
            w2.send_text(io, "split-drop-read-1234567890")
            assert_equal(
                r2.recv(io).value().as_text(),
                "echo:split-drop-read-1234567890",
            )
            w2^.close(io)
            _ = r2^  # implicit __deinit__!

            # Let detached supervisors finish closing their TCP fds
            io.sleep(Duration.ms(30))

            # 1d. End-to-end RFC 7692 context takeover (no_context_takeover=False) over H2
            var ws_ct = cli.connect(io, url_echo)
            assert_true(ws_ct.is_deflate_enabled())
            assert_false(
                ws_ct.negotiated_deflate().value().client_no_context_takeover
            )
            assert_false(
                ws_ct.negotiated_deflate().value().server_no_context_takeover
            )
            var repeated = String()
            for _ in range(16):
                repeated += "context-takeover-dictionary-phrase-0123456789 "
            for _ in range(4):
                ws_ct.send_text(io, repeated)
                var rec_opt = ws_ct.recv(io)
                var rec = rec_opt.unsafe_take()
                assert_equal(rec.as_text(), String("echo:", repeated))

            # 1e. Reject data frames after Close sent (RFC 6455 §5.5.1)
            ws_ct.send(io, WsMessage.close(WsCloseCode.NORMAL, "done"))
            var data_after_close_err = False
            try:
                ws_ct.send_text(io, "forbidden-after-close")
            except err:
                assert_equal(err.code, WsErrorCode.CLOSED)
                data_after_close_err = True
            assert_true(data_after_close_err)
            ws_ct^.close(io)

            # Also verify WsWriteHalf rejects data frames after close_frame()
            var ws_wh_test = cli.connect(io, url_echo)
            var rh_c, wh_c = ws_wh_test^.into_split(io)
            wh_c.close_frame(io)
            var wh_after_close_err = False
            try:
                wh_c.send_text(io, "forbidden-split")
            except err:
                assert_equal(err.code, WsErrorCode.CLOSED)
                wh_after_close_err = True
            assert_true(wh_after_close_err)
            wh_c^.close(io)
            rh_c^.close(io)

            # 1f. Bounded H2 close() against unresponsive /hang-close peer
            var ws_hang = cli.connect(
                io, String("wss://127.0.0.1:", addr.port(), "/hang-close")
            )
            assert_equal(ws_hang.recv(io).value().as_text(), "ready-to-hang")
            var t_close0 = io.io_now_ns()
            ws_hang^.close(io)
            var close_elapsed = io.io_now_ns() - t_close0
            assert_true(close_elapsed >= Duration.ms(250).as_ns())
            assert_true(close_elapsed < Duration.secs(2).as_ns())
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = srv_grp^.wait_all(io)
            _ = ws_grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = srv_grp^.wait_all(io)
        _ = ws_grp^.wait_all(io)

        # 2. Wire RSV1=1 + live context-takeover compression shrinkage verification
        var rsv1_lens = List[Int]()
        var srv_rsv = HttpServer(ServerConfig())
        var svc_rsv = _WsEchoService(ct_cfg)
        var upg_rsv = _WsH1UpgradeHandler(
            ct_cfg,
            rsv1_wire_lens_out=Optional(
                Pointer(to=rsv1_lens).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
        )
        var dc_rsv = DateCache()
        var l_rsv = TcpListener.bind(io, SockAddr.localhost(0))
        var p_rsv = l_rsv.local_addr().port()
        var stop_rsv = StopSource()
        var tok_rsv = stop_rsv.token()
        var grp_rsv = IoGroup.for_io(io)
        grp_rsv.spawn(
            io,
            _PlainSrvArg[SimProactor](
                Pointer(to=srv_rsv).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_rsv^,
                Pointer(to=svc_rsv).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=upg_rsv).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=dc_rsv).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                tok_rsv,
            ),
            _plain_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )
        try:
            var cli_rsv = WsClient(
                WsClientConfig(
                    ws=WsConfig(permessage_deflate=ct_cfg),
                    transport_mode=WsTransportMode.H1_ONLY,
                )
            )
            var ws_r = cli_rsv.connect(
                io, String("ws://127.0.0.1:", p_rsv, "/raw-rsv1")
            )
            assert_true(ws_r.is_deflate_enabled())
            var msg_ct = String()
            for _ in range(12):
                msg_ct += "wire-rsv1-context-takeover-payload-abcdefghij "
            ws_r.send_text(io, msg_ct)
            assert_equal(
                ws_r.recv(io).value().as_text(), String("raw:", msg_ct)
            )
            ws_r.send_text(io, msg_ct)
            assert_equal(
                ws_r.recv(io).value().as_text(), String("raw:", msg_ct)
            )
            ws_r^.close(io)
            assert_equal(len(rsv1_lens), 2)
            # Both frames had RSV1=1 on wire AND 2nd compressed tighter via context takeover!
            assert_true(rsv1_lens[1] < rsv1_lens[0])
        except err:
            _ = stop_rsv.request_stop(io.worker())
            _ = grp_rsv^.wait_all(io)
            raise err^
        _ = stop_rsv.request_stop(io.worker())
        _ = grp_rsv^.wait_all(io)

        # 3. H2_THEN_H1 fallback with single h2-ALPN tls_connector and NO h1_tls_connector
        #    MUST fail cleanly with INVALID_CONFIG instead of speaking HTTP/1.1 inside h2!
        var no_ext_h2 = H2SettingsConfig()
        no_ext_h2.enable_connect_protocol = False
        var srv_fb = HttpServer(ServerConfig(h2=no_ext_h2))
        var ws_grp_fb = IoGroup.for_io(io)
        var svc_fb = _H2WsService[SimProactor](
            Pointer(to=ws_grp_fb).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            PerMessageDeflateConfig(),
        )
        var upg_fb = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc_fb = DateCache()
        var l_fb = TcpListener.bind(io, SockAddr.localhost(0))
        var p_fb = l_fb.local_addr().port()
        var stop_fb = StopSource()
        var tok_fb = stop_fb.token()
        var grp_fb = IoGroup.for_io(io)
        grp_fb.spawn(
            io,
            _TlsH2SrvArg[SimProactor](
                Pointer(to=srv_fb).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_fb^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc_fb).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=upg_fb).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=dc_fb).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                tok_fb,
            ),
            _tls_h2_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )
        try:
            var cli_bad_fb = WsClient(
                WsClientConfig(
                    transport_mode=WsTransportMode.H2_THEN_H1,
                    tls_connector=Optional(connector.copy()),
                    h1_tls_connector=None,
                )
            )
            var fb_rejected = False
            try:
                var _ws_bad = cli_bad_fb.connect(
                    io, String("wss://127.0.0.1:", p_fb, "/fb")
                )
                _ws_bad^.abort(io)
            except err:
                assert_equal(err.code, WsErrorCode.INVALID_CONFIG)
                fb_rejected = True
            assert_true(fb_rejected)
        except err:
            _ = stop_fb.request_stop(io.worker())
            _ = grp_fb^.wait_all(io)
            _ = ws_grp_fb^.wait_all(io)
            raise err^
        _ = stop_fb.request_stop(io.worker())
        _ = grp_fb^.wait_all(io)
        _ = ws_grp_fb^.wait_all(io)

        # 4. H1 client handshake negatives: bad Sec-WebSocket-Accept & missing Upgrade
        var cli_h1 = WsClient(
            WsClientConfig(transport_mode=WsTransportMode.H1_ONLY)
        )
        for bad_mode in range(2):
            var l_b = TcpListener.bind(io, SockAddr.localhost(0))
            var p_b = l_b.local_addr().port()
            var grp_b = IoGroup.for_io(io)
            grp_b.spawn(
                io,
                _RawBad101SrvArg(l_b^, bad_mode),
                _raw_bad_101_server[FiberIo[SimProactor]],
            )
            var hs_failed = False
            try:
                var _ws_b = cli_h1.connect(
                    io, String("ws://127.0.0.1:", p_b, "/bad")
                )
                _ws_b^.abort(io)
            except err:
                assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
                hs_failed = True
            assert_true(hs_failed)
            _ = grp_b^.wait_all(io)

        _ = tok^
        _ = tok_rsv^
        _ = tok_fb^
        _ = srv^
        _ = srv_rsv^
        _ = srv_fb^
        _ = svc^
        _ = svc_rsv^
        _ = svc_fb^
        _ = upg^
        _ = upg_rsv^
        _ = upg_fb^
        _ = dc^
        _ = dc_rsv^
        _ = dc_fb^
        _ = acceptor^
        _ = connector^
        return True

    assert_true(sim_run(_entry, seed=47, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# Test 7: Wave 2 Regressions (P1-17 Split Control Frames, P1-18 Linear Guards
#         & Close Drain > 32 Frames & H1 close_with, P1-21b 2xx & Dup Proto,
#         P1-22 WsClient Cached TlsConnector Reuse)
# ===-----------------------------------------------------------------------===#


struct _RawWsPeerArg(Deinitable, Movable):
    var listener: TcpListener
    var mode: Int
    var result_out: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var listener: TcpListener,
        mode: Int,
        result_out: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.listener = listener^
        self.mode = mode
        self.result_out = result_out

    def into_parts(
        deinit self,
    ) -> Tuple[TcpListener, Int, MutPointer[Int, MutUnsafeUntrackedOrigin]]:
        return (self.listener^, self.mode, self.result_out)


def _extract_ws_key_from_raw_req(req_bytes: Span[UInt8, _]) -> String:
    var s = String(from_utf8_lossy=req_bytes)
    var lines = s.split("\r\n")
    for i in range(len(lines)):
        var line = String(lines[i])
        if line.lower().startswith("sec-websocket-key:"):
            return String(line[byte=18:].strip())
    return String()


def _raw_ws_peer_server[I: Io](mut io: I, var arg: _RawWsPeerArg) raises:
    """Raw RFC 6455 server for testing split control frames, >32 drain, and dup protocol headers.

    mode 0: Send PING("sp-ping"), expect PONG("sp-ping"), send 2 data frames while client writes,
            then initiate CLOSE(1000) and expect CLOSE(1000) echo -> sets result_out = 100.
    mode 1: Send invalid masked server frame -> expect client to emit CLOSE(1002) -> sets result_out = 1002.
    mode 2: Queue 45 small text frames + CLOSE(1000) after client sends CLOSE -> sets result_out = 45.
    mode 3: Return 101 with duplicate Sec-WebSocket-Protocol headers -> sets result_out = 3.
    """
    var listener, mode, result_out = arg^.into_parts()
    try:
        var peer = listener.accept(io)
        var req_buf = Array[UInt8, 2048](fill=UInt8(0))
        var n_req = peer.read(io, Span(req_buf))
        var key = _extract_ws_key_from_raw_req(
            Span(req_buf).unsafe_subspan(offset=0, length=n_req)
        )
        var acc = compute_ws_accept(key.as_bytes())
        var resp: String
        if mode == 3:
            resp = String(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: "
                ),
                acc,
                (
                    "\r\n"
                    "Sec-WebSocket-Protocol: chat.v1\r\n"
                    "Sec-WebSocket-Protocol: echo\r\n\r\n"
                ),
            )
            _ = peer.send_all(io, resp.as_bytes())
            result_out[] = 3
            peer^.close(io)
        else:
            resp = String(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: "
                ),
                acc,
                "\r\n\r\n",
            )
            _ = peer.send_all(io, resp.as_bytes())

            var codec = WsFrameCodec(config=WsConfig(), is_server=True)
            var wire = BytesMut(capacity=1024)
            var rx = Array[UInt8, 1024](fill=UInt8(0))

            if mode == 0:
                # Send PING while split client reader is listening
                wire.clear()
                WsFrameCodec.encode_frame(
                    wire, True, WS_OPCODE_PING, "sp-ping".as_bytes(), None
                )
                _ = peer.send_all(io, wire.as_span())

                # Wait for client's PONG("sp-ping") and client's text message ("from-wh")
                var got_pong = False
                var got_text = False
                while not (got_pong and got_text):
                    var r = peer.read(io, Span(rx))
                    if r <= 0:
                        break
                    codec.feed(Span(rx).unsafe_subspan(offset=0, length=r))
                    while True:
                        var mo = codec.next_message()
                        if not mo:
                            break
                        var m = mo.unsafe_take()
                        if (
                            m.is_pong()
                            and String(from_utf8_lossy=m.data.as_span())
                            == "sp-ping"
                        ):
                            got_pong = True
                        elif m.is_text() and m.as_text() == "from-wh":
                            got_text = True

                # Server initiates CLOSE(1000) and expects client WsReadHalf to echo CLOSE(1000)
                wire.clear()
                WsFrameCodec.encode_message(
                    wire, WsMessage.close(WsCloseCode.NORMAL, "srv-close"), None
                )
                _ = peer.send_all(io, wire.as_span())

                var got_close_echo = False
                while not got_close_echo:
                    var r = peer.read(io, Span(rx))
                    if r <= 0:
                        break
                    codec.feed(Span(rx).unsafe_subspan(offset=0, length=r))
                    while True:
                        var mo = codec.next_message()
                        if not mo:
                            break
                        var m = mo.unsafe_take()
                        if m.is_close() and m.close_code == WsCloseCode.NORMAL:
                            got_close_echo = True
                            break
                if got_pong and got_text and got_close_echo:
                    result_out[] = 100
            elif mode == 1:
                # Send illegal MASKED server frame to client -> client WsReadHalf must emit CLOSE(1002)!
                var mk: Array[UInt8, 4] = [0x12, 0x34, 0x56, 0x78]
                wire.clear()
                WsFrameCodec.encode_frame(
                    wire,
                    True,
                    WS_OPCODE_TEXT,
                    "illegal".as_bytes(),
                    Optional(mk^),
                )
                _ = peer.send_all(io, wire.as_span())

                while True:
                    var r = peer.read(io, Span(rx))
                    if r <= 0:
                        break
                    codec.feed(Span(rx).unsafe_subspan(offset=0, length=r))
                    var mo = codec.next_message()
                    if mo:
                        var m = mo.unsafe_take()
                        if m.is_close():
                            result_out[] = Int(m.close_code)
                            break
            elif mode == 2:
                # Send 45 small queued frames + CLOSE(1000) before reading client's CLOSE
                for i in range(45):
                    wire.clear()
                    WsFrameCodec.encode_frame(
                        wire,
                        True,
                        WS_OPCODE_TEXT,
                        String("q", i).as_bytes(),
                        None,
                    )
                    _ = peer.send_all(io, wire.as_span())
                wire.clear()
                WsFrameCodec.encode_message(
                    wire, WsMessage.close(WsCloseCode.NORMAL, "after-45"), None
                )
                _ = peer.send_all(io, wire.as_span())
                # Wait for client's CLOSE(1000)
                while True:
                    var r = peer.read(io, Span(rx))
                    if r <= 0:
                        break
                    codec.feed(Span(rx).unsafe_subspan(offset=0, length=r))
                    var mo = codec.next_message()
                    if mo and mo.value().is_close():
                        result_out[] = 45
                        break

            peer^.close(io)
    except:
        pass
    listener^.close(io)


struct _SplitConcurrentPingWriterArg(Deinitable, Movable):
    var wh: WsWriteHalf

    def __init__(out self, var wh: WsWriteHalf):
        self.wh = wh^

    def into_wh(deinit self) -> WsWriteHalf:
        return self.wh^


def _split_concurrent_ping_writer[
    I: Io
](mut io: I, var arg: _SplitConcurrentPingWriterArg) raises:
    var wh = arg^.into_wh()
    with wh^.closing(io) as w:
        w.send_text(io, "from-wh")
        # Stay open briefly so WsReadHalf can echo peer's CLOSE(1000)
        io.sleep(Duration.ms(30))
        # After peer's CLOSE was echoed by WsReadHalf, data send MUST fail with CLOSED!
        var closed_err = False
        try:
            w.send_text(io, "must-fail-after-peer-close")
        except err:
            assert_equal(err.code, WsErrorCode.CLOSED)
            closed_err = True
        assert_true(closed_err)


def test_wave2_split_control_linear_guards_drain_2xx_and_tls_cache_dst() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # 1. P1-17: Split full-duplex auto_pong + peer CLOSE echo + data-after-close rejection
        var peer_res0: Int = 0
        var l0 = TcpListener.bind(io, SockAddr.localhost(0))
        var p0 = l0.local_addr().port()
        var grp0 = IoGroup.for_io(io)
        grp0.spawn(
            io,
            _RawWsPeerArg(
                l0^,
                0,
                Pointer(to=peer_res0).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _raw_ws_peer_server[FiberIo[SimProactor]],
        )
        var cli_h1 = WsClient(
            WsClientConfig(
                ws=WsConfig(auto_pong=True),
                transport_mode=WsTransportMode.H1_ONLY,
            )
        )
        var ws0 = cli_h1.connect(io, String("ws://127.0.0.1:", p0, "/split"))
        var rh0, wh0 = ws0^.into_split(io)
        var sub0 = IoGroup.for_io(io)
        sub0.spawn(
            io,
            _SplitConcurrentPingWriterArg(wh0^),
            _split_concurrent_ping_writer[FiberIo[SimProactor]],
            usable_stack_bytes=128 * 1024,
        )
        with rh0^.closing(io) as r0:
            var m_ping = r0.recv(io).value().copy()
            assert_true(m_ping.is_ping())
            assert_equal(
                String(from_utf8_lossy=m_ping.data.as_span()), "sp-ping"
            )
            var m_close = r0.recv(io).value().copy()
            assert_true(m_close.is_close())
            assert_equal(m_close.close_code, WsCloseCode.NORMAL)
        _ = sub0^.wait_all(io)
        _ = grp0^.wait_all(io)
        assert_equal(peer_res0, 100)

        # 2. P1-17: Split full-duplex protocol-error CLOSE(1002) emission on WsReadHalf.recv
        var peer_res1: Int = 0
        var l1 = TcpListener.bind(io, SockAddr.localhost(0))
        var p1 = l1.local_addr().port()
        var grp1 = IoGroup.for_io(io)
        grp1.spawn(
            io,
            _RawWsPeerArg(
                l1^,
                1,
                Pointer(to=peer_res1).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _raw_ws_peer_server[FiberIo[SimProactor]],
        )
        var ws1 = cli_h1.connect(io, String("ws://127.0.0.1:", p1, "/badframe"))
        var rh1, wh1 = ws1^.into_split(io)
        var proto_err = False
        try:
            _ = rh1.recv(io)
        except err:
            assert_equal(err.code, WsErrorCode.PROTOCOL_ERROR)
            assert_equal(err.close_code.value(), WsCloseCode.PROTOCOL_ERROR)
            proto_err = True
        assert_true(proto_err)
        rh1^.close(io)
        wh1^.close(io)
        _ = grp1^.wait_all(io)
        assert_equal(peer_res1, Int(WsCloseCode.PROTOCOL_ERROR))

        # 3. P1-18: WebSocket.close drains >32 queued frames (45 frames!) before peer CLOSE
        var peer_res2: Int = 0
        var l2 = TcpListener.bind(io, SockAddr.localhost(0))
        var p2 = l2.local_addr().port()
        var grp2 = IoGroup.for_io(io)
        grp2.spawn(
            io,
            _RawWsPeerArg(
                l2^,
                2,
                Pointer(to=peer_res2).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _raw_ws_peer_server[FiberIo[SimProactor]],
        )
        var ws2 = cli_h1.connect(io, String("ws://127.0.0.1:", p2, "/drain45"))
        # Use ClosingWebSocket linear guard (`with ws2^.closing(io) as h:`)!
        with ws2^.closing(io) as h2:
            assert_false(h2.is_h2())
        _ = grp2^.wait_all(io)
        assert_equal(peer_res2, 45)

        # 4. P1-18: H1 WsReadHalf/WsWriteHalf close_with honors stop_token & timeout
        var srv_s = HttpServer(ServerConfig())
        var svc_s = _WsEchoService(PerMessageDeflateConfig())
        var upg_s = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc_s = DateCache()
        var l_s = TcpListener.bind(io, SockAddr.localhost(0))
        var p_s = l_s.local_addr().port()
        var stop_s = StopSource()
        var tok_s = stop_s.token()
        var grp_s = IoGroup.for_io(io)
        grp_s.spawn(
            io,
            _PlainSrvArg[SimProactor](
                Pointer(to=srv_s).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_s^,
                Pointer(to=svc_s).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=upg_s).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=dc_s).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok_s,
            ),
            _plain_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )
        try:
            var ws_cw = cli_h1.connect(
                io, String("ws://127.0.0.1:", p_s, "/echo")
            )
            var rh_cw, wh_cw = ws_cw^.into_split(io)
            var already_stopped_src = StopSource()
            _ = already_stopped_src.request_stop(io.worker())
            var stopped_tok = already_stopped_src.token()
            wh_cw^.close_with(io, Optional(Duration.ms(50)), stopped_tok)
            rh_cw^.close_with(io, Optional(Duration.ms(0)), StopToken())

            # ClosingWebSocket explicit .close() and .abort()
            var ws_cl = cli_h1.connect(
                io, String("ws://127.0.0.1:", p_s, "/echo")
            )
            var g_cl = ws_cl^.closing(io)
            g_cl^.close(WsCloseCode.NORMAL, "explicit")

            var ws_ab = cli_h1.connect(
                io, String("ws://127.0.0.1:", p_s, "/echo")
            )
            var g_ab = ws_ab^.closing(io)
            g_ab^.abort()
        except err:
            _ = stop_s.request_stop(io.worker())
            _ = grp_s^.wait_all(io)
            raise Error(String(err))
        _ = stop_s.request_stop(io.worker())
        _ = grp_s^.wait_all(io)

        # 5. P1-21b: Duplicate Sec-WebSocket-Protocol headers rejected over H1 101
        var peer_res3: Int = 0
        var l3 = TcpListener.bind(io, SockAddr.localhost(0))
        var p3 = l3.local_addr().port()
        var grp3 = IoGroup.for_io(io)
        grp3.spawn(
            io,
            _RawWsPeerArg(
                l3^,
                3,
                Pointer(to=peer_res3).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
            ),
            _raw_ws_peer_server[FiberIo[SimProactor]],
        )
        var protos_dup = List[String]()
        protos_dup.append(String("chat.v1"))
        protos_dup.append(String("echo"))
        var cli_dup = WsClient(
            WsClientConfig(
                transport_mode=WsTransportMode.H1_ONLY,
                protocols=protos_dup^,
            )
        )
        var dup_rejected = False
        try:
            var _ws_dup = cli_dup.connect(
                io, String("ws://127.0.0.1:", p3, "/dup-proto")
            )
            _ws_dup^.abort(io)
        except err:
            assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
            dup_rejected = True
        assert_true(dup_rejected)
        _ = grp3^.wait_all(io)
        assert_equal(peer_res3, 3)

        # 6. P1-21b: WsClient._finish_h2_connect accepts any 2xx (201 Created, 204 No Content)
        var tx_201, _body_201 = BodyChannel.open(io, capacity=4)
        var h2_201 = H2StreamIo.from_server_parts(
            BodyStream.from_chunks(List[Bytes]()), tx_201^, None
        )
        var resp_201 = Response(
            status=StatusCode.CREATED,
            version=Version.HTTP_2_0,
            body=Body.empty(),
        )
        var ws_201 = cli_h1._finish_h2_connect(
            io, resp_201, Optional(h2_201^), StopToken()
        )
        assert_true(ws_201.is_h2())
        ws_201^.abort(io)

        var tx_204, _body_204 = BodyChannel.open(io, capacity=4)
        var h2_204 = H2StreamIo.from_server_parts(
            BodyStream.from_chunks(List[Bytes]()), tx_204^, None
        )
        var resp_204 = Response(
            status=StatusCode.NO_CONTENT,
            version=Version.HTTP_2_0,
            body=Body.empty(),
        )
        var ws_204 = cli_h1._finish_h2_connect(
            io, resp_204, Optional(h2_204^), StopToken()
        )
        assert_true(ws_204.is_h2())
        ws_204^.abort(io)

        # 7. P1-22: WsClient caches shard-local TlsConnector + SessionCache across connects
        var alpn_h2 = List[String]()
        alpn_h2.append(String("h2"))
        var acceptor, connector = _make_tls_acceptor_and_connector(
            alpn_h2, alpn_h2
        )
        var h2_cfg = H2SettingsConfig()
        h2_cfg.enable_connect_protocol = True
        var srv_tls = HttpServer(ServerConfig(h2=h2_cfg))
        var ws_grp_tls = IoGroup.for_io(io)
        var svc_tls = _H2WsService[SimProactor](
            Pointer(to=ws_grp_tls).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            PerMessageDeflateConfig(),
        )
        var upg_tls = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc_tls = DateCache()
        var l_tls = TcpListener.bind(io, SockAddr.localhost(0))
        var p_tls = l_tls.local_addr().port()
        var stop_tls = StopSource()
        var tok_tls = stop_tls.token()
        var grp_tls = IoGroup.for_io(io)
        grp_tls.spawn(
            io,
            _TlsH2SrvArg[SimProactor](
                Pointer(to=srv_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                l_tls^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=upg_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=dc_tls).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                tok_tls,
            ),
            _tls_h2_srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )
        try:
            var cli_tls = WsClient(
                WsClientConfig(
                    transport_mode=WsTransportMode.H2_ONLY,
                    tls_connector=Optional(connector.copy()),
                )
            )
            assert_false(cli_tls.has_cached_tls())
            assert_equal(cli_tls.tls_connector_builds(), UInt64(0))

            var url_tls = String("wss://127.0.0.1:", p_tls, "/cache-test")
            for iter in range(3):
                var ws_c = cli_tls.connect(io, url_tls)
                ws_c.send_text(io, String("cached-", iter))
                assert_equal(
                    ws_c.recv(io).value().as_text(),
                    String("echo:cached-", iter),
                )
                ws_c^.close(io)

            # Connector MUST be built ONCE and reused across all 3 connects!
            assert_true(cli_tls.has_cached_tls())
            assert_equal(cli_tls.tls_connector_builds(), UInt64(1))
            assert_true(cli_tls.tls_session_cache_len() >= 1)

            # Copying WsClient MUST isolate the shard-local cache!
            var cli_copy = cli_tls.copy()
            assert_false(cli_copy.has_cached_tls())
            assert_equal(cli_copy.tls_connector_builds(), UInt64(0))
        except err:
            _ = stop_tls.request_stop(io.worker())
            _ = grp_tls^.wait_all(io)
            _ = ws_grp_tls^.wait_all(io)
            raise err^
        _ = stop_tls.request_stop(io.worker())
        _ = grp_tls^.wait_all(io)
        _ = ws_grp_tls^.wait_all(io)

        _ = tok_s^
        _ = tok_tls^
        _ = srv_s^
        _ = svc_s^
        _ = upg_s^
        _ = dc_s^
        _ = srv_tls^
        _ = svc_tls^
        _ = upg_tls^
        _ = dc_tls^
        _ = acceptor^
        _ = connector^
        return True

    assert_true(sim_run(_entry, seed=48, strict_fds=True).into_value())


struct _StallThenServeWsArg(Deinitable, Movable):
    var listener: TcpListener
    var acceptor: MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin]
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var svc: MutPointer[_WsEchoService, MutUnsafeUntrackedOrigin]
    var upg: MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var stall_count: Int
    var stop_token: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        acceptor: MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin],
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        svc: MutPointer[_WsEchoService, MutUnsafeUntrackedOrigin],
        upg: MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        stall_count: Int,
        stop_token: StopToken,
    ):
        self.listener = listener^
        self.acceptor = acceptor
        self.srv = srv
        self.svc = svc
        self.upg = upg
        self.dc = dc
        self.stall_count = stall_count
        self.stop_token = stop_token.copy()

    def into_parts(
        deinit self,
    ) -> Tuple[
        TcpListener,
        MutPointer[TlsAcceptor, MutUnsafeUntrackedOrigin],
        MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        MutPointer[_WsEchoService, MutUnsafeUntrackedOrigin],
        MutPointer[_WsH1UpgradeHandler, MutUnsafeUntrackedOrigin],
        MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        Int,
        StopToken,
    ]:
        return (
            self.listener^,
            self.acceptor,
            self.srv,
            self.svc,
            self.upg,
            self.dc,
            self.stall_count,
            self.stop_token^,
        )


def _stall_then_serve_ws_entry(
    mut io: FiberIo[SimProactor], var arg: _StallThenServeWsArg
) raises:
    """Accepts `stall_count` connections and silently holds them (simulating a blackhole),
    then serves a real TLS + WebSocket connection on the next accepted socket.
    """
    var listener, acceptor, srv, svc, upg, dc, stall_count, stop_token = (
        arg^.into_parts()
    )
    var stalled = List[TcpStream]()
    try:
        for _ in range(stall_count):
            var s = listener.accept_stoppable(io, stop_token)
            stalled.append(s^)
        if not stop_token.stop_requested():
            var good = listener.accept_stoppable(io, stop_token)
            var tls = acceptor[].accept(io, good^, stop_token=stop_token)
            srv[].serve_connection(
                io,
                MaybeTlsStream[TcpStream].tls(tls^),
                svc[],
                dc[],
                upg[].copy(),
                stop_token=stop_token,
            )
    except:
        pass
    while len(stalled) > 0:
        var s = stalled.pop()
        s^.close(io)
    listener^.close(io)


def test_ws_client_per_addr_connect_timeout_budget_dst() raises:
    """P2-11b: Verifies `WsClient` splits `connect_timeout` across `addrs` instead of
    letting an unresponsive `addrs[0]` consume 100% of the budget, while still
    enforcing the total deadline when all addresses stall.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var alpn_h1 = List[String]()
        alpn_h1.append(String("http/1.1"))
        var acceptor, connector = _make_tls_acceptor_and_connector(
            alpn_h1, alpn_h1
        )
        var multi_ips: List[String] = ["127.0.0.1", "127.0.0.2"]
        io.proactor_ptr()[].add_dns_record("example.com", multi_ips)

        # Case A: addrs[0] blackholes TLS handshake, addrs[1] serves WS echo.
        # With connect_timeout=200ms across 2 addrs, addrs[0] times out at ~100ms
        # and addrs[1] succeeds well before the 200ms total deadline!
        var srv_a = HttpServer(ServerConfig())
        var svc_a = _WsEchoService(PerMessageDeflateConfig())
        var upg_a = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc_a = DateCache()
        var l_a = TcpListener.bind(io, SockAddr.localhost(0))
        var p_a = l_a.local_addr().port()
        var stop_a = StopSource()
        var tok_a = stop_a.token()
        var grp_a = IoGroup.for_io(io)
        grp_a.spawn(
            io,
            _StallThenServeWsArg(
                l_a^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=srv_a).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc_a).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=upg_a).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=dc_a).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                1,
                tok_a,
            ),
            _stall_then_serve_ws_entry,
            usable_stack_bytes=256 * 1024,
        )
        try:
            var cli_a = WsClient(
                WsClientConfig(
                    connect_timeout=Duration.ms(200),
                    handshake_timeout=Duration.secs(2),
                    transport_mode=WsTransportMode.H1_ONLY,
                    tls_connector=Optional(connector.copy()),
                )
            )
            var t0 = io.io_now_ns()
            var ws_a = cli_a.connect(
                io, String("wss://example.com:", p_a, "/echo")
            )
            var elapsed_a = io.io_now_ns() - t0
            assert_true(
                elapsed_a >= Duration.ms(90).as_ns(),
                "expected addrs[0] to stall for its ~100ms per-addr slice",
            )
            assert_true(
                elapsed_a < Duration.ms(190).as_ns(),
                "addrs[0] must not burn 100% of 200ms connect_timeout",
            )
            ws_a.send_text(io, "budget-ok")
            var reply = ws_a.recv(io).value().copy()
            assert_equal(reply.as_text_slice(), "echo:budget-ok")
            ws_a^.close(io)
        except err:
            _ = stop_a.request_stop(io.worker())
            _ = grp_a^.wait_all(io)
            raise err^
        _ = stop_a.request_stop(io.worker())
        _ = grp_a^.wait_all(io)

        # Case B: BOTH addrs[0] and addrs[1] blackhole -> total 200ms deadline enforced!
        var srv_b = HttpServer(ServerConfig())
        var svc_b = _WsEchoService(PerMessageDeflateConfig())
        var upg_b = _WsH1UpgradeHandler(PerMessageDeflateConfig())
        var dc_b = DateCache()
        var l_b = TcpListener.bind(io, SockAddr.localhost(0))
        var p_b = l_b.local_addr().port()
        var stop_b = StopSource()
        var tok_b = stop_b.token()
        var grp_b = IoGroup.for_io(io)
        grp_b.spawn(
            io,
            _StallThenServeWsArg(
                l_b^,
                Pointer(to=acceptor).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=srv_b).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=svc_b).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=upg_b).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ](),
                Pointer(to=dc_b).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                2,
                tok_b,
            ),
            _stall_then_serve_ws_entry,
            usable_stack_bytes=256 * 1024,
        )
        var cli_b = WsClient(
            WsClientConfig(
                connect_timeout=Duration.ms(200),
                handshake_timeout=Duration.secs(2),
                transport_mode=WsTransportMode.H1_ONLY,
                tls_connector=Optional(connector.copy()),
            )
        )
        var t1 = io.io_now_ns()
        var all_timed_out = False
        try:
            var _ws_b = cli_b.connect(
                io, String("wss://example.com:", p_b, "/echo")
            )
            _ws_b^.abort(io)
        except err:
            assert_equal(err.code, WsErrorCode.TIMEOUT)
            all_timed_out = True
        var elapsed_b = io.io_now_ns() - t1
        _ = stop_b.request_stop(io.worker())
        _ = grp_b^.wait_all(io)
        assert_true(all_timed_out)
        assert_true(elapsed_b >= Duration.ms(190).as_ns())
        assert_true(elapsed_b <= Duration.ms(260).as_ns())

        _ = tok_a^
        _ = tok_b^
        _ = srv_a^
        _ = svc_a^
        _ = upg_a^
        _ = dc_a^
        _ = srv_b^
        _ = svc_b^
        _ = upg_b^
        _ = dc_b^
        _ = acceptor^
        _ = connector^
        return True

    assert_true(sim_run(_entry, seed=49, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
