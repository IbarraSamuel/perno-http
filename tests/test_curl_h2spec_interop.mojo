"""Live external interoperability suite against `curl` and `h2spec` (RFC 9112/9113).

Launches live `HttpServer` instances on ephemeral ports (plaintext + TLS 1.3 ALPN)
and verifies:
  1. `curl --http1.1` (keep-alive reuse `num_connects=1`, chunked streaming,
     compressed header passthrough `Content-Encoding`/`Accept-Encoding`/`Vary`/`ETag`,
     status codes, and TLS 1.3 ALPN `http/1.1`)
  2. `curl --http2-prior-knowledge` (plaintext `h2c` GET/POST/streaming/passthrough)
  3. `curl --http2` over TLS 1.3 ALPN `h2` (`--cacert` + `--resolve`)
  4. `h2spec` strict RFC 9113 conformance suite across all applicable sections
     (excluding deprecated Server Push `http2/8.2` and RFC 7540 Priority)
"""

from std.atomic import Atomic, Ordering
from std.collections import List
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.os import getenv, mkdir, remove, rmdir
from std.os.path import exists
from std.subprocess import run
from std.sys import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_true
from std.time import sleep

from perno import (
    FiberIo,
    Runtime,
    RuntimeConfig,
    SockAddr,
    StopToken,
    TcpStream,
)
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import (
    EpollProactor,
    Io,
    KqueueProactor,
    Proactor,
    Send,
    WaitNode,
    WorkerHandle,
)
from perno.sys.thread import Thread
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
    ClientConnection,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpErrorCode,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    SharedMakeService,
    StatusCode,
    Uri,
)
from perno_http._compat import forget_deinit
from perno_http.spi import H2ExtendedConnectProtocol, H2StreamIo
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


comptime _INTEROP_DIR: StaticString = "/tmp/perno_http_curl_h2spec_interop"


def _setup_certs() raises:
    if not exists(String(_INTEROP_DIR)):
        mkdir(String(_INTEROP_DIR))
    with open(String(_INTEROP_DIR, "/ca.pem"), "w") as f:
        f.write(String(CA_CERT_PEM))


def _cleanup_certs():
    var ca_path = String(_INTEROP_DIR, "/ca.pem")
    if exists(ca_path):
        try:
            remove(ca_path)
        except:
            pass
    if exists(String(_INTEROP_DIR)):
        try:
            rmdir(String(_INTEROP_DIR))
        except:
            pass


def _find_h2spec() raises -> String:
    var out = run("command -v h2spec 2>/dev/null || true").strip()
    if out.byte_length() > 0:
        return String(out)
    var home = getenv("HOME", "")
    if home.byte_length() > 0:
        var go_bin = String(home, "/go/bin/h2spec")
        if exists(go_bin):
            return go_bin
    raise Error(
        "h2spec binary not found in PATH or $HOME/go/bin/h2spec; install via"
        " `pixi run -e bench go install"
        " github.com/summerwind/h2spec/cmd/h2spec@latest`"
    )


def _assert_curl_http2() raises:
    var ver = run("curl --version")
    assert_true(
        "HTTP2" in ver,
        String(t"expected curl with HTTP2 support, got:\n{ver}"),
    )


# ===-----------------------------------------------------------------------===#
# Interop Test Service & Live Multi-Thread Server Runner
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _InteropService(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        var path = String(from_utf8_lossy=req.uri.path().as_span())

        if path == "/stream-chunked":
            var b = req.take_body()
            _ = b^.collect(io)
            _ = req^
            var tr = HeaderMap()
            tr.append("x-interop-trailer", "done")
            var chunks = List[Bytes]()
            chunks.append(Bytes.from_static("chunk-one-"))
            chunks.append(Bytes.from_static("chunk-two"))
            var bs = BodyStream.from_chunks(chunks^, Optional(tr^))
            return Response(status=StatusCode.OK, body=Body.stream(bs^))

        if path == "/passthrough":
            var ce = String("none")
            if case .some(v) = req.headers.get_span(HeaderId.CONTENT_ENCODING):
                ce = String(from_utf8_lossy=v)
            var ae = String("none")
            if case .some(v) = req.headers.get_span(HeaderId.ACCEPT_ENCODING):
                ae = String(from_utf8_lossy=v)
            var b = req.take_body()
            var body_bytes = b^.collect(io)
            _ = req^
            var msg = String(
                "ce=",
                ce,
                ",ae=",
                ae,
                ",len=",
                len(body_bytes),
            )
            var resp = Response(
                status=StatusCode.OK,
                body=Body.full(Bytes.copy_from(msg.as_bytes())),
            )
            resp.headers.append("content-encoding", "identity")
            resp.headers.append("vary", "Accept-Encoding")
            resp.headers.append("etag", '"interop-etag"')
            return resp^

        if path == "/created":
            var b = req.take_body()
            var body_bytes = b^.collect(io)
            _ = req^
            var resp = Response(
                status=StatusCode.CREATED,
                body=Body.full(body_bytes^),
            )
            resp.headers.append("x-custom-hdr", "perno-http")
            return resp^

        if path == "/not-found":
            _ = req^
            return Response(
                status=StatusCode.NOT_FOUND,
                body=Body.from_static("missing"),
            )

        var b = req.take_body()
        var body_bytes = b^.collect(io)
        var ver = String(req.version)
        var m = String(req.method)
        var alpn = String("none")
        if case .some(ref ci) = req.connection_info:
            if case .some(ref a) = ci.alpn():
                alpn = a
        _ = req^
        if len(body_bytes) > 0:
            return Response(
                status=StatusCode.OK,
                body=Body.full(body_bytes^),
            )
        var out = String("ok:", m, ":", path, ":", ver, ":", alpn)
        return Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(out.as_bytes())),
        )


struct _InteropServerCtx[P: Proactor](not Movable):
    var use_tls: Bool
    var enable_h1: Bool
    var rt_ptr: Optional[MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin]]
    var bound_addr: SockAddr
    var ready: Atomic[UInt8]
    var failed: Atomic[UInt8]

    def __init__(out self, use_tls: Bool, enable_h1: Bool = True):
        self.use_tls = use_tls
        self.enable_h1 = enable_h1
        self.rt_ptr = None
        self.bound_addr = SockAddr()
        self.ready = Atomic[UInt8](0)
        self.failed = Atomic[UInt8](0)


def _interop_server_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var ctx = arg_opaque.unsafe_bitcast[_InteropServerCtx[P]]()
    try:
        var scfg = ServerConfig()
        scfg.enable_h1 = ctx[].enable_h1
        if ctx[].use_tls:
            var alpn = List[String]()
            alpn.append(String("h2"))
            alpn.append(String("http/1.1"))
            var acc = TlsAcceptor(
                TlsServerConfig(
                    CertKeyPair.from_pem_bytes(
                        server_chain_pem().as_bytes(),
                        SERVER_KEY_PEM.as_bytes(),
                    ),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                )
            )
            scfg.tls_acceptor = Optional(acc^)

        with Runtime[P](
            RuntimeConfig(num_p_shards=1, enable_heartbeat=False)
        ) as rt:
            ctx[].rt_ptr = Optional(
                Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            var make = SharedMakeService(_InteropService())
            var srv = HttpServer(scfg^)
            srv.serve_all_shards(
                rt[],
                SockAddr.loopback(0),
                make,
                on_bound=Optional(
                    Pointer(to=ctx[].bound_addr).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
                ready_flag=Optional(
                    Pointer(to=ctx[].ready).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
            )
            ctx[].rt_ptr = None
    except:
        ctx[].failed.store[ordering=Ordering.release](UInt8(1))
        ctx[].ready.store[ordering=Ordering.release](UInt8(2))
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _wait_ready[
    P: Proactor
](
    ctx: MutPointer[_InteropServerCtx[P], MutUnsafeUntrackedOrigin]
) raises -> UInt16:
    for _ in range(500):
        var st = ctx[].ready.load[ordering=Ordering.acquire]()
        if st == 1:
            return ctx[].bound_addr.port()
        if st == 2:
            raise Error("interop server failed during startup")
        sleep(0.01)
    raise Error("timed out waiting for interop server to bind")


def _stop_server[
    P: Proactor
](
    ctx: MutPointer[_InteropServerCtx[P], MutUnsafeUntrackedOrigin],
    var thr: Thread,
) raises:
    if case .some(rtp) = ctx[].rt_ptr:
        rtp[].request_stop()
    var rc = thr.join()
    assert_equal(rc, Int32(0))
    assert_equal(ctx[].failed.load[ordering=Ordering.acquire](), UInt8(0))


def _stop_server_quiet[
    P: Proactor
](
    ctx: MutPointer[_InteropServerCtx[P], MutUnsafeUntrackedOrigin],
    var thr: Thread,
):
    if case .some(rtp) = ctx[].rt_ptr:
        rtp[].request_stop()
    _ = thr.join()


def _run_checked_cmd(cmd: String) raises -> String:
    var marker = "__INTEROP_CMD_EXIT__:"
    var out = run(String(t"{cmd} 2>&1; echo \"{marker}$?\""))
    var parts = out.split(marker)
    assert_true(
        len(parts) >= 2,
        String(t"missing exit marker for cmd:\n{cmd}\noutput:\n{out}"),
    )
    var code = String(parts[len(parts) - 1]).strip()
    assert_equal(
        code,
        "0",
        String(
            t"command failed (exit={code}):\n  cmd: {cmd}\n  output:\n{out}"
        ),
    )
    return out


# ===-----------------------------------------------------------------------===#
# Live `curl` Interop Tests (Plain + TLS 1.3 ALPN)
# ===-----------------------------------------------------------------------===#


def test_curl_http11_h2c_and_tls13_alpn_interop() raises:
    _assert_curl_http2()
    _setup_certs()
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor

    try:
        # 1. Plaintext server (H1.1 + h2c prior knowledge)
        var plain_ctx = _InteropServerCtx[P](use_tls=False)
        var plain_ptr = Pointer(to=plain_ctx).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var plain_thr = Thread.spawn(
            _interop_server_worker[P],
            plain_ptr.unsafe_bitcast[NoneType](),
        )
        try:
            var pport = _wait_ready(plain_ptr)

            # 1a. curl --http1.1 keep-alive reuse across 2 requests (num_connects=1)
            var c_h1_ka = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -w '|conns=%{{num_connects}}|"
                    t"ver=%{{http_version}}|code=%{{http_code}}' "
                    t"http://127.0.0.1:{pport}/a http://127.0.0.1:{pport}/b"
                )
            )
            assert_true("ok:GET:/a:HTTP/1.1:none" in c_h1_ka, c_h1_ka)
            assert_true("ok:GET:/b:HTTP/1.1:none" in c_h1_ka, c_h1_ka)
            assert_true("conns=1|ver=1.1|code=200" in c_h1_ka, c_h1_ka)

            # 1b. curl --http1.1 chunked streaming response
            var c_h1_chunk = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -i"
                    t" http://127.0.0.1:{pport}/stream-chunked"
                )
            )
            assert_true("200 OK" in c_h1_chunk, c_h1_chunk)
            assert_true("chunk-one-chunk-two" in c_h1_chunk, c_h1_chunk)

            # 1c. curl --http1.1 compressed passthrough + custom headers & status codes
            var c_h1_pass = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -i -X POST"
                    t" -H 'Content-Encoding: gzip'"
                    t" -H 'Accept-Encoding: gzip, br'"
                    t" --data 'raw-payload'"
                    t" http://127.0.0.1:{pport}/passthrough"
                )
            )
            assert_true("ce=gzip,ae=gzip, br,len=11" in c_h1_pass, c_h1_pass)
            assert_true("content-encoding: identity" in c_h1_pass, c_h1_pass)
            assert_true("vary: Accept-Encoding" in c_h1_pass, c_h1_pass)
            assert_true('etag: "interop-etag"' in c_h1_pass, c_h1_pass)

            var c_h1_status = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -i -X POST --data 'created-body'"
                    t" http://127.0.0.1:{pport}/created"
                )
            )
            assert_true("201 Created" in c_h1_status, c_h1_status)
            assert_true("x-custom-hdr: perno-http" in c_h1_status, c_h1_status)
            assert_true("created-body" in c_h1_status, c_h1_status)

            var c_h1_404 = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -w '|code=%{{http_code}}'"
                    t" http://127.0.0.1:{pport}/not-found"
                )
            )
            assert_true("missing|code=404" in c_h1_404, c_h1_404)

            # 1d. curl --http2-prior-knowledge (plain h2c)
            var c_h2c = _run_checked_cmd(
                String(
                    t"curl --http2-prior-knowledge -sS -w"
                    t" '|conns=%{{num_connects}}|ver=%{{http_version}}|"
                    t"code=%{{http_code}}' "
                    t"http://127.0.0.1:{pport}/h2a http://127.0.0.1:{pport}/h2b"
                )
            )
            assert_true("ok:GET:/h2a:HTTP/2.0:none" in c_h2c, c_h2c)
            assert_true("ok:GET:/h2b:HTTP/2.0:none" in c_h2c, c_h2c)
            assert_true("conns=1|ver=2|code=200" in c_h2c, c_h2c)

            var c_h2c_stream = _run_checked_cmd(
                String(
                    t"curl --http2-prior-knowledge -sS -X POST"
                    t" -H 'Content-Encoding: br' -H 'Accept-Encoding: br'"
                    t" --data 'h2c-raw'"
                    t" http://127.0.0.1:{pport}/passthrough"
                )
            )
            assert_true("ce=br,ae=br,len=7" in c_h2c_stream, c_h2c_stream)
        finally:
            _stop_server_quiet(plain_ptr, plain_thr^)
        assert_equal(
            plain_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0)
        )

        # 2. TLS 1.3 ALPN server (`h2` + `http/1.1`)
        var tls_ctx = _InteropServerCtx[P](use_tls=True)
        var tls_ptr = Pointer(to=tls_ctx).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var tls_thr = Thread.spawn(
            _interop_server_worker[P],
            tls_ptr.unsafe_bitcast[NoneType](),
        )
        try:
            var tport = _wait_ready(tls_ptr)
            var ca_path = String(_INTEROP_DIR, "/ca.pem")

            # 2a. curl --http2 over TLS 1.3 ALPN h2
            var c_tls_h2 = _run_checked_cmd(
                String(
                    t"curl --http2 -v --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -w"
                    t" '|conns=%{{num_connects}}|ver=%{{http_version}}|"
                    t"verify=%{{ssl_verify_result}}|code=%{{http_code}}'"
                    t" https://localhost:{tport}/tlsh2a"
                    t" https://localhost:{tport}/tlsh2b"
                )
            )
            assert_true("ok:GET:/tlsh2a:HTTP/2.0:h2" in c_tls_h2, c_tls_h2)
            assert_true("ok:GET:/tlsh2b:HTTP/2.0:h2" in c_tls_h2, c_tls_h2)
            assert_true("conns=1|ver=2|verify=0|code=200" in c_tls_h2, c_tls_h2)

            # 2b. curl --http1.1 over TLS 1.3 ALPN http/1.1
            var c_tls_h1 = _run_checked_cmd(
                String(
                    t"curl --http1.1 -v --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -w"
                    t" '|ver=%{{http_version}}|verify=%{{ssl_verify_result}}|"
                    t"code=%{{http_code}}'"
                    t" https://localhost:{tport}/tlsh1"
                )
            )
            assert_true("ok:GET:/tlsh1:HTTP/1.1:http/1.1" in c_tls_h1, c_tls_h1)
            assert_true("ver=1.1|verify=0|code=200" in c_tls_h1, c_tls_h1)
        finally:
            _stop_server_quiet(tls_ptr, tls_thr^)
        assert_equal(tls_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0))
    finally:
        _cleanup_certs()


# ===-----------------------------------------------------------------------===#
# Live `h2spec` RFC 9113 Conformance Suite (Plain h2c + TLS 1.3 ALPN h2)
# ===-----------------------------------------------------------------------===#


def _h2spec_sections() -> String:
    # All applicable RFC 9113 + HPACK sections, excluding deprecated
    # Server Push (`http2/8.2`) and RFC 7540 Priority (`http2/5.3`, `http2/6.3`,
    # `generic/2/1`, `generic/2/3`, `generic/2/5`, `generic/3.3`).
    return String(
        "generic/1 "
        "generic/2/2 generic/2/4 "
        "generic/3.1 generic/3.2 generic/3.4 generic/3.5 "
        "generic/3.7 generic/3.8 generic/3.9 generic/3.10 "
        "generic/4 generic/5 "
        "http2/3 http2/4 "
        "http2/5.1 http2/5.4 http2/5.5 "
        "http2/6.1 http2/6.2 http2/6.4 http2/6.5 "
        "http2/6.7 http2/6.8 http2/6.9 http2/6.10 "
        "http2/7 http2/8.1 "
        "hpack"
    )


def test_h2spec_rfc9113_conformance_plain_and_tls() raises:
    var h2spec_bin = _find_h2spec()
    var sections = _h2spec_sections()
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor

    # 1. Plaintext h2c (pure h2c prior-knowledge so invalid preface tests RFC 9113 §3.5)
    var plain_ctx = _InteropServerCtx[P](use_tls=False, enable_h1=False)
    var plain_ptr = Pointer(to=plain_ctx).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var plain_thr = Thread.spawn(
        _interop_server_worker[P],
        plain_ptr.unsafe_bitcast[NoneType](),
    )
    try:
        var pport = _wait_ready(plain_ptr)
        var out_plain = _run_checked_cmd(
            String(t"{h2spec_bin} -h 127.0.0.1 -p {pport} -S {sections}")
        )
        assert_true(", 0 failed" in out_plain, out_plain)
    finally:
        _stop_server_quiet(plain_ptr, plain_thr^)
    assert_equal(plain_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0))

    # 2. TLS 1.3 ALPN h2
    var tls_ctx = _InteropServerCtx[P](use_tls=True)
    var tls_ptr = Pointer(to=tls_ctx).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var tls_thr = Thread.spawn(
        _interop_server_worker[P],
        tls_ptr.unsafe_bitcast[NoneType](),
    )
    try:
        var tport = _wait_ready(tls_ptr)
        var out_tls = _run_checked_cmd(
            String(t"{h2spec_bin} -h 127.0.0.1 -p {tport} -t -k -S {sections}")
        )
        assert_true(", 0 failed" in out_tls, out_tls)
    finally:
        _stop_server_quiet(tls_ptr, tls_thr^)
    assert_equal(tls_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0))


# ===-----------------------------------------------------------------------===#
# Live RFC 8441 Extended CONNECT Interop (Plain h2c + TLS 1.3 ALPN h2)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ExtConnectServerCtx[P: Proactor](not Movable):
    var use_tls: Bool
    var rt_ptr: Optional[MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin]]
    var bound_addr: SockAddr
    var ready: Atomic[UInt8]
    var failed: Atomic[UInt8]

    def __init__(out self, use_tls: Bool):
        self.use_tls = use_tls
        self.rt_ptr = None
        self.bound_addr = SockAddr()
        self.ready = Atomic[UInt8](0)
        self.failed = Atomic[UInt8](0)


struct _ExtConnectEchoBox(Deinitable, not Movable):
    var wait_node: WaitNode
    var sio: Optional[H2StreamIo]
    var proto_hdr: Bytes

    def __init__(out self, var sio: H2StreamIo, var proto_hdr: Bytes):
        self.wait_node = WaitNode()
        self.sio = Optional(sio^)
        self.proto_hdr = proto_hdr^

    @staticmethod
    def allocate(
        var sio: H2StreamIo, var proto_hdr: Bytes
    ) -> MutPointer[Self, MutUnsafeUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()
        var s_ptr = Pointer(to=sio).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var p_ptr = Pointer(to=proto_hdr).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        def _mk() {imm s_ptr, imm p_ptr} -> _ExtConnectEchoBox:
            return _ExtConnectEchoBox(
                s_ptr.unsafe_take_pointee(), p_ptr.unsafe_take_pointee()
            )

        ptr.unsafe_write(init_with=_mk)
        ptr[].wait_node.resume_fn = _ext_connect_free_on_done
        forget_deinit(sio^)
        forget_deinit(proto_hdr^)
        return ptr

    @staticmethod
    def free_box(ptr: MutPointer[Self, MutUnsafeUntrackedOrigin]):
        ptr.unsafe_deinit_pointee()
        dealloc(
            Allocation[Self](
                unsafe_owned_ptr=ptr,
                layout=Layout[Self].single(),
            )
        )


def _ext_connect_free_on_done(
    wn: MutPointer[WaitNode, MutUnsafeUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box = wn.unsafe_bitcast[_ExtConnectEchoBox]()
    _ExtConnectEchoBox.free_box(box)


def _ext_connect_echo_fiber[
    I: Io
](
    io_opaque: MutPointer[NoneType, MutUnsafeUntrackedOrigin],
    arg_opaque: MutPointer[NoneType, MutUnsafeUntrackedOrigin],
):
    ref io = io_opaque.unsafe_bitcast[I]()[]
    var arg = arg_opaque.unsafe_bitcast[_ExtConnectEchoBox]()
    var sio = arg[].sio.unsafe_take()
    var proto_hdr = arg[].proto_hdr.copy()
    var buf = List[UInt8](capacity=256)
    buf.resize(256, UInt8(0))
    try:
        sio.write_all(io, proto_hdr.as_span())
        while True:
            var n = sio.read(io, Span(buf))
            if n <= 0:
                break
            sio.write_all(io, Span(buf).unsafe_subspan(offset=0, length=n))
    except:
        pass
    try:
        sio^.close(io)
    except:
        pass


@fieldwise_init
struct _ExtConnectInteropService(Copyable, Deinitable, Movable, Send, Service):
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
            if case .some(ext) = req.extensions.get[
                H2ExtendedConnectProtocol
            ]():
                var proto = Bytes.copy_from(ext[].as_span())
                var in_opt = req.body.take_stream()
                if in_opt:
                    var tx, resp_body = BodyChannel.open(io, capacity=8)
                    var sio = H2StreamIo.from_server_parts(
                        in_opt.unsafe_take(), tx^
                    )
                    var box = _ExtConnectEchoBox.allocate(sio^, proto^)
                    var wn_ptr = Pointer(to=box[].wait_node).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                    try:
                        io.io_spawn_raw(
                            _ext_connect_echo_fiber[I],
                            box.unsafe_bitcast[NoneType](),
                            wn_ptr,
                        )
                    except:
                        _ExtConnectEchoBox.free_box(box)
                        resp_body^.abort()
                        _ = req^
                        raise HttpError.simple(
                            HttpErrorCode.INTERNAL_ERROR, "spawn failed"
                        )
                    _ = req^
                    var resp = Response(status=StatusCode.OK, body=resp_body^)
                    resp.headers.append("x-rfc8441", "enabled")
                    return resp^
        _ = req^
        return Response(status=StatusCode.BAD_REQUEST)


def _ext_connect_server_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var ctx = arg_opaque.unsafe_bitcast[_ExtConnectServerCtx[P]]()
    try:
        var scfg = ServerConfig()
        scfg.h2 = H2SettingsConfig()
        scfg.h2.enable_connect_protocol = True
        if ctx[].use_tls:
            var alpn = List[String]()
            alpn.append(String("h2"))
            var acc = TlsAcceptor(
                TlsServerConfig(
                    CertKeyPair.from_pem_bytes(
                        server_chain_pem().as_bytes(),
                        SERVER_KEY_PEM.as_bytes(),
                    ),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                )
            )
            scfg.tls_acceptor = Optional(acc^)

        with Runtime[P](
            RuntimeConfig(num_p_shards=1, enable_heartbeat=False)
        ) as rt:
            ctx[].rt_ptr = Optional(
                Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            var srv = HttpServer(scfg^)
            srv.serve_all_shards(
                rt[],
                SockAddr.loopback(0),
                _ExtConnectInteropService(),
                on_bound=Optional(
                    Pointer(to=ctx[].bound_addr).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
                ready_flag=Optional(
                    Pointer(to=ctx[].ready).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
            )
            ctx[].rt_ptr = None
    except:
        ctx[].failed.store[ordering=Ordering.release](UInt8(1))
        ctx[].ready.store[ordering=Ordering.release](UInt8(2))
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _wait_ext_ready[
    P: Proactor
](
    ctx: MutPointer[_ExtConnectServerCtx[P], MutUnsafeUntrackedOrigin]
) raises -> UInt16:
    for _ in range(500):
        var st = ctx[].ready.load[ordering=Ordering.acquire]()
        if st == 1:
            return ctx[].bound_addr.port()
        if st == 2:
            raise Error("RFC 8441 server failed during startup")
        sleep(0.01)
    raise Error("timed out waiting for RFC 8441 server")


def test_live_rfc8441_extended_connect_h2c_and_tls13_interop() raises:
    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor

    # 1. Plaintext h2c RFC 8441 Extended CONNECT over live OS sockets
    var h2c_ctx = _ExtConnectServerCtx[P](use_tls=False)
    var h2c_ptr = Pointer(to=h2c_ctx).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var h2c_thr = Thread.spawn(
        _ext_connect_server_worker[P],
        h2c_ptr.unsafe_bitcast[NoneType](),
    )
    try:
        var port = _wait_ext_ready(h2c_ptr)

        def _h2c_client(mut io: FiberIo[P]) raises {port} -> Bool:
            var sock = TcpStream.connect(io, SockAddr.loopback(port))
            var conn = ClientConnection.handshake_h2(
                io, MaybeTlsStream.plain(sock^), is_https=False
            )
            with conn^.closing(io) as cc:
                assert_true(cc.wait_peer_settings(io))
                assert_true(cc.peer_enable_connect_protocol())
                var url = String("http://127.0.0.1:", port, "/ws")
                var req = Request(
                    method=Method.CONNECT,
                    uri=Uri.parse(Bytes.copy_from(url.as_bytes())),
                )
                var resp, sio_opt = cc.open_extended_connect(
                    io, req^, "websocket"
                )
                assert_equal(resp.status, StatusCode.OK)
                assert_true(Bool(sio_opt))
                var sio = sio_opt.unsafe_take()
                var buf = List[UInt8](capacity=128)
                buf.resize(128, UInt8(0))
                var n0 = sio.read(io, Span(buf))
                assert_equal(
                    String(
                        from_utf8_lossy=Span(buf).unsafe_subspan(
                            offset=0, length=n0
                        )
                    ),
                    "websocket",
                )
                sio.write_all(io, "live-rfc8441-h2c".as_bytes())
                var n1 = sio.read(io, Span(buf))
                assert_equal(
                    String(
                        from_utf8_lossy=Span(buf).unsafe_subspan(
                            offset=0, length=n1
                        )
                    ),
                    "live-rfc8441-h2c",
                )
                sio^.close(io)
            return True

        with Runtime[P](
            RuntimeConfig(num_p_shards=1, enable_heartbeat=False)
        ) as crt:
            assert_true(crt[].run_fiber(_h2c_client))
    finally:
        if case .some(rtp) = h2c_ptr[].rt_ptr:
            rtp[].request_stop()
        _ = h2c_thr.join()
    assert_equal(h2c_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0))

    # 2. Live TLS 1.3 ALPN h2 RFC 8441 Extended CONNECT
    var tls_ctx = _ExtConnectServerCtx[P](use_tls=True)
    var tls_ptr = Pointer(to=tls_ctx).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var tls_thr = Thread.spawn(
        _ext_connect_server_worker[P],
        tls_ptr.unsafe_bitcast[NoneType](),
    )
    try:
        var tport = _wait_ext_ready(tls_ptr)

        def _tls_client(mut io: FiberIo[P]) raises {tport} -> Bool:
            var roots = RootCertStore.empty()
            _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
            var alpn = List[String]()
            alpn.append(String("h2"))
            var tc = TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots^),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                )
            )
            var sock = TcpStream.connect(io, SockAddr.loopback(tport))
            var tls = tc.connect(io, sock^, "localhost")
            var conn = ClientConnection.handshake_h2(
                io, MaybeTlsStream.tls(tls^), is_https=True
            )
            with conn^.closing(io) as cc:
                assert_true(cc.wait_peer_settings(io))
                assert_true(cc.peer_enable_connect_protocol())
                var url = String("https://localhost:", tport, "/ws-tls")
                var req = Request(
                    method=Method.CONNECT,
                    uri=Uri.parse(Bytes.copy_from(url.as_bytes())),
                )
                var resp, sio_opt = cc.open_extended_connect(
                    io, req^, "websocket"
                )
                assert_equal(resp.status, StatusCode.OK)
                assert_true(Bool(sio_opt))
                var sio = sio_opt.unsafe_take()
                var buf = List[UInt8](capacity=128)
                buf.resize(128, UInt8(0))
                var n0 = sio.read(io, Span(buf))
                assert_equal(
                    String(
                        from_utf8_lossy=Span(buf).unsafe_subspan(
                            offset=0, length=n0
                        )
                    ),
                    "websocket",
                )
                sio.write_all(io, "live-rfc8441-tls".as_bytes())
                var n1 = sio.read(io, Span(buf))
                assert_equal(
                    String(
                        from_utf8_lossy=Span(buf).unsafe_subspan(
                            offset=0, length=n1
                        )
                    ),
                    "live-rfc8441-tls",
                )
                sio^.close(io)
            return True

        with Runtime[P](
            RuntimeConfig(num_p_shards=1, enable_heartbeat=False)
        ) as crt:
            assert_true(crt[].run_fiber(_tls_client))
    finally:
        if case .some(rtp) = tls_ptr[].rt_ptr:
            rtp[].request_stop()
        _ = tls_thr.join()
    assert_equal(tls_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
