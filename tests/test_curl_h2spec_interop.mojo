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
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.os import getenv, mkdir, remove, rmdir
from std.os.path import exists
from std.subprocess import run
from std.sys import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_true
from std.time import sleep

from perno import (
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopToken,
)
from perno.bytes import Bytes
from perno.core.traits import Send
from perno.io.traits import Io
from perno.sched.runtime import EpollProactor, KqueueProactor, Proactor, Runtime
from perno.service import Service
from perno.sys.thread import Thread
from perno_tls import (
    CertKeyPair,
    TlsAcceptor,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
)

from perno_http import (
    Body,
    BodyStream,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    SharedMakeService,
    StatusCode,
)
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
    var rt_ptr: Optional[MutPointer[Runtime[Self.P], MutUntrackedOrigin]]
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
](arg_opaque: MutOpaquePointer[MutUntrackedOrigin]) -> MutOpaquePointer[
    MutUntrackedOrigin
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
                Pointer(to=rt[]).unsafe_origin_cast[MutUntrackedOrigin]()
            )
            var make = SharedMakeService(_InteropService())
            var srv = HttpServer(scfg^)
            srv.serve_all_shards(
                rt[],
                SockAddr.loopback(0),
                make,
                on_bound=Optional(
                    Pointer(to=ctx[].bound_addr).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ]()
                ),
                ready_flag=Optional(
                    Pointer(to=ctx[].ready).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ]()
                ),
            )
            ctx[].rt_ptr = None
    except:
        ctx[].failed.store[ordering=Ordering.release](UInt8(1))
        ctx[].ready.store[ordering=Ordering.release](UInt8(2))
    return MutOpaquePointer[MutUntrackedOrigin].unsafe_dangling()


def _wait_ready[
    P: Proactor
](ctx: MutPointer[_InteropServerCtx[P], MutUntrackedOrigin]) raises -> UInt16:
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
    ctx: MutPointer[_InteropServerCtx[P], MutUntrackedOrigin],
    var thr: Thread,
) raises:
    if case .some(rtp) = ctx[].rt_ptr:
        rtp[].request_stop()
    var rc = thr.join()
    assert_equal(rc, Int32(0))
    assert_equal(ctx[].failed.load[ordering=Ordering.acquire](), UInt8(0))


def _stop_server_quiet[
    P: Proactor
](ctx: MutPointer[_InteropServerCtx[P], MutUntrackedOrigin], var thr: Thread,):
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
            MutUntrackedOrigin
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
            MutUntrackedOrigin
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
        MutUntrackedOrigin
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
    var tls_ptr = Pointer(to=tls_ctx).unsafe_origin_cast[MutUntrackedOrigin]()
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


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
