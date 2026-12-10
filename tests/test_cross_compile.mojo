"""Cross-compilation verification for `perno-http` targeting `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`."""

from std.collections import List
from std.os import remove
from std.os.path import exists
from std.subprocess import run
from std.testing import TestSuite, assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _run_checked(cmd: String) raises -> String:
    var marker = "__PERNO_HTTP_CC_OK__"
    var full_cmd = String(t"{cmd} 2>&1 && echo {marker}")
    var out = run(full_cmd)
    if marker not in out:
        raise Error(String(t"command failed:\n  cmd: {cmd}\n  output:\n{out}"))
    return out


def _read_text(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


def _verify_module_cross_compile(
    module_path: String, triple: String, emit: String = "llvm"
) raises:
    var sanitized = module_path.replace("/", "_").replace(".", "_")
    var ext = "s" if emit == "asm" else "ll"
    var out_path = String(t"/tmp/perno_http_cc_{sanitized}_{triple}.{ext}")
    try:
        _ = _run_checked(
            String(
                t"mojo build --Werror -I . --target-triple {triple}"
                t" --emit={emit} {module_path} -o {out_path}"
            )
        )
        assert_true(
            exists(out_path),
            String(t"missing {emit} output for {module_path} ({triple})"),
        )
        var content = _read_text(out_path)
        assert_true(
            content.byte_length() > 0,
            String(t"empty {emit} output for {module_path} ({triple})"),
        )
        if emit == "llvm":
            assert_true(
                triple in content,
                String(t"expected target triple {triple} in {out_path}"),
            )
    finally:
        _cleanup_file(out_path)


def _verify_linux_prelude_driver(triple: String) raises:
    var driver_path = String(t"/tmp/perno_http_cross_driver_{triple}.mojo")
    var out_ll = String(t"/tmp/perno_http_cross_driver_{triple}.ll")
    var driver_src = String(
        "from perno import SockAddr, TcpStream\n"
        "from perno_http import (\n"
        "    PERNO_HTTP_VERSION,\n"
        "    ArcConnectionInfo,\n"
        "    Body,\n"
        "    BodyChannel,\n"
        "    BodyStream,\n"
        "    ClientBuilder,\n"
        "    ClientConfig,\n"
        "    ClientConnection,\n"
        "    ClosingClient,\n"
        "    ClosingClientConnection,\n"
        "    ClosingHttpConnection,\n"
        "    ClosingUpgradedIo,\n"
        "    ConnectionInfo,\n"
        "    DateCache,\n"
        "    Extensions,\n"
        "    H2SettingsConfig,\n"
        "    HeaderId,\n"
        "    HeaderMap,\n"
        "    HttpClient,\n"
        "    HttpError,\n"
        "    HttpErrorCode,\n"
        "    HttpServer,\n"
        "    LayeredMakeService,\n"
        "    LimitsConfig,\n"
        "    LinearBody,\n"
        "    Method,\n"
        "    PoolConfig,\n"
        "    PoolKey,\n"
        "    RedirectPolicy,\n"
        "    Request,\n"
        "    Response,\n"
        "    ServerConfig,\n"
        "    SharedMakeService,\n"
        "    StatusCode,\n"
        "    TimeoutConfig,\n"
        "    UpgradedIo,\n"
        "    Uri,\n"
        "    Version,\n"
        "    http_service_fn,\n"
        ")\n"
        "from perno_http.experimental import HttpRuntimeStats\n"
        "from perno_http.spi import (\n"
        "    HTTP_DEFAULT_FIBER_STACK_BYTES,\n"
        "    Cookie,\n"
        "    H1Encoder,\n"
        "    H1Parser,\n"
        "    H2Codec,\n"
        "    H2Role,\n"
        "    HpackDecoder,\n"
        "    HpackEncoder,\n"
        "    parse_byte_range,\n"
        "    parse_http_date,\n"
        ")\n"
        "\n"
        "def _echo(var req: Request) -> Response:\n"
        "    _ = req^\n"
        "    return Response.text('ok')\n"
        "\n"
        "def main() raises:\n"
        "    _ = PERNO_HTTP_VERSION\n"
        "    _ = HttpErrorCode.OK\n"
        "    _ = Version.HTTP_1_1\n"
        "    _ = Method.GET\n"
        "    _ = StatusCode.OK\n"
        "    var hdrs = HeaderMap()\n"
        "    hdrs.append(HeaderId.HOST, 'example.com')\n"
        "    hdrs.append(HeaderId.X_CONTENT_TYPE_OPTIONS, 'nosniff')\n"
        "    var tx_c, body_c = BodyChannel.create(capacity=4)\n"
        "    tx_c.close()\n"
        "    _ = body_c^\n"
        "    _ = HTTP_DEFAULT_FIBER_STACK_BYTES\n"
        "    _ = parse_http_date('Sun, 06 Nov 1994 08:49:37 GMT'.as_bytes())\n"
        "    _ = parse_byte_range('bytes=0-1'.as_bytes(), Int64(10))\n"
        "    _ = Cookie(name=String('sid'), value=String('ok'))\n"
        "    _ = LimitsConfig()\n"
        "    _ = H2SettingsConfig()\n"
        "    var req = Request.get('/hello')\n"
        "    _ = req^\n"
        "    var resp = Response.text('hi')\n"
        "    _ = resp^\n"
        "    var dc = DateCache()\n"
        "    _ = dc^\n"
        "    var ext = Extensions()\n"
        "    _ = ext^\n"
        "    var scfg = ServerConfig()\n"
        "    var srv = HttpServer(scfg^)\n"
        "    _ = srv^\n"
        "    var ccfg = ClientConfig()\n"
        "    _ = ccfg^\n"
        "    var stats = HttpRuntimeStats()\n"
        "    stats.record_h1_request()\n"
        "    var p = H1Parser()\n"
        "    _ = p^\n"
        "    var h2 = H2Codec(role=H2Role.SERVER)\n"
        "    _ = h2^\n"
        "    var hd = HpackDecoder()\n"
        "    _ = hd^\n"
        "    var svc = http_service_fn(_echo)\n"
        "    var sms = SharedMakeService(svc^)\n"
        "    _ = sms^\n"
        "    _ = SockAddr.loopback(8080)\n"
    )
    try:
        with open(driver_path, "w") as f:
            f.write(driver_src)

        _ = _run_checked(
            String(
                t"mojo build --Werror -I . --target-triple {triple}"
                t" --emit=llvm {driver_path} -o {out_ll}"
            )
        )
        assert_true(exists(out_ll))
        var ir = _read_text(out_ll)
        assert_true(triple in ir)
    finally:
        _cleanup_file(driver_path)
        _cleanup_file(out_ll)


def test_cross_compile_perno_http_modules_linux() raises:
    var modules: List[String] = [
        "perno_http/error.mojo",
        "perno_http/version.mojo",
        "perno_http/method.mojo",
        "perno_http/status.mojo",
        "perno_http/uri.mojo",
        "perno_http/headers.mojo",
        "perno_http/extensions.mojo",
        "perno_http/connection_info.mojo",
        "perno_http/slab.mojo",
        "perno_http/body.mojo",
        "perno_http/request.mojo",
        "perno_http/response.mojo",
        "perno_http/date_cache.mojo",
        "perno_http/wire.mojo",
        "perno_http/upgrade.mojo",
        "perno_http/server_config.mojo",
        "perno_http/service.mojo",
        "perno_http/spi/simd_scan.mojo",
        "perno_http/spi/h1_codec.mojo",
        "perno_http/spi/hpack_tables.mojo",
        "perno_http/spi/hpack.mojo",
        "perno_http/spi/h2_frame.mojo",
        "perno_http/spi/h2_codec.mojo",
        "perno_http/h1_server.mojo",
        "perno_http/h2_server.mojo",
        "perno_http/server.mojo",
        "perno_http/h1_client.mojo",
        "perno_http/h2_client.mojo",
        "perno_http/client_pool.mojo",
        "perno_http/client.mojo",
        "perno_http/client_config.mojo",
    ]
    var triples: List[String] = [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
    ]
    for mod in modules:
        for triple in triples:
            _verify_module_cross_compile(mod, triple, "llvm")


def test_cross_compile_linux_prelude_driver() raises:
    _verify_linux_prelude_driver("x86_64-unknown-linux-gnu")
    _verify_linux_prelude_driver("aarch64-unknown-linux-gnu")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
