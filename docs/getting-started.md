# Getting Started with Perno-HTTP

**Perno-HTTP** (`perno_http`) provides zero-allocation HTTP/1.1 and HTTP/2 protocol engines (Sans-I/O SIMD codecs, RFC 8441 Extended CONNECT, RFC 6265 `CookieJar`, Sans-I/O Multipart, RFC 9110/6265 wire helpers, `HttpServer`, and pooled `HttpClient`) on top of [`perno`](https://github.com/IbarraSamuel/perno) (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`) and [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`f2f3fe24c94242913fb7079f05be439078c155a5`).

> **Related Guides:** [README](../README.md) · [Architecture](architecture.md) · [Server](server.md) · [Client](client.md) · [Security](security-and-smuggling.md) · [Testing & DST](testing-dst-and-sanitizers.md) · [Compatibility](compatibility.md)

---

## 1. Installation (`pixi-build-mojo`)

Pin Mojo to the exact tested nightly **`==1.3.0.dev2026120805`** (no version ranges):

```toml
[workspace]
name = "my-http-service"
version = "0.2.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120805"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>" }
# Optional opt-in sibling packages (never pulled by core perno-http):
# perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_compress" }
# perno-ws = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_ws" }
```

`pixi install` compiles `perno_http.mojoc`, `perno_tls.mojoc`, and `perno.mojoc`, and resolves OpenSSL 3.x (`openssl >=3.0,<4`) and `ca-certificates` automatically. Core `perno-http` never pulls `zstd` or `libbrotli*`; see [`perno_compress/README.md`](../perno_compress/README.md) and [`perno_ws/README.md`](../perno_ws/README.md) when opting into compression or WebSockets.

---

## 2. Core Primitives: `Request`, `Response`, `HeaderMap`, `Body`, `Uri` Spans & `Extensions`

Use `req.uri.path_span()` and `req.uri.query_span()` on hot routing paths to borrow zero-copy spans with zero atomic refcount operations, and prefer interned `HeaderId` tags (`75` common headers, including web security/CORS/WebSocket/SSE/CSRF tags):

```mojo
from std.testing import assert_equal, assert_true

from perno.spi import Send
from perno_http import (
    Body,
    HeaderId,
    Method,
    Request,
    Response,
    StatusCode,
    Version,
)
from perno_http.spi import Cookie, parse_byte_range, parse_http_date


@fieldwise_init
struct RequestId(Deinitable, Movable, Send):
    var id: UInt64


def main() raises:
    var req = (
        Request.builder()
        .method(Method.POST)
        .uri("https://api.example.com/v1/items?limit=10")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .header("x-trace", "abc-123")
        .body('{"ok":true}')
        .extension(RequestId(42))
        .build()
    )

    assert_equal(req.method, Method.POST)
    assert_equal(req.version, Version.HTTP_1_1)
    # Zero-RMW borrowed spans for hot-path routing & query parsing
    assert_equal(String(from_utf8_lossy=req.uri.path_span()), "/v1/items")
    assert_equal(
        String(from_utf8_lossy=req.uri.query_span().value()), "limit=10"
    )
    assert_equal(req.uri.normalized_host(), "api.example.com")
    assert_true(Bool(req.header(HeaderId.CONTENT_TYPE)))
    assert_true(Bool(req.extensions.get[RequestId]()))

    var resp = (
        Response.builder()
        .status(StatusCode.CREATED)
        .header(HeaderId.X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(HeaderId.SET_COOKIE, "a=1; Path=/")
        .header(HeaderId.SET_COOKIE, "b=2; HttpOnly")
        .body("created")
        .build()
    )
    assert_equal(resp.status, StatusCode.CREATED)
    # Set-Cookie entries are preserved without comma-folding
    assert_equal(len(resp.headers), 3)

    # Shared RFC 9110 & RFC 6265 wire helpers (perno_http.spi)
    assert_equal(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT".as_bytes()).value(),
        UInt64(784111777),
    )
    assert_true(parse_byte_range("bytes=0-9".as_bytes(), Int64(100)).is_partial())
    var ck = Cookie(name=String("sid"), value=String("ok"))
    assert_true(len(ck.to_set_cookie_bytes()) > 0)
```

---

## 3. Running an HTTP/1.1 + HTTP/2 Server (`HttpServer`)

`HttpServer` accepts any `Service` (`Request = Request`, `Response = Response`, `Error = HttpError`) that is `Copyable & Deinitable` (required so HTTP/2 can clone `svc` across multiplexed stream fibers):

```mojo
from perno import FiberIo, IoGroup, SockAddr, StopSource, TcpListener, TcpStream, run
from perno.spi import DefaultProactor
from perno_http import (
    ClientConnection,
    DateCache,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    http_service_fn,
)
from perno_tls import MaybeTlsStream


def _app(var req: Request) -> Response:
    _ = req^
    return Response.text("hello from perno-http")


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = http_service_fn(_app)
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var tcp = TcpStream.connect(io, addr)
            var accepted = l[].accept(io)

            var grp = IoGroup.for_io(io)
            # Drive single connection directly in-process via serve_connection
            var conn = ClientConnection.handshake_h1(
                io, MaybeTlsStream[TcpStream].plain(tcp^)
            )
            _ = grp^

            # In real servers, use `srv.serve_listener(...)` or `srv.serve_all_shards(...)`
            _ = srv
            _ = svc
            _ = dc
            conn^.abort(io)
            accepted^.close(io)
        return True

    _ = run(_entry)
```

See [`examples/h1_server.mojo`](../examples/h1_server.mojo), [`examples/h2_tls_server.mojo`](../examples/h2_tls_server.mojo), [`examples/pooled_client.mojo`](../examples/pooled_client.mojo), [`examples/upgrade_tunnel.mojo`](../examples/upgrade_tunnel.mojo), [`examples/streaming.mojo`](../examples/streaming.mojo), and [`examples/v02_cookies_multipart_h2_connect.mojo`](../examples/v02_cookies_multipart_h2_connect.mojo) for complete runnable programs.
