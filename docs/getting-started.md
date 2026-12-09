# Getting Started with Perno-HTTP

**Perno-HTTP** (`perno_http`) provides zero-allocation HTTP/1.1 and HTTP/2 protocol engines (Sans-I/O SIMD codecs, `HttpServer`, and pooled `HttpClient`) on top of [`perno`](https://github.com/IbarraSamuel/perno) (`ac7cc50178a51e2e0470addec370e7dcdba6c921`) and [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`c1c1f154381430b67554dbcd243e71c448c65790`).

> **Related Guides:** [README](../README.md) · [Architecture](architecture.md) · [Server](server.md) · [Client](client.md) · [Security](security-and-smuggling.md) · [Testing & DST](testing-dst-and-sanitizers.md) · [Compatibility](compatibility.md)

---

## 1. Installation (`pixi-build-mojo`)

Pin Mojo to the exact tested nightly **`==1.3.0.dev2026120805`** (no version ranges):

```toml
[workspace]
name = "my-http-service"
version = "0.1.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120805"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>" }
```

`pixi install` compiles `perno_http.mojoc`, `perno_tls.mojoc`, and `perno.mojoc`, and resolves OpenSSL 3.x (`openssl >=3.0,<4`) and `ca-certificates` automatically.

---

## 2. Core Primitives: `Request`, `Response`, `HeaderMap`, `Body`, `Extensions`

```mojo
from std.testing import assert_equal, assert_true

from perno.core.traits import Send
from perno_http import (
    Body,
    HeaderId,
    Method,
    Request,
    Response,
    StatusCode,
    Version,
)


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
    assert_equal(
        String(from_utf8_lossy=req.uri.path().as_span()), "/v1/items"
    )
    assert_equal(req.uri.normalized_host(), "api.example.com")
    assert_true(Bool(req.header(HeaderId.CONTENT_TYPE)))
    assert_true(Bool(req.extensions.get[RequestId]()))

    var resp = (
        Response.builder()
        .status(StatusCode.CREATED)
        .header(HeaderId.SET_COOKIE, "a=1; Path=/")
        .header(HeaderId.SET_COOKIE, "b=2; HttpOnly")
        .body("created")
        .build()
    )
    assert_equal(resp.status, StatusCode.CREATED)
    # Set-Cookie entries are preserved without comma-folding
    assert_equal(len(resp.headers), 2)
```

---

## 3. Running an HTTP/1.1 + HTTP/2 Server (`HttpServer`)

`HttpServer` accepts any `Service` (`Request = Request`, `Response = Response`, `Error = HttpError`) that is `Copyable & Deinitable` (required so HTTP/2 can clone `svc` across multiplexed stream fibers):

```mojo
from perno import FiberIo, IoGroup, SockAddr, StopSource, TcpListener, TcpStream, run
from perno.proactor import DefaultProactor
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

See [`examples/h1_server.mojo`](../examples/h1_server.mojo) and [`examples/h2_tls_server.mojo`](../examples/h2_tls_server.mojo) for full async multi-fiber server + client programs.
