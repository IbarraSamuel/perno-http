"""Example 3: Shard-local pooled `HttpClient` (`ClientBuilder`, HTTP/1.1 + HTTP/2 + Redirects)."""

from std.testing import assert_equal, assert_true

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    run,
)
from perno.bytes import Bytes
from perno.proactor import DefaultProactor
from perno_http import (
    Body,
    ClientBuilder,
    DateCache,
    HeaderId,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    http_service_fn,
)
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
)
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


def _router(var req: Request) -> Response:
    var path = req.uri.path()
    if path.as_span() == "/old".as_bytes():
        _ = req^
        var resp = Response(StatusCode.FOUND)
        try:
            resp.headers.append(HeaderId.LOCATION, "/new")
        except:
            pass
        return resp^
    if path.as_span() == "/new".as_bytes():
        _ = req^
        return Response.text("arrived-at-new")
    _ = req^
    return Response.text("pool-ok")


struct _PoolSrvArgs(Deinitable, Movable):
    var listener: TlsListener
    var cfg: ServerConfig
    var tok: StopToken

    def __init__(
        out self,
        var listener: TlsListener,
        var cfg: ServerConfig,
        tok: StopToken,
    ):
        self.listener = listener^
        self.cfg = cfg^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TlsListener, ServerConfig, StopToken]:
        return (self.listener^, self.cfg^, self.tok^)


def _serve_tls(mut io: FiberIo[DefaultProactor], var args: _PoolSrvArgs) raises:
    var listener, cfg, tok = args^.into_parts()
    var srv = HttpServer(cfg^)
    var svc = http_service_fn(_router)
    var dc = DateCache()
    srv.serve_tls_listener(
        io,
        listener^,
        svc,
        dc,
        stop_token=tok,
        usable_stack_bytes=256 * 1024,
    )


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var chain = server_chain_pem()
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
                ),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2"), String("http/1.1")],
                ),
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2"), String("http/1.1")],
                ),
            )
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var port = listener.local_addr().port()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _PoolSrvArgs(
                listener^,
                ServerConfig(tls_acceptor=Optional(acceptor^)),
                stop_src.token(),
            ),
            _serve_tls,
            usable_stack_bytes=256 * 1024,
        )

        var cfg = (
            ClientBuilder()
            .tls_connector(connector^)
            .connect_timeout(Duration.secs(5))
            .request_timeout(Optional(Duration.secs(5)))
            .follow_redirects(max_redirects=5)
            .build()
        )
        var client = cfg.build_local(io)
        with client^.closing(io) as cli:
            var r1 = cli.get(io, String("https://localhost:", port, "/old"))
            assert_equal(r1.status, StatusCode.OK)
            var b1 = r1.take_body().collect(io)
            assert_equal(String(from_utf8_lossy=b1.as_span()), "arrived-at-new")

            var r2 = cli.get(io, String("https://localhost:", port, "/data"))
            assert_equal(r2.status, StatusCode.OK)
            assert_true(cli.total_conns() >= 1)
            _ = r2.take_body().collect(io)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("pooled_client example OK")
        return True

    _ = run(_entry)
