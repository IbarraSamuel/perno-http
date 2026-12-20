"""Example 3: Shard-local pooled `HttpClient` (`ClientBuilder`, TLS ALPN, `no_tls()`, Tier-1 configs, & Redirects)."""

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
from perno.spi import DefaultProactor
from perno_http import (
    ClientBuilder,
    DateCache,
    H2SettingsConfig,
    HeaderId,
    HttpServer,
    LimitsConfig,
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

# Loopback demo certificate chain & key (CN=localhost, SAN=localhost/127.0.0.1/::1, ECDSA P-256).
# FOR LOCAL DEMO USE ONLY — never use these embedded keys in production.
comptime _DEMO_CA_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBjjCCATOgAwIBAgICA+kwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowHTEb
MBkGA1UEAwwSUGVybm8gVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEmN/n03q/e50yAAvWdWwYmONPvS6PI3oQ8bmVwOUeMsjStcPJuU6TxYib
m5Tv7XOD5KVOBcXhVZmJW4pCigA9F6NjMGEwHQYDVR0OBBYEFLKWTilI2zCeh+4v
KC8cx97lOMCfMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMCA0kAMEYCIQC/
kiQpReUby/DLqaSns9ifE89VrJKd3xFSWMcJlRFrPgIhAJylSqV0p+7Nyvt4PiKI
ZJ8iOwDs6Tx+9gpBXO+dbBOJ
-----END CERTIFICATE-----
"""

comptime _DEMO_SERVER_CHAIN_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIB2DCCAX6gAwIBAgICC7kwCgYIKoZIzj0EAwIwJTEjMCEGA1UEAwwaUGVybm8g
VGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAw
MDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAASTECC7JUfypoua6ONKpbEiE2PodTQdnL9TI3IpC8ImOVyGh3JeKCwpfudf
BtshAzX1QJeGzqY5Bd8K7ehbq5l6o4GuMIGrMB0GA1UdDgQWBBQ963qI0o4MpTFU
8mHiaw/WGnuRKDAfBgNVHSMEGDAWgBRuQO/5i7LcCOks/hwP5PLD22nyrTAJBgNV
HRMEAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATA5BgNV
HREEMjAwgglsb2NhbGhvc3SCC2V4YW1wbGUuY29thwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMAoGCCqGSM49BAMCA0gAMEUCIHKUyA8fYakRPTDuwr6LmQlO70I3Xkdk
BMwtK/Xty805AiEAm7ypfbRaWj5siUBEvP9hTnSim8yUyJTvR/e7KwIaoPA=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBmTCCAT6gAwIBAgICB9EwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowJTEj
MCEGA1UEAwwaUGVybm8gVGVzdCBJbnRlcm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARPD3fdkt8A8AdR0EswAa9PCJAU/zecnBauhS78DTZkIsT8
kiZkaPt3WCcehNtlnprryszaPMiqATcjsUKAwFy+o2YwZDAdBgNVHQ4EFgQUbkDv
+Yuy3AjpLP4cD+Tyw9tp8q0wHwYDVR0jBBgwFoAUspZOKUjbMJ6H7i8oLxzH3uU4
wJ8wEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwCgYIKoZIzj0E
AwIDSQAwRgIhALeWkuOM3Pldp481QeK71QHMRoubNqi18YdqkbRJP0PVAiEA0y3w
zT81Zn5s5IyYcGM4d9TnUiSiLdcwxbtJFUS+e3Q=
-----END CERTIFICATE-----
"""

comptime _DEMO_SERVER_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIFNYPXwcBruEiiuQlrRmlaRsJz9/mJY3klTVWrBmb+W4oAoGCCqGSM49
AwEHoUQDQgAEkxAguyVH8qaLmujjSqWxIhNj6HU0HZy/UyNyKQvCJjlchodyXigs
KX7nXwbbIQM19UCXhs6mOQXfCu3oW6uZeg==
-----END EC PRIVATE KEY-----
"""


def _router(var req: Request) -> Response:
    var path = req.uri.path_span()
    if path == "/old".as_bytes():
        _ = req^
        var resp = Response(StatusCode.FOUND)
        try:
            resp.headers.append(HeaderId.LOCATION, "/new")
        except:
            pass
        return resp^
    if path == "/new".as_bytes():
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


struct _PlainSrvArgs(Deinitable, Movable):
    var listener: TcpListener
    var tok: StopToken

    def __init__(out self, var listener: TcpListener, tok: StopToken):
        self.listener = listener^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.tok^)


def _serve_plain(
    mut io: FiberIo[DefaultProactor], var args: _PlainSrvArgs
) raises:
    var listener, tok = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = http_service_fn(_router)
    var dc = DateCache()
    srv.serve_listener(
        io,
        listener^,
        svc,
        dc,
        stop_token=tok,
        usable_stack_bytes=256 * 1024,
    )


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    _DEMO_SERVER_CHAIN_PEM.as_bytes(),
                    _DEMO_SERVER_KEY_PEM.as_bytes(),
                ),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2"), String("http/1.1")],
                ),
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2"), String("http/1.1")],
                ),
            )
        )

        var tls_listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var tls_port = tls_listener.local_addr().port()
        var plain_listener = TcpListener.bind(io, SockAddr.loopback(0))
        var plain_port = plain_listener.local_addr().port()

        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _PoolSrvArgs(
                tls_listener^,
                ServerConfig(tls_acceptor=Optional(acceptor^)),
                stop_src.token(),
            ),
            _serve_tls,
            usable_stack_bytes=256 * 1024,
        )
        grp.spawn(
            io,
            _PlainSrvArgs(plain_listener^, stop_src.token()),
            _serve_plain,
            usable_stack_bytes=256 * 1024,
        )

        # 1. TLS ALPN pooled client with Tier-1 LimitsConfig/H2SettingsConfig & redirects
        var tls_cfg = (
            ClientBuilder()
            .tls_connector(connector^)
            .h1_limits(LimitsConfig())
            .h2_settings(H2SettingsConfig())
            .connect_timeout(Duration.secs(5))
            .request_timeout(Optional(Duration.secs(5)))
            .follow_redirects(max_redirects=5)
            .build()
        )
        var tls_client = tls_cfg.build_local(io)
        with tls_client^.closing(io) as cli:
            var r1 = cli.get(io, String("https://localhost:", tls_port, "/old"))
            assert_equal(r1.status, StatusCode.OK)
            var b1 = r1.take_body().collect(io)
            assert_equal(String(from_utf8_lossy=b1.as_span()), "arrived-at-new")

            var r2 = cli.get(
                io, String("https://localhost:", tls_port, "/data")
            )
            assert_equal(r2.status, StatusCode.OK)
            assert_true(cli.total_conns() >= 1)
            _ = r2.take_body().collect(io)

        # 2. Plaintext client via ClientBuilder.no_tls() (zero TlsConnector built)
        var plain_cfg = ClientBuilder().no_tls().http1_only().build()
        assert_true(plain_cfg.tls_disabled)
        var plain_client = plain_cfg.build_local(io)
        with plain_client^.closing(io) as pcli:
            var rp = pcli.get(
                io, String("http://127.0.0.1:", plain_port, "/data")
            )
            assert_equal(rp.status, StatusCode.OK)
            var bp = rp.take_body().collect(io)
            assert_equal(String(from_utf8_lossy=bp.as_span()), "pool-ok")

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("pooled_client example OK")
        return True

    _ = run(_entry)
