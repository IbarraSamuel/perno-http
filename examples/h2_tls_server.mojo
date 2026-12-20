"""Example 2: HTTP/2 + TLS 1.3 ALPN (`h2`) server and `ClientConnection` roundtrip."""

from std.testing import assert_equal, assert_true

from perno import (
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpStream,
    run,
)
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import DefaultProactor, Io
from perno_http import (
    Body,
    ClientConnection,
    DateCache,
    HeaderId,
    HttpError,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
)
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


@fieldwise_init
struct _H2InfoService(Copyable, Deinitable, Movable, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        var alpn_str = String("none")
        if case .some(ref ci) = req.connection_info:
            if case .some(proto) = ci.alpn():
                alpn_str = proto
        var path_str = String(from_utf8_lossy=req.uri.path_span())
        _ = req^
        var msg = String("h2:", path_str, ":alpn=", alpn_str)
        var resp = Response(
            status=StatusCode.OK,
            body=Body.full(Bytes.copy_from(msg.as_bytes())),
        )
        resp.headers.append_validated(
            HeaderId.X_CONTENT_TYPE_OPTIONS,
            Bytes(),
            Bytes.from_static("nosniff"),
        )
        return resp^


struct _TlsServerArgs(Deinitable, Movable):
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


def _serve_tls_h2(
    mut io: FiberIo[DefaultProactor], var args: _TlsServerArgs
) raises:
    var listener, cfg, tok = args^.into_parts()
    var srv = HttpServer(cfg^)
    var svc = _H2InfoService()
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
        var srv_tls_cfg = TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=[String("h2"), String("http/1.1")],
        )
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    _DEMO_SERVER_CHAIN_PEM.as_bytes(),
                    _DEMO_SERVER_KEY_PEM.as_bytes(),
                ),
                tls_config=srv_tls_cfg^,
            )
        )

        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
        var cli_tls_cfg = TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=[String("h2")],
        )
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=cli_tls_cfg^,
            )
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var srv_cfg = ServerConfig(tls_acceptor=Optional(acceptor^))
        grp.spawn(
            io,
            _TlsServerArgs(listener^, srv_cfg^, stop_src.token()),
            _serve_tls_h2,
            usable_stack_bytes=256 * 1024,
        )

        var tls_stream = connector.connect_addr(io, addr, "localhost")
        var conn = ClientConnection.handshake(
            io, MaybeTlsStream[TcpStream].tls(tls_stream^)
        )
        with conn^.closing(io) as cli:
            assert_true(cli.is_h2())
            var req = Request.builder().uri("/hello").build()
            var resp = cli.send(io, req^)
            assert_equal(resp.status, StatusCode.OK)
            assert_equal(
                String(
                    from_utf8_lossy=resp.header(HeaderId.X_CONTENT_TYPE_OPTIONS)
                    .value()
                    .as_span()
                ),
                "nosniff",
            )
            var body = resp.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=body.as_span()), "h2:/hello:alpn=h2"
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        print("h2_tls_server example OK")
        return True

    _ = run(_entry)
