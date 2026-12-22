"""WebSocket client (`WsClient` / `ws_connect`) & server handshake helpers over H1.1 `101` and RFC 8441 H2 Extended CONNECT."""

from std.collections import Array, List, Span

from perno import Duration, IoError, SockAddr, StopToken, TcpStream
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import (
    AsyncDnsResolver,
    Io,
    Send,
    constant_time_eq,
    resolve_host_with,
)
from perno_http import (
    ClientConnection,
    ClientConnectionHandle,
    Extensions,
    H2SettingsConfig,
    HeaderId,
    HeaderMap,
    LimitsConfig,
    Method,
    Request,
    Response,
    StatusCode,
    UpgradedIo,
    Uri,
    Version,
)
from perno_http.spi import (
    H2ExtendedConnectProtocol,
    H2StreamIo,
    ascii_eq_ignore_case,
    trim_ows,
)
from perno_tls import (
    MaybeTlsStream,
    SessionCacheConfig,
    SessionCacheMode,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsError,
)
from perno_ws.codec import WsConfig
from perno_ws.crypto import base64_encode, compute_ws_accept, validate_ws_key
from perno_ws.error import WsError, WsErrorCode
from perno_ws.extensions import (
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    format_client_permessage_deflate_offer,
    format_server_permessage_deflate_response,
    negotiate_server_permessage_deflate,
    parse_server_permessage_deflate_response,
)
from perno_ws.session import WebSocket


# ===-----------------------------------------------------------------------===#
# Shared Header Parsing Helpers
# ===-----------------------------------------------------------------------===#


def _header_contains_token_ci(
    headers: HeaderMap, id: HeaderId, token_lower: StaticString
) -> Bool:
    var vals = List[Bytes]()
    headers.get_all_into(id, vals)
    for v_idx in range(len(vals)):
        var sp = vals[v_idx].as_span()
        var n = len(sp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var part = trim_ows(
                sp.unsafe_subspan(offset=pos, length=comma - pos)
            )
            if ascii_eq_ignore_case(part, token_lower):
                return True
            pos = comma + 1
    return False


def _parse_protocol_list(headers: HeaderMap) -> List[String]:
    var protos = List[String]()
    var vals = List[Bytes]()
    headers.get_all_into(HeaderId.SEC_WEBSOCKET_PROTOCOL, vals)
    for vi in range(len(vals)):
        var psp = vals[vi].as_span()
        var n = len(psp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and psp[comma] != UInt8(ord(",")):
                comma += 1
            var tok = trim_ows(
                psp.unsafe_subspan(offset=pos, length=comma - pos)
            )
            if len(tok) > 0 and validate_utf8(tok):
                protos.append(String(unsafe_from_utf8=tok))
            pos = comma + 1
    return protos^


# ===-----------------------------------------------------------------------===#
# Server Handshake Helpers (RFC 6455 H1.1 + RFC 8441 H2 + RFC 7692)
# ===-----------------------------------------------------------------------===#


struct WsServerHandshake(Copyable, Deinitable, Movable, Send):
    """Validated server-side WebSocket handshake metadata (H1.1 `101` or RFC 8441 H2 `200`).
    """

    var is_h2: Bool
    var key: String
    var accept: String
    var requested_protocols: List[String]
    var selected_protocol: Optional[String]
    var negotiated_deflate: Optional[NegotiatedPerMessageDeflate]

    def __init__(
        out self,
        is_h2: Bool,
        var key: String,
        var accept: String,
        var requested_protocols: List[String],
        var negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ):
        self.is_h2 = is_h2
        self.key = key^
        self.accept = accept^
        self.requested_protocols = requested_protocols^
        self.selected_protocol = None
        self.negotiated_deflate = negotiated_deflate

    def __init__(out self, *, copy: Self):
        self.is_h2 = copy.is_h2
        self.key = copy.key
        self.accept = copy.accept
        self.requested_protocols = copy.requested_protocols.copy()
        self.selected_protocol = copy.selected_protocol.copy()
        self.negotiated_deflate = copy.negotiated_deflate

    def __init__(out self, *, deinit move: Self):
        self.is_h2 = move.is_h2
        self.key = move.key^
        self.accept = move.accept^
        self.requested_protocols = move.requested_protocols^
        self.selected_protocol = move.selected_protocol^
        self.negotiated_deflate = move.negotiated_deflate

    def select_protocol(
        mut self, allowlist: Span[StaticString, _]
    ) -> Optional[String]:
        """Selects the first client-offered subprotocol matching `allowlist`."""
        for i in range(len(self.requested_protocols)):
            var req_b = self.requested_protocols[i].as_bytes()
            for j in range(len(allowlist)):
                if req_b == allowlist[j].as_bytes():
                    var sel = String(allowlist[j])
                    self.selected_protocol = Optional(sel)
                    return Optional(sel)
        return None

    def build_response_headers(self) -> HeaderMap:
        """Builds response headers for either H1.1 `101 Switching Protocols` or RFC 8441 H2 `200 OK`.
        """
        var hdrs = HeaderMap()
        if not self.is_h2:
            hdrs.append_validated(
                HeaderId.UPGRADE,
                Bytes(),
                Bytes.from_static("websocket"),
            )
            hdrs.append_validated(
                HeaderId.CONNECTION,
                Bytes(),
                Bytes.from_static("Upgrade"),
            )
            hdrs.append_validated(
                HeaderId.SEC_WEBSOCKET_ACCEPT,
                Bytes(),
                Bytes.copy_from(self.accept.as_bytes()),
            )
        if case .some(ref proto) = self.selected_protocol:
            try:
                hdrs.append(
                    HeaderId.SEC_WEBSOCKET_PROTOCOL,
                    Bytes.copy_from(proto.as_bytes()),
                )
            except:
                pass
        if case .some(neg) = self.negotiated_deflate:
            var ext_val = format_server_permessage_deflate_response(neg)
            try:
                hdrs.append(
                    HeaderId.SEC_WEBSOCKET_EXTENSIONS,
                    Bytes.copy_from(ext_val.as_bytes()),
                )
            except:
                pass
        return hdrs^


def validate_h1_ws_upgrade(
    method: Method,
    version: Version,
    headers: HeaderMap,
    deflate_config: PerMessageDeflateConfig = PerMessageDeflateConfig(),
) raises WsError -> WsServerHandshake:
    """Validates an RFC 6455 HTTP/1.1 WebSocket upgrade request and negotiates RFC 7692.
    """
    if version != Version.HTTP_1_1:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "HTTP/1.1 WebSocket upgrade requires HTTP/1.1",
        )
    if method != Method.GET:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "HTTP/1.1 WebSocket upgrade requires GET",
        )
    if not _header_contains_token_ci(headers, HeaderId.CONNECTION, "upgrade"):
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "missing Connection: upgrade header",
        )
    var upgrade_ok = False
    if case .some(up_sp) = headers.get_span(HeaderId.UPGRADE):
        upgrade_ok = ascii_eq_ignore_case(trim_ows(up_sp), "websocket")
    if not upgrade_ok:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "missing Upgrade: websocket header",
        )
    var ver_ok = False
    if case .some(ver_sp) = headers.get_span(HeaderId.SEC_WEBSOCKET_VERSION):
        ver_ok = trim_ows(ver_sp) == "13".as_bytes()
    if not ver_ok:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "expected Sec-WebSocket-Version: 13",
        )
    var key_str: String
    if case .some(k_sp) = headers.get_span(HeaderId.SEC_WEBSOCKET_KEY):
        var k_trim = trim_ows(k_sp)
        validate_ws_key(k_trim)
        key_str = String(unsafe_from_utf8=k_trim)
    else:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "missing Sec-WebSocket-Key header",
        )
    var accept = compute_ws_accept(key_str.as_bytes())
    var protos = _parse_protocol_list(headers)
    var neg_deflate = negotiate_server_permessage_deflate(
        headers, deflate_config
    )
    return WsServerHandshake(
        is_h2=False,
        key=key_str^,
        accept=accept^,
        requested_protocols=protos^,
        negotiated_deflate=neg_deflate,
    )


def validate_h2_ws_connect(
    method: Method,
    version: Version,
    headers: HeaderMap,
    extensions: Extensions,
    deflate_config: PerMessageDeflateConfig = PerMessageDeflateConfig(),
) raises WsError -> WsServerHandshake:
    """Validates an RFC 8441 HTTP/2 Extended CONNECT (`:protocol=websocket`) request and negotiates RFC 7692.
    """
    if version != Version.HTTP_2_0:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "RFC 8441 WebSocket connect requires HTTP/2",
        )
    if method != Method.CONNECT:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "RFC 8441 WebSocket connect requires CONNECT",
        )
    var proto_ok = False
    if case .some(ep_ptr) = extensions.get[H2ExtendedConnectProtocol]():
        proto_ok = ascii_eq_ignore_case(ep_ptr[].value.as_span(), "websocket")
    if not proto_ok:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "missing RFC 8441 :protocol=websocket extension",
        )
    var ver_ok = False
    if case .some(ver_sp) = headers.get_span(HeaderId.SEC_WEBSOCKET_VERSION):
        ver_ok = trim_ows(ver_sp) == "13".as_bytes()
    if not ver_ok:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "expected Sec-WebSocket-Version: 13",
        )
    var protos = _parse_protocol_list(headers)
    var neg_deflate = negotiate_server_permessage_deflate(
        headers, deflate_config
    )
    return WsServerHandshake(
        is_h2=True,
        key=String(),
        accept=String(),
        requested_protocols=protos^,
        negotiated_deflate=neg_deflate,
    )


# ===-----------------------------------------------------------------------===#
# WsTransportMode, WsClientConfig, WsClient, ws_connect
# ===-----------------------------------------------------------------------===#


struct WsTransportMode(
    Copyable, Defaultable, Equatable, Send, TrivialRegisterPassable, Writable
):
    """Transport selection mode for `WsClient.connect`."""

    var code: UInt8

    comptime H1_ONLY = Self(0)
    comptime H2_ONLY = Self(1)
    comptime H2_THEN_H1 = Self(2)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def __init__(out self, code: UInt8):
        self.code = code

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.code == other.code

    def write_to(self, mut writer: Some[Writer]):
        if self.code == 0:
            writer.write("H1_ONLY")
        elif self.code == 1:
            writer.write("H2_ONLY")
        else:
            writer.write("H2_THEN_H1")


struct WsClientConfig(Copyable, Defaultable, Deinitable, Movable, Send):
    """Configuration for `WsClient` (H1.1 `101` and RFC 8441 H2 Extended CONNECT).
    """

    var ws: WsConfig
    var connect_timeout: Duration
    var handshake_timeout: Duration
    var transport_mode: WsTransportMode
    var protocols: List[String]
    var extra_headers: HeaderMap
    var tls_connector: Optional[TlsConnector]
    var h1_tls_connector: Optional[TlsConnector]
    var dns_nameserver: Optional[SockAddr]
    var h1_limits: LimitsConfig
    var h2_settings: H2SettingsConfig

    def __init__(
        out self,
        ws: WsConfig = WsConfig(),
        connect_timeout: Duration = Duration.secs(10),
        handshake_timeout: Duration = Duration.secs(10),
        transport_mode: WsTransportMode = WsTransportMode.H1_ONLY,
        var protocols: List[String] = List[String](),
        var extra_headers: HeaderMap = HeaderMap(),
        var tls_connector: Optional[TlsConnector] = None,
        var h1_tls_connector: Optional[TlsConnector] = None,
        dns_nameserver: Optional[SockAddr] = None,
        h1_limits: LimitsConfig = LimitsConfig(),
        h2_settings: H2SettingsConfig = H2SettingsConfig(),
    ):
        self.ws = ws
        self.connect_timeout = connect_timeout
        self.handshake_timeout = handshake_timeout
        self.transport_mode = transport_mode
        self.protocols = protocols^
        self.extra_headers = extra_headers^
        self.tls_connector = tls_connector^
        self.h1_tls_connector = h1_tls_connector^
        self.dns_nameserver = dns_nameserver.copy()
        self.h1_limits = h1_limits
        self.h2_settings = h2_settings

    def __init__(out self, *, copy: Self):
        self.ws = copy.ws
        self.connect_timeout = copy.connect_timeout
        self.handshake_timeout = copy.handshake_timeout
        self.transport_mode = copy.transport_mode
        self.protocols = copy.protocols.copy()
        self.extra_headers = copy.extra_headers.copy()
        self.tls_connector = copy.tls_connector.copy()
        self.h1_tls_connector = copy.h1_tls_connector.copy()
        self.dns_nameserver = copy.dns_nameserver.copy()
        self.h1_limits = copy.h1_limits
        self.h2_settings = copy.h2_settings

    def __init__(out self, *, deinit move: Self):
        self.ws = move.ws
        self.connect_timeout = move.connect_timeout
        self.handshake_timeout = move.handshake_timeout
        self.transport_mode = move.transport_mode
        self.protocols = move.protocols^
        self.extra_headers = move.extra_headers^
        self.tls_connector = move.tls_connector^
        self.h1_tls_connector = move.h1_tls_connector^
        self.dns_nameserver = move.dns_nameserver^
        self.h1_limits = move.h1_limits
        self.h2_settings = move.h2_settings


def _compute_deadline_ns[
    I: Io
](mut io: I, timeout: Optional[Duration]) -> Optional[UInt64]:
    if case .some(dur) = timeout:
        var ns = dur.as_ns()
        if ns == 0:
            return None
        var now = io.io_now_ns()
        return Optional(now + ns if UInt64.max - now > ns else UInt64.max)
    return None


def _remaining_timeout[
    I: Io
](mut io: I, deadline_ns: Optional[UInt64]) raises WsError -> Optional[
    Duration
]:
    if case .some(dl) = deadline_ns:
        var now = io.io_now_ns()
        if now >= dl:
            raise WsError.simple(
                WsErrorCode.TIMEOUT, "websocket connect timed out"
            )
        return Optional(Duration.ns(dl - now))
    return None


@inline(.always)
def _deadline_expired[I: Io](mut io: I, deadline_ns: Optional[UInt64]) -> Bool:
    if case .some(dl) = deadline_ns:
        return io.io_now_ns() >= dl
    return False


@inline(.always)
def _per_addr_connect_timeout(
    remaining: Optional[Duration], remaining_addrs: Int
) -> Optional[Duration]:
    """Splits remaining connect timeout budget fairly across `remaining_addrs`.

    Prevents an unresponsive first address (`addrs[0]`) from consuming 100% of
    `connect_timeout` while ensuring the final address receives the full
    remaining budget and total elapsed time never exceeds the overall deadline.
    """
    if case .some(dur) = remaining:
        if remaining_addrs <= 1:
            return Optional(dur)
        var rem_ns = dur.as_ns()
        if rem_ns == 0:
            return Optional(Duration.ns(0))
        var share = rem_ns // UInt64(remaining_addrs)
        if share == 0:
            share = UInt64(1)
        return Optional(Duration.ns(share))
    return None


def _parse_ws_url(
    url: StringSpan,
) raises WsError -> Tuple[Bool, String, UInt16, String, String]:
    """Parses `ws://` / `wss://` (or `http://` / `https://`) URL into `(is_tls, host, port, authority, path_and_query)`.
    """
    var uri: Uri
    try:
        uri = Uri.parse(Bytes.copy_from(url.as_bytes()))
    except err:
        raise WsError.from_http_error(err, "invalid websocket URL")

    var sch = uri.scheme_span()
    var is_tls: Bool
    if ascii_eq_ignore_case(sch, "wss") or ascii_eq_ignore_case(sch, "https"):
        is_tls = True
    elif ascii_eq_ignore_case(sch, "ws") or ascii_eq_ignore_case(sch, "http"):
        is_tls = False
    else:
        raise WsError.simple(
            WsErrorCode.INVALID_URI,
            "websocket URL scheme must be ws:// or wss://",
        )

    var host = uri.normalized_host()
    if host.byte_length() == 0:
        raise WsError.simple(
            WsErrorCode.INVALID_URI, "websocket URL missing host"
        )
    var default_port = UInt16(443) if is_tls else UInt16(80)
    var port = uri.port().or_else(default_port)
    var auth_b = uri.authority()
    var authority = (
        String(from_utf8_lossy=auth_b.as_span()) if len(auth_b) > 0 else host
    )
    var pq_b = uri.path_and_query()
    var pq = String(from_utf8_lossy=pq_b.as_span()) if len(
        pq_b
    ) > 0 else String("/")
    return (is_tls, host^, port, authority^, pq^)


def _build_default_ws_tls_connector(
    mode: WsTransportMode,
) raises WsError -> TlsConnector:
    var alpn = List[String]()
    if mode == WsTransportMode.H2_ONLY:
        alpn.append(String("h2"))
    elif mode == WsTransportMode.H2_THEN_H1:
        alpn.append(String("h2"))
        alpn.append(String("http/1.1"))
    else:
        alpn.append(String("http/1.1"))
    var tls_cfg = TlsConfig(alpn_protocols=alpn^)
    var client_cfg = TlsClientConfig(
        tls_config=tls_cfg^,
        session_cache=SessionCacheConfig(mode=SessionCacheMode.SHARD_LOCAL),
    )
    try:
        return TlsConnector(client_cfg^)
    except err:
        raise WsError.simple(
            WsErrorCode.INVALID_CONFIG,
            "failed to build default WebSocket TlsConnector",
        )


def _dial_ws_stream[
    I: Io
](
    mut io: I,
    is_tls: Bool,
    host: String,
    port: UInt16,
    config: WsClientConfig,
    ref cached_tls: Optional[TlsConnector],
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises WsError -> MaybeTlsStream[TcpStream]:
    var rem_dns = _remaining_timeout(io, deadline_ns)
    var addrs: List[SockAddr]
    try:
        if case .some(ns) = config.dns_nameserver:
            var resolver = AsyncDnsResolver(ns)
            addrs = resolver.resolve_with(
                io, host, port, timeout=rem_dns, stop_token=stop_token
            )
        else:
            addrs = resolve_host_with(
                io, host, port, timeout=rem_dns, stop_token=stop_token
            )
    except err:
        raise WsError.from_io_error(err, "websocket DNS resolution failed")

    if len(addrs) == 0:
        raise WsError.simple(
            WsErrorCode.IO, "websocket DNS resolution returned no addresses"
        )

    var n_addrs = len(addrs)
    if is_tls:
        guard case .some(ref connector) = cached_tls else:
            raise WsError.simple(
                WsErrorCode.INVALID_CONFIG,
                "missing cached WebSocket TlsConnector",
            )

        var last_tls = TlsError.from_io_error(IoError.CONNREFUSED)
        for i in range(n_addrs):
            if stop_token.stop_requested():
                raise WsError.simple(
                    WsErrorCode.CANCELED, "websocket TLS dial stopped"
                )
            var rem = _remaining_timeout(io, deadline_ns)
            var attempt_timeout = _per_addr_connect_timeout(rem, n_addrs - i)
            try:
                var tls = connector.connect_addr(
                    io,
                    addrs[i],
                    host,
                    timeout=attempt_timeout,
                    stop_token=stop_token,
                )
                return MaybeTlsStream[TcpStream].tls(tls^)
            except err:
                last_tls = err
                if err == TlsError.from_io_error(IoError.STOPPED):
                    raise WsError.simple(
                        WsErrorCode.CANCELED,
                        "websocket TLS handshake canceled",
                    )
                if err == TlsError.from_io_error(IoError.TIMED_OUT):
                    if i + 1 >= n_addrs or _deadline_expired(io, deadline_ns):
                        raise WsError.simple(
                            WsErrorCode.TIMEOUT,
                            "websocket TLS connect timed out",
                        )
        if last_tls == TlsError.from_io_error(IoError.TIMED_OUT):
            raise WsError.simple(
                WsErrorCode.TIMEOUT, "websocket TLS connect timed out"
            )
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED, "websocket TLS connect failed"
        )

    var last_io = IoError.CONNREFUSED
    for i in range(n_addrs):
        if stop_token.stop_requested():
            raise WsError.simple(WsErrorCode.CANCELED, "websocket dial stopped")
        var rem = _remaining_timeout(io, deadline_ns)
        var attempt_timeout = _per_addr_connect_timeout(rem, n_addrs - i)
        try:
            var tcp = TcpStream.connect_with(
                io, addrs[i], attempt_timeout, stop_token
            )
            return MaybeTlsStream[TcpStream].plain(tcp^)
        except err:
            last_io = err
            if err == IoError.STOPPED:
                raise WsError.from_io_error(err, "websocket TCP connect failed")
            if err == IoError.TIMED_OUT:
                if i + 1 >= n_addrs or _deadline_expired(io, deadline_ns):
                    raise WsError.from_io_error(
                        err, "websocket TCP connect failed"
                    )
    raise WsError.from_io_error(last_io, "websocket TCP connect failed")


def _validate_selected_protocol(
    resp: Response, offered: List[String]
) raises WsError -> Optional[String]:
    var vals = List[Bytes]()
    resp.headers.get_all_into(HeaderId.SEC_WEBSOCKET_PROTOCOL, vals)
    if len(vals) == 0:
        return None
    if len(vals) > 1:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "server returned duplicate Sec-WebSocket-Protocol headers",
        )
    var sel_sp = trim_ows(vals[0].as_span())
    if len(sel_sp) == 0:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "server returned empty Sec-WebSocket-Protocol header",
        )
    for b_idx in range(len(sel_sp)):
        if sel_sp[b_idx] == UInt8(ord(",")):
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "server returned multiple Sec-WebSocket-Protocol values",
            )
    if len(offered) == 0:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "server returned unrequested Sec-WebSocket-Protocol",
        )
    for i in range(len(offered)):
        if sel_sp == offered[i].as_bytes():
            return Optional(offered[i])
    raise WsError.simple(
        WsErrorCode.HANDSHAKE_FAILED,
        "server selected unoffered Sec-WebSocket-Protocol",
    )


def _append_common_ws_headers(
    mut hdrs: HeaderMap, config: WsClientConfig
) raises WsError:
    try:
        for i in range(len(config.extra_headers)):
            var entry = config.extra_headers.entry_at(i)
            hdrs.append(entry.name_bytes(), entry.value.copy())
        hdrs.append(HeaderId.SEC_WEBSOCKET_VERSION, Bytes.from_static("13"))
        var n_protos = len(config.protocols)
        if n_protos == 1:
            hdrs.append(
                HeaderId.SEC_WEBSOCKET_PROTOCOL,
                Bytes.copy_from(config.protocols[0].as_bytes()),
            )
        elif n_protos > 1:
            var total_len = (n_protos - 1) * 2
            for i in range(n_protos):
                total_len += config.protocols[i].byte_length()
            var buf = BytesMut(capacity=total_len)
            for i in range(n_protos):
                if i > 0:
                    buf.extend(StringSpan(", ").as_bytes())
                buf.extend(config.protocols[i].as_bytes())
            hdrs.append(
                HeaderId.SEC_WEBSOCKET_PROTOCOL,
                buf^.freeze(),
            )
    except err:
        raise WsError.from_http_error(err, "invalid WebSocket request header")
    if config.ws.permessage_deflate.enabled:
        var offer = format_client_permessage_deflate_offer(
            config.ws.permessage_deflate
        )
        try:
            hdrs.append(
                HeaderId.SEC_WEBSOCKET_EXTENSIONS,
                Bytes.copy_from(offer.as_bytes()),
            )
        except err:
            raise WsError.from_http_error(
                err, "invalid Sec-WebSocket-Extensions header"
            )


struct WsClient(Copyable, Defaultable, Deinitable, Movable, Send):
    """RFC 6455 + RFC 7692 + RFC 8441 WebSocket client over H1.1 `101` and HTTP/2 Extended CONNECT.

    Caches a shard-local `TlsConnector` (with `SessionCacheMode.SHARD_LOCAL`)
    lazily on first `wss://` connect so repeated connections reuse the `SSL_CTX`,
    root CA store, and TLS session resumption cache. Copying a `WsClient` resets
    the shard-local cache so each shard isolates its own lock-free session cache.
    """

    var config: WsClientConfig
    var _cached_tls: Optional[TlsConnector]
    var _cached_h1_tls: Optional[TlsConnector]
    var _tls_connector_builds: UInt64

    def __init__(out self, var config: WsClientConfig = WsClientConfig()):
        self.config = config^
        self._cached_tls = None
        self._cached_h1_tls = None
        self._tls_connector_builds = UInt64(0)

    def __init__(out self, *, copy: Self):
        self.config = copy.config.copy()
        self._cached_tls = None
        self._cached_h1_tls = None
        self._tls_connector_builds = UInt64(0)

    def __init__(out self, *, deinit move: Self):
        self.config = move.config^
        self._cached_tls = move._cached_tls^
        self._cached_h1_tls = move._cached_h1_tls^
        self._tls_connector_builds = move._tls_connector_builds

    @inline(.always)
    def has_cached_tls(self) -> Bool:
        return Bool(self._cached_tls) or Bool(self._cached_h1_tls)

    @inline(.always)
    def tls_connector_builds(self) -> UInt64:
        return self._tls_connector_builds

    @inline(.always)
    def tls_session_cache_len(self) -> Int:
        var n = 0
        if case .some(ref c) = self._cached_tls:
            n += c.cache_len()
        if case .some(ref c1) = self._cached_h1_tls:
            n += c1.cache_len()
        return n

    def clear_tls_cache(mut self):
        self._cached_tls = None
        self._cached_h1_tls = None

    def _ensure_cached_tls(mut self, force_h1_alpn: Bool) raises WsError:
        if force_h1_alpn:
            if self._cached_h1_tls:
                return
            if case .some(ref h1_c) = self.config.h1_tls_connector:
                try:
                    self._cached_h1_tls = Optional(
                        h1_c.with_shard_local_cache()
                    )
                except:
                    raise WsError.simple(
                        WsErrorCode.INVALID_CONFIG,
                        "failed cloning shard-local H1 TlsConnector",
                    )
                self._tls_connector_builds += 1
                return
            if Bool(self.config.tls_connector):
                self._ensure_cached_tls(force_h1_alpn=False)
                return
            self._cached_h1_tls = Optional(
                _build_default_ws_tls_connector(WsTransportMode.H1_ONLY)
            )
            self._tls_connector_builds += 1
            return

        if self._cached_tls:
            return
        if case .some(ref c) = self.config.tls_connector:
            try:
                self._cached_tls = Optional(c.with_shard_local_cache())
            except:
                raise WsError.simple(
                    WsErrorCode.INVALID_CONFIG,
                    "failed cloning shard-local TlsConnector",
                )
            self._tls_connector_builds += 1
            return
        self._cached_tls = Optional(
            _build_default_ws_tls_connector(self.config.transport_mode)
        )
        self._tls_connector_builds += 1

    def connect_h1_on[
        I: Io
    ](
        self,
        mut io: I,
        var conn: ClientConnection,
        authority: StringSpan,
        path_and_query: StringSpan,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> WebSocket:
        """Performs RFC 6455 HTTP/1.1 `101 Switching Protocols` upgrade on an existing H1 `ClientConnection`.
        """
        var nonce = Array[UInt8, 16](fill=UInt8(0))
        try:
            io.io_fill_random(Span(nonce))
        except err:
            conn^.abort(io)
            raise WsError.from_io_error(
                err, "failed generating Sec-WebSocket-Key"
            )
        var key_str = base64_encode(Span(nonce))
        var expected_accept = compute_ws_accept(key_str.as_bytes())

        var uri: Uri
        try:
            uri = Uri.parse(Bytes.copy_from(path_and_query.as_bytes()))
        except err:
            conn^.abort(io)
            raise WsError.from_http_error(err, "invalid websocket request path")

        var hdrs = HeaderMap()
        try:
            hdrs.append(HeaderId.HOST, Bytes.copy_from(authority.as_bytes()))
            hdrs.append(HeaderId.UPGRADE, Bytes.from_static("websocket"))
            hdrs.append(HeaderId.CONNECTION, Bytes.from_static("Upgrade"))
            hdrs.append(
                HeaderId.SEC_WEBSOCKET_KEY,
                Bytes.copy_from(key_str.as_bytes()),
            )
        except err:
            conn^.abort(io)
            raise WsError.from_http_error(
                err, "failed building WebSocket upgrade headers"
            )
        try:
            _append_common_ws_headers(hdrs, self.config)
        except err:
            conn^.abort(io)
            raise err^

        var req = Request(
            method=Method.GET,
            uri=uri^,
            version=Version.HTTP_1_1,
            headers=hdrs^,
        )
        var resp: Response
        var upg_opt: Optional[UpgradedIo]
        try:
            resp, upg_opt = conn^.send_upgrade(
                io,
                req^,
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            raise WsError.from_http_error(
                err, "HTTP/1.1 WebSocket upgrade failed"
            )

        if resp.status != StatusCode.SWITCHING_PROTOCOLS or not Bool(upg_opt):
            if upg_opt:
                upg_opt.unsafe_take().abort(io)
            raise WsError(
                code=WsErrorCode.HANDSHAKE_FAILED,
                message="server rejected WebSocket upgrade",
                http_status=Optional(resp.status.as_u16()),
            )
        var upgraded = upg_opt.unsafe_take()

        var up_ok = False
        if case .some(up_sp) = resp.headers.get_span(HeaderId.UPGRADE):
            up_ok = ascii_eq_ignore_case(trim_ows(up_sp), "websocket")
        if not up_ok or not _header_contains_token_ci(
            resp.headers, HeaderId.CONNECTION, "upgrade"
        ):
            upgraded^.abort(io)
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "invalid Upgrade/Connection headers in 101 response",
            )

        var accept_ok = False
        if case .some(acc_sp) = resp.headers.get_span(
            HeaderId.SEC_WEBSOCKET_ACCEPT
        ):
            var acc_trim = trim_ows(acc_sp)
            accept_ok = constant_time_eq(acc_trim, expected_accept.as_bytes())
        if not accept_ok:
            upgraded^.abort(io)
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "Sec-WebSocket-Accept mismatch",
            )

        var selected_proto: Optional[String]
        var neg_deflate: Optional[NegotiatedPerMessageDeflate]
        try:
            selected_proto = _validate_selected_protocol(
                resp, self.config.protocols
            )
            neg_deflate = parse_server_permessage_deflate_response(
                resp.headers, self.config.ws.permessage_deflate
            )
        except err:
            upgraded^.abort(io)
            raise err^

        return WebSocket.from_upgraded(
            upgraded^,
            config=self.config.ws,
            stop_token=stop_token,
            protocol=selected_proto^,
            is_server=False,
            negotiated_deflate=neg_deflate,
        )

    def _build_h2_connect_request(
        self, authority: StringSpan, path_and_query: StringSpan
    ) raises WsError -> Request:
        var uri: Uri
        try:
            uri = Uri.parse(Bytes.copy_from(path_and_query.as_bytes()))
        except err:
            raise WsError.from_http_error(err, "invalid websocket request path")
        var hdrs = HeaderMap()
        try:
            hdrs.append(HeaderId.HOST, Bytes.copy_from(authority.as_bytes()))
        except err:
            raise WsError.from_http_error(err, "invalid authority header")
        _append_common_ws_headers(hdrs, self.config)
        return Request(
            method=Method.CONNECT,
            uri=uri^,
            version=Version.HTTP_2_0,
            headers=hdrs^,
        )

    def _finish_h2_connect[
        I: Io
    ](
        self,
        mut io: I,
        resp: Response,
        var stream_opt: Optional[H2StreamIo],
        stop_token: StopToken,
    ) raises WsError -> WebSocket:
        if not resp.status.is_success() or not Bool(stream_opt):
            if stream_opt:
                stream_opt.unsafe_take().abort(io)
            raise WsError(
                code=WsErrorCode.HANDSHAKE_FAILED,
                message="server rejected RFC 8441 WebSocket Extended CONNECT",
                http_status=Optional(resp.status.as_u16()),
            )
        var stream_io = stream_opt.unsafe_take()
        var selected_proto: Optional[String]
        var neg_deflate: Optional[NegotiatedPerMessageDeflate]
        try:
            selected_proto = _validate_selected_protocol(
                resp, self.config.protocols
            )
            neg_deflate = parse_server_permessage_deflate_response(
                resp.headers, self.config.ws.permessage_deflate
            )
        except err:
            stream_io^.abort(io)
            raise err^
        return WebSocket.from_h2_stream(
            stream_io^,
            config=self.config.ws,
            stop_token=stop_token,
            protocol=selected_proto^,
            is_server=False,
            negotiated_deflate=neg_deflate,
        )

    def connect_h2_on[
        I: Io
    ](
        self,
        mut io: I,
        mut conn: ClientConnection,
        authority: StringSpan,
        path_and_query: StringSpan,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> WebSocket:
        """Opens an RFC 8441 WebSocket stream multiplexed onto a caller-owned HTTP/2 `ClientConnection`.
        """
        var supported: Bool
        try:
            supported = conn.wait_peer_settings(
                io,
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            raise WsError.from_http_error(
                err, "failed awaiting HTTP/2 SETTINGS"
            )
        if not supported:
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1",
            )
        var req = self._build_h2_connect_request(authority, path_and_query)
        var resp: Response
        var stream_opt: Optional[H2StreamIo]
        try:
            resp, stream_opt = conn.open_extended_connect(
                io,
                req^,
                "websocket",
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            raise WsError.from_http_error(
                err, "RFC 8441 Extended CONNECT failed"
            )
        return self._finish_h2_connect(io, resp, stream_opt^, stop_token)

    def connect_h2_on[
        I: Io, origin: MutOrigin
    ](
        self,
        mut io: I,
        mut conn: ClientConnectionHandle[origin],
        authority: StringSpan,
        path_and_query: StringSpan,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> WebSocket:
        """Opens an RFC 8441 WebSocket stream multiplexed onto a scoped `ClosingClientConnection` handle.
        """
        var supported: Bool
        try:
            supported = conn.wait_peer_settings(
                io,
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            raise WsError.from_http_error(
                err, "failed awaiting HTTP/2 SETTINGS"
            )
        if not supported:
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1",
            )
        var req = self._build_h2_connect_request(authority, path_and_query)
        var resp: Response
        var stream_opt: Optional[H2StreamIo]
        try:
            resp, stream_opt = conn.open_extended_connect(
                io,
                req^,
                "websocket",
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            raise WsError.from_http_error(
                err, "RFC 8441 Extended CONNECT failed"
            )
        return self._finish_h2_connect(io, resp, stream_opt^, stop_token)

    def connect_h2_owned[
        I: Io
    ](
        self,
        mut io: I,
        var conn: ClientConnection,
        authority: StringSpan,
        path_and_query: StringSpan,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> WebSocket:
        """Consumes an HTTP/2 `ClientConnection` and opens an RFC 8441 WebSocket owning the H2 connection lifetime.
        """
        var supported: Bool
        try:
            supported = conn.wait_peer_settings(
                io,
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            conn^.abort(io)
            raise WsError.from_http_error(
                err, "failed awaiting HTTP/2 SETTINGS"
            )
        if not supported:
            conn^.close(io)
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1",
            )
        var req: Request
        try:
            req = self._build_h2_connect_request(authority, path_and_query)
        except err:
            conn^.abort(io)
            raise err^
        var resp: Response
        var stream_opt: Optional[H2StreamIo]
        try:
            resp, stream_opt = conn^.into_extended_connect(
                io,
                req^,
                "websocket",
                timeout=Optional(self.config.handshake_timeout),
                stop_token=stop_token,
            )
        except err:
            raise WsError.from_http_error(
                err, "RFC 8441 Extended CONNECT failed"
            )
        return self._finish_h2_connect(io, resp, stream_opt^, stop_token)

    def _dial_stream_cached[
        I: Io
    ](
        mut self,
        mut io: I,
        is_tls: Bool,
        host: String,
        port: UInt16,
        force_h1_alpn: Bool,
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
    ) raises WsError -> MaybeTlsStream[TcpStream]:
        if is_tls:
            self._ensure_cached_tls(force_h1_alpn)
            if force_h1_alpn and Bool(self._cached_h1_tls):
                return _dial_ws_stream(
                    io,
                    True,
                    host,
                    port,
                    self.config,
                    self._cached_h1_tls,
                    deadline_ns,
                    stop_token,
                )
            return _dial_ws_stream(
                io,
                True,
                host,
                port,
                self.config,
                self._cached_tls,
                deadline_ns,
                stop_token,
            )
        return _dial_ws_stream(
            io,
            False,
            host,
            port,
            self.config,
            self._cached_tls,
            deadline_ns,
            stop_token,
        )

    def connect[
        I: Io
    ](
        mut self,
        mut io: I,
        url: StringSpan,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> WebSocket:
        """Connects to a `ws://` or `wss://` endpoint over H1.1 `101` or RFC 8441 H2 Extended CONNECT.
        """
        var is_tls, host, port, authority, path_and_query = _parse_ws_url(url)
        var deadline_ns = _compute_deadline_ns(
            io, Optional(self.config.connect_timeout)
        )
        var stream = self._dial_stream_cached(
            io,
            is_tls,
            host,
            port,
            force_h1_alpn=False,
            deadline_ns=deadline_ns,
            stop_token=stop_token,
        )

        var use_h2 = False
        if self.config.transport_mode == WsTransportMode.H2_ONLY:
            if is_tls:
                var alpn_h2 = False
                if case .some(proto) = stream.selected_alpn():
                    alpn_h2 = proto == "h2"
                if not alpn_h2:
                    stream^.abort(io)
                    raise WsError.simple(
                        WsErrorCode.HANDSHAKE_FAILED,
                        "H2_ONLY WebSocket client requires ALPN h2",
                    )
            use_h2 = True
        elif self.config.transport_mode == WsTransportMode.H2_THEN_H1:
            if is_tls:
                if case .some(proto) = stream.selected_alpn():
                    use_h2 = proto == "h2"

        if use_h2:
            var h2_conn: ClientConnection
            try:
                h2_conn = ClientConnection.handshake_h2(
                    io,
                    stream^,
                    config=self.config.h2_settings.to_h2_config(),
                    is_https=is_tls,
                )
            except err:
                raise WsError.from_http_error(
                    err, "HTTP/2 client handshake failed"
                )
            var supported: Bool
            try:
                supported = h2_conn.wait_peer_settings(
                    io,
                    timeout=Optional(self.config.handshake_timeout),
                    stop_token=stop_token,
                )
            except err:
                h2_conn^.abort(io)
                raise WsError.from_http_error(
                    err, "failed awaiting HTTP/2 SETTINGS"
                )
            if not supported:
                h2_conn^.close(io)
                if self.config.transport_mode == WsTransportMode.H2_THEN_H1:
                    # Fallback cleanly to HTTP/1.1 upgrade
                    var h1_stream = self._dial_stream_cached(
                        io,
                        is_tls,
                        host,
                        port,
                        force_h1_alpn=True,
                        deadline_ns=deadline_ns,
                        stop_token=stop_token,
                    )
                    if is_tls:
                        if case .some(alpn) = h1_stream.selected_alpn():
                            if alpn == "h2":
                                h1_stream^.abort(io)
                                raise WsError.simple(
                                    WsErrorCode.INVALID_CONFIG,
                                    (
                                        "H2_THEN_H1 fallback negotiated ALPN"
                                        " h2 again; configure"
                                        " WsClientConfig.h1_tls_connector with"
                                        " http/1.1 ALPN"
                                    ),
                                )
                    var h1_conn = ClientConnection.handshake_h1(
                        io,
                        h1_stream^,
                        limits=self.config.h1_limits.to_h1_limits(),
                    )
                    return self.connect_h1_on(
                        io,
                        h1_conn^,
                        authority,
                        path_and_query,
                        stop_token=stop_token,
                    )
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    (
                        "server did not advertise"
                        " SETTINGS_ENABLE_CONNECT_PROTOCOL=1"
                    ),
                )
            var req: Request
            try:
                req = self._build_h2_connect_request(authority, path_and_query)
            except err:
                h2_conn^.abort(io)
                raise err^
            var resp: Response
            var stream_opt: Optional[H2StreamIo]
            try:
                resp, stream_opt = h2_conn^.into_extended_connect(
                    io,
                    req^,
                    "websocket",
                    timeout=Optional(self.config.handshake_timeout),
                    stop_token=stop_token,
                )
            except err:
                raise WsError.from_http_error(
                    err, "RFC 8441 Extended CONNECT failed"
                )
            return self._finish_h2_connect(io, resp, stream_opt^, stop_token)

        if is_tls:
            if case .some(alpn) = stream.selected_alpn():
                if alpn == "h2":
                    stream^.abort(io)
                    raise WsError.simple(
                        WsErrorCode.INVALID_CONFIG,
                        (
                            "HTTP/1.1 WebSocket path negotiated ALPN h2;"
                            " configure an http/1.1 TlsConnector"
                        ),
                    )
        var h1_conn = ClientConnection.handshake_h1(
            io,
            stream^,
            limits=self.config.h1_limits.to_h1_limits(),
        )
        return self.connect_h1_on(
            io,
            h1_conn^,
            authority,
            path_and_query,
            stop_token=stop_token,
        )


def ws_connect[
    I: Io
](
    mut io: I,
    url: StringSpan,
    var config: WsClientConfig = WsClientConfig(),
    stop_token: StopToken = StopToken(),
) raises WsError -> WebSocket:
    """Convenience function connecting to `ws://` or `wss://` with `WsClient`.
    """
    var cli = WsClient(config^)
    return cli.connect(io, url, stop_token=stop_token)
