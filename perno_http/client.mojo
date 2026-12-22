"""High-level pooled `HttpClient` and direct `ClientConnection` APIs.

Provides:
  - `HttpClient`: shard-local HTTP/1.1 + HTTP/2 pooled client implementing
    `perno.service.Service`, with opt-in RFC-compliant redirect handling
    (`RedirectPolicy.NONE` by default) and `ClosingClient` linear lifecycle guard.
  - `ClientConnection`: direct single-connection driver over HTTP/1.1 or HTTP/2
    without DNS resolution or pooling, with `ClosingClientConnection` linear guard.
"""

from std.memory import ImmPointer, MutPointer, Pointer

from perno import Duration, StopToken, TcpStream
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Io
from perno_http._compat import forget_deinit
from perno_http.body import Body
from perno_http.client_pool import ClientPool, PoolKey, RedirectPolicy
from perno_http.cookie_jar import CookieJar
from perno_http.error import HttpError, HttpErrorCode
from perno_http.h1_client import H1ClientConn, _H1ClientBox
from perno_http.h2_client import H2ClientConn, H2StreamIo, _H2ClientCore
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.spi.h1_codec import H1Limits
from perno_http.spi.h2_codec import H2Config
from perno_http.status import StatusCode
from perno_http.upgrade import UpgradedIo
from perno_http.uri import Uri
from perno_http.version import Version
from perno_tls import MaybeTlsStream


# ===-----------------------------------------------------------------------===#
# Redirect Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_redirect_status(status: StatusCode) -> Bool:
    var code = status.as_u16()
    return (
        code == UInt16(301)
        or code == UInt16(302)
        or code == UInt16(303)
        or code == UInt16(307)
        or code == UInt16(308)
    )


def _strip_body_headers(mut headers: HeaderMap):
    _ = headers.remove(HeaderId.CONTENT_LENGTH)
    _ = headers.remove(HeaderId.CONTENT_TYPE)
    _ = headers.remove(HeaderId.TRANSFER_ENCODING)


def _attach_cookie_header(mut headers: HeaderMap, var jar_cookie: Bytes):
    """Attaches `jar_cookie`, merging with any existing manual `Cookie` header per RFC 6265 §5.4.
    """
    if not headers.contains(HeaderId.COOKIE):
        headers.append_validated(HeaderId.COOKIE, Bytes(), jar_cookie^)
        return
    var merged = BytesMut(capacity=len(jar_cookie) + 64)
    var first = True
    for i in range(len(headers)):
        ref e = headers[i]
        if e.id == HeaderId.COOKIE and len(e.value) > 0:
            if not first:
                merged.extend("; ".as_bytes())
            merged.extend(e.value_span())
            first = False
    if not first:
        merged.extend("; ".as_bytes())
    merged.extend(jar_cookie.as_span())
    _ = headers.remove(HeaderId.COOKIE)
    headers.append_validated(HeaderId.COOKIE, Bytes(), merged^.freeze())


def _drain_redirect_response[
    I: Io
](
    mut io: I,
    var resp: Response,
    max_bytes: Int = 65536,
    stop_token: StopToken = StopToken(),
):
    try:
        var body = resp.take_body()
        _ = body^.drain(io, max_bytes=max_bytes, stop_token=stop_token)
    except:
        pass


# ===-----------------------------------------------------------------------===#
# HttpClient & ClosingClient / ClientHandle
# ===-----------------------------------------------------------------------===#


struct HttpClient(
    not Deinitable else (
        "HttpClient must be closed with .close(io) or .closing(io)"
    ),
    Movable,
    Service,
):
    """Shard-local pooled HTTP/1.1 + HTTP/2 client implementing `Service`."""

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _pool: ClientPool
    var redirect_policy: RedirectPolicy
    var _cookie_jar: Optional[CookieJar]

    def __init__(
        out self,
        var pool: ClientPool,
        redirect_policy: RedirectPolicy = RedirectPolicy.NONE,
        var cookie_jar: Optional[CookieJar] = None,
    ):
        self._pool = pool^
        self.redirect_policy = redirect_policy
        self._cookie_jar = cookie_jar^

    @inline(.always)
    def has_cookie_jar(self) -> Bool:
        return Bool(self._cookie_jar)

    @inline(.always)
    def cookie_jar(
        ref self,
    ) -> Optional[ImmPointer[CookieJar, ImmOrigin(origin_of(self))]]:
        if self._cookie_jar:
            return Optional(
                Pointer(to=self._cookie_jar.value())
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
            )
        return None

    @inline(.always)
    def cookie_jar_mut(
        mut self,
    ) -> Optional[MutPointer[CookieJar, origin_of(self)]]:
        if self._cookie_jar:
            return Optional(
                Pointer(to=self._cookie_jar.value()).unsafe_origin_cast[
                    origin_of(self)
                ]()
            )
        return None

    @inline(.always)
    def total_conns(self) -> Int:
        return self._pool.total_conns()

    @inline(.always)
    def idle_count_for(self, key: PoolKey) -> Int:
        return self._pool.idle_count_for(key)

    @inline(.always)
    def active_h2_count_for(self, key: PoolKey) -> Int:
        return self._pool.active_h2_count_for(key)

    @inline(.always)
    def reap_expired[I: Io](mut self, mut io: I):
        self._pool.reap_expired(io)

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        """Dispatches an HTTP request through the pool, applying optional `CookieJar` and redirects.
        """
        if not self.redirect_policy.is_follow():
            if not self._cookie_jar:
                return self._pool.send(io, req^, stop_token)
            return self._send_with_jar(io, req^, stop_token)
        return self._send_with_redirects(io, req^, stop_token)

    @inline(.never)
    def _send_with_jar[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        stop_token: StopToken,
    ) raises HttpError -> Response:
        var req_uri = req.uri.copy()
        var now_ns = io.io_wall_now_ns()
        if case .some(var jar_hdr) = (
            self._cookie_jar.value().cookie_header_for(req_uri, now_ns)
        ):
            _attach_cookie_header(req.headers, jar_hdr^)
        var resp = self._pool.send(io, req^, stop_token)
        _ = self._cookie_jar.value().store_from_headers(
            req_uri, resp.headers, io.io_wall_now_ns()
        )
        return resp^

    @staticmethod
    @inline(.never)
    def _build_redirect_next_request(
        status_code: UInt16,
        prev_origin: PoolKey,
        prev_uri: Uri,
        prev_method: Method,
        prev_version: Version,
        var prev_headers: HeaderMap,
        var prev_body_opt: Optional[Body],
        location: Span[UInt8, _],
        allow_https_downgrade: Bool,
    ) raises HttpError -> Request:
        var next_uri = prev_uri.resolve(location)
        var next_origin = PoolKey.from_uri(next_uri)

        if (
            prev_origin.is_https
            and not next_origin.is_https
            and not allow_https_downgrade
        ):
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI,
                "refusing unsafe https to http redirect downgrade",
            )

        var next_headers = prev_headers^
        _ = next_headers.remove(HeaderId.HOST)
        if next_origin != prev_origin:
            _ = next_headers.remove(HeaderId.AUTHORIZATION)
            _ = next_headers.remove(HeaderId.PROXY_AUTHORIZATION)
            _ = next_headers.remove(HeaderId.COOKIE)

        var next_method = prev_method
        var next_body = Body.empty()

        if status_code == UInt16(303):
            if prev_method != Method.GET and prev_method != Method.HEAD:
                next_method = Method.GET
            _strip_body_headers(next_headers)
        elif status_code == UInt16(301) or status_code == UInt16(302):
            if prev_method == Method.POST:
                next_method = Method.GET
                _strip_body_headers(next_headers)
            else:
                if not prev_body_opt:
                    raise HttpError.simple(
                        HttpErrorCode.NON_REPLAYABLE_REDIRECT_BODY,
                        (
                            "cannot follow redirect with non-replayable"
                            " streaming body"
                        ),
                    )
                next_body = prev_body_opt.unsafe_take()
        else:
            # 307 / 308: preserve method and body strictly
            if not prev_body_opt:
                raise HttpError.simple(
                    HttpErrorCode.NON_REPLAYABLE_REDIRECT_BODY,
                    (
                        "cannot follow 307/308 redirect with non-replayable"
                        " streaming body"
                    ),
                )
            next_body = prev_body_opt.unsafe_take()

        return Request(
            method=next_method,
            uri=next_uri^,
            headers=next_headers^,
            body=next_body^,
            version=prev_version,
        )

    @inline(.never)
    def _send_with_redirects[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        stop_token: StopToken,
    ) raises HttpError -> Response:
        var redirects_followed = 0
        var cur_req = req^

        while True:
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "HttpClient request stopped"
                )

            var prev_origin = PoolKey.from_uri(cur_req.uri)
            var prev_uri = cur_req.uri.copy()
            var prev_method = cur_req.method
            var prev_version = cur_req.version
            var prev_headers = cur_req.headers.copy()
            var prev_body_opt = cur_req.body.try_clone()

            if self._cookie_jar:
                var now_ns = io.io_wall_now_ns()
                if case .some(var jar_hdr) = (
                    self._cookie_jar.value().cookie_header_for(prev_uri, now_ns)
                ):
                    _attach_cookie_header(cur_req.headers, jar_hdr^)

            var resp = self._pool.send(io, cur_req^, stop_token)
            if self._cookie_jar:
                _ = self._cookie_jar.value().store_from_headers(
                    prev_uri, resp.headers, io.io_wall_now_ns()
                )
            if not _is_redirect_status(resp.status):
                return resp^

            var loc_opt = resp.headers.get(HeaderId.LOCATION)
            if not loc_opt:
                return resp^
            var location = loc_opt.value().copy()

            var status_code = resp.status.as_u16()
            _drain_redirect_response(
                io,
                resp^,
                max_bytes=self._pool._box[].pool_config.max_unread_body_drain_bytes,
                stop_token=stop_token,
            )

            if redirects_followed >= self.redirect_policy.max_redirects:
                raise HttpError.simple(
                    HttpErrorCode.TOO_MANY_REDIRECTS,
                    "exceeded maximum redirect limit",
                )

            redirects_followed += 1
            cur_req = Self._build_redirect_next_request(
                status_code,
                prev_origin,
                prev_uri,
                prev_method,
                prev_version,
                prev_headers^,
                prev_body_opt^,
                location.as_span(),
                self.redirect_policy.allow_https_downgrade,
            )

    @inline(.always)
    def call[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Self.Request,
        tok: StopToken = StopToken(),
    ) raises Self.Error -> Self.Response:
        return self.send(io, req^, tok)

    def get[
        I: Io
    ](
        mut self,
        mut io: I,
        uri: String,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        var parsed = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req = Request(method=Method.GET, uri=parsed^)
        return self.send(io, req^, stop_token)

    def post[
        I: Io
    ](
        mut self,
        mut io: I,
        uri: String,
        var body: Body = Body.empty(),
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        var parsed = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req = Request(method=Method.POST, uri=parsed^, body=body^)
        return self.send(io, req^, stop_token)

    @inline(.always)
    def closing[
        I: Io, io_origin: MutOrigin
    ](var self, ref[io_origin] io: I) -> ClosingClient[I, io_origin]:
        return ClosingClient[I, io_origin](io, self^)

    def close[I: Io](deinit self, mut io: I):
        self._pool^.close(io)


struct ClientHandle[origin: MutOrigin](TrivialRegisterPassable):
    """Scoped handle yielded by `with client.closing(io) as c:`."""

    var _ptr: MutPointer[HttpClient, Self.origin]

    @inline(.always)
    def __init__(
        out self, ptr: MutPointer[HttpClient, Self.origin]
    ) __accesses(none Self.origin):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(
        self,
    ) -> ref[Self.origin] HttpClient __accesses(none Self.origin):
        return self._ptr[]

    @inline(.always)
    def send[
        I: Io
    ](
        self,
        mut io: I,
        var req: Request,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].send(io, req^, stop_token)

    @inline(.always)
    def call[
        I: Io
    ](
        self,
        mut io: I,
        var req: Request,
        tok: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].call(io, req^, tok)

    @inline(.always)
    def get[
        I: Io
    ](
        self,
        mut io: I,
        uri: String,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].get(io, uri, stop_token)

    @inline(.always)
    def post[
        I: Io
    ](
        self,
        mut io: I,
        uri: String,
        var body: Body = Body.empty(),
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].post(io, uri, body^, stop_token)

    @inline(.always)
    def total_conns(self) -> Int __accesses(imm Self.origin):
        return self._ptr[].total_conns()

    @inline(.always)
    def reap_expired[I: Io](self, mut io: I):
        self._ptr[].reap_expired(io)

    @inline(.always)
    def has_cookie_jar(self) -> Bool __accesses(imm Self.origin):
        return self._ptr[].has_cookie_jar()

    @inline(.always)
    def cookie_jar_mut(
        self,
    ) -> Optional[MutPointer[CookieJar, Self.origin]]:
        if self._ptr[]._cookie_jar:
            return Optional(
                Pointer(to=self._ptr[]._cookie_jar.value()).unsafe_origin_cast[
                    Self.origin
                ]()
            )
        return None


struct ClosingClient[I: Io, io_origin: MutOrigin](
    not Deinitable else (
        "ClosingClient must be consumed with `with` or .close()"
    ),
    Movable,
):
    """Linear `with`-block wrapper ensuring `HttpClient.close(io)` runs on exit.
    """

    var client: HttpClient
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, ref[Self.io_origin] io: Self.I, var client: HttpClient
    ):
        self.client = client^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> ClientHandle[origin_of(self.client)] __accesses(none Self.io_origin):
        return ClientHandle(Pointer(to=self.client))

    @inline(.always)
    def __exit__(deinit self):
        var io_ptr = self._io
        self.client^.close(io_ptr[])

    @inline(.always)
    def close(deinit self):
        var io_ptr = self._io
        self.client^.close(io_ptr[])


# ===-----------------------------------------------------------------------===#
# ClientConnection & ClosingClientConnection / ClientConnectionHandle
# ===-----------------------------------------------------------------------===#


struct ClientConnection(
    not Deinitable else (
        "ClientConnection must be closed with .close(io), .abort(io), or"
        " .closing(io)"
    ),
    Movable,
    Service,
):
    """Low-level single HTTP/1.1 or HTTP/2 client connection without DNS or pooling.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _is_h2: Bool
    var _h1_box: Optional[MutPointer[_H1ClientBox, MutUnsafeUntrackedOrigin]]
    var _h2_core: Optional[MutPointer[_H2ClientCore, MutUnsafeUntrackedOrigin]]

    def __init__(out self, var h1: H1ClientConn):
        self._is_h2 = False
        self._h1_box = Optional(h1^.into_box())
        self._h2_core = None

    def __init__(out self, var h2: H2ClientConn):
        self._is_h2 = True
        self._h1_box = None
        self._h2_core = Optional(h2.core_ptr())
        forget_deinit(h2^)

    @staticmethod
    def handshake_h1[
        I: Io
    ](
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        limits: H1Limits = H1Limits(),
        max_unread_body_drain_bytes: Int = 65536,
    ) -> Self:
        var h1 = H1ClientConn(
            io,
            stream^,
            limits=limits,
            max_unread_body_drain_bytes=max_unread_body_drain_bytes,
        )
        return Self(h1^)

    @staticmethod
    def handshake_h2[
        I: Io
    ](
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        config: H2Config = H2Config(),
        is_https: Bool = False,
        max_unread_body_drain_bytes: Int = 65536,
    ) raises HttpError -> Self:
        var h2 = H2ClientConn.handshake(
            io,
            stream^,
            config=config,
            is_https=is_https,
            max_unread_body_drain_bytes=max_unread_body_drain_bytes,
        )
        return Self(h2^)

    @staticmethod
    def handshake[
        I: Io
    ](
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        is_h2: Optional[Bool] = None,
        h1_limits: H1Limits = H1Limits(),
        h2_config: H2Config = H2Config(),
        max_unread_body_drain_bytes: Int = 65536,
    ) raises HttpError -> Self:
        """Creates a `ClientConnection`, auto-detecting ALPN `"h2"` when `is_h2` is `None`.
        """
        var use_h2 = False
        var is_tls = stream.is_tls()
        if case .some(forced) = is_h2:
            use_h2 = forced
        elif is_tls:
            if case .some(proto) = stream.selected_alpn():
                if proto == "h2":
                    use_h2 = True

        if use_h2:
            return Self.handshake_h2(
                io,
                stream^,
                config=h2_config,
                is_https=is_tls,
                max_unread_body_drain_bytes=max_unread_body_drain_bytes,
            )
        return Self.handshake_h1(
            io,
            stream^,
            limits=h1_limits,
            max_unread_body_drain_bytes=max_unread_body_drain_bytes,
        )

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._is_h2

    @inline(.always)
    def is_usable[I: Io](self, mut io: I) -> Bool:
        if self._is_h2:
            var h2 = H2ClientConn(_core=self._h2_core.value())
            var ok = h2.is_usable()
            forget_deinit(h2^)
            return ok
        var h1 = H1ClientConn(_box=self._h1_box.value())
        var ok = h1.is_healthy(io)
        forget_deinit(h1^)
        return ok

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        if self._is_h2:
            var h2 = H2ClientConn(_core=self._h2_core.value())
            try:
                var resp = h2.send(
                    io, req^, timeout=timeout, stop_token=stop_token
                )
                forget_deinit(h2^)
                return resp^
            except err:
                forget_deinit(h2^)
                raise err^
        var h1 = H1ClientConn(_box=self._h1_box.value())
        try:
            var resp = h1.send(io, req^, timeout=timeout, stop_token=stop_token)
            forget_deinit(h1^)
            return resp^
        except err:
            forget_deinit(h1^)
            raise err^

    def send_upgrade[
        I: Io
    ](
        deinit self,
        mut io: I,
        var req: Request,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Response, Optional[UpgradedIo]]:
        """Performs an HTTP/1.1 `101 Switching Protocols` or `CONNECT` upgrade, preserving buffered prebuf.
        """
        var is_h2 = self._is_h2
        var h1_box = self._h1_box
        var h2_core = self._h2_core
        forget_deinit(self^)
        if is_h2:
            var h2 = H2ClientConn(_core=h2_core.value())
            h2^.close(io)
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                (
                    "send_upgrade requires HTTP/1.1; use open_extended_connect"
                    " on HTTP/2"
                ),
            )
        var h1 = H1ClientConn(_box=h1_box.value())
        return h1^.send_upgrade(
            io, req^, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def peer_enable_connect_protocol(self) -> Bool:
        """Returns whether an HTTP/2 peer advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`.
        """
        if not self._is_h2:
            return False
        var h2 = H2ClientConn(_core=self._h2_core.value())
        var ok = h2.peer_enable_connect_protocol()
        forget_deinit(h2^)
        return ok

    def wait_peer_settings[
        I: Io
    ](
        self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bool:
        """Waits for HTTP/2 peer initial `SETTINGS` and returns `peer_enable_connect_protocol`.
        """
        if not self._is_h2:
            return False
        var h2 = H2ClientConn(_core=self._h2_core.value())
        try:
            var ok = h2.wait_peer_settings(
                io, timeout=timeout, stop_token=stop_token
            )
            forget_deinit(h2^)
            return ok
        except err:
            forget_deinit(h2^)
            raise err^

    def open_extended_connect[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        protocol: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Response, Optional[H2StreamIo]]:
        """Opens an RFC 8441 HTTP/2 Extended CONNECT stream (`:protocol`) on this connection.
        """
        if not self._is_h2:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "open_extended_connect requires an HTTP/2 connection",
            )
        var h2 = H2ClientConn(_core=self._h2_core.value())
        try:
            var out = h2.open_extended_connect(
                io, req^, protocol, timeout=timeout, stop_token=stop_token
            )
            forget_deinit(h2^)
            return out^
        except err:
            forget_deinit(h2^)
            raise err^

    def into_extended_connect[
        I: Io
    ](
        deinit self,
        mut io: I,
        var req: Request,
        protocol: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Response, Optional[H2StreamIo]]:
        """Consumes `ClientConnection` and opens an RFC 8441 Extended CONNECT stream owning the H2 connection.
        """
        if not self._is_h2:
            self^.abort(io)
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "into_extended_connect requires an HTTP/2 connection",
            )
        var core = self._h2_core.value()
        forget_deinit(self^)
        var h2 = H2ClientConn(_core=core)
        return h2^.into_extended_connect(
            io, req^, protocol, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def call[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Self.Request,
        tok: StopToken = StopToken(),
    ) raises Self.Error -> Self.Response:
        return self.send(io, req^, timeout=None, stop_token=tok)

    def get[
        I: Io
    ](
        mut self,
        mut io: I,
        uri: String,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        var parsed = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req = Request(method=Method.GET, uri=parsed^)
        return self.send(io, req^, timeout=timeout, stop_token=stop_token)

    def post[
        I: Io
    ](
        mut self,
        mut io: I,
        uri: String,
        var body: Body = Body.empty(),
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        var parsed = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req = Request(method=Method.POST, uri=parsed^, body=body^)
        return self.send(io, req^, timeout=timeout, stop_token=stop_token)

    @inline(.always)
    def closing[
        I: Io, io_origin: MutOrigin
    ](var self, ref[io_origin] io: I) -> ClosingClientConnection[I, io_origin]:
        return ClosingClientConnection[I, io_origin](io, self^)

    def close[I: Io](deinit self, mut io: I):
        var is_h2 = self._is_h2
        var h1_box = self._h1_box
        var h2_core = self._h2_core
        forget_deinit(self^)
        if is_h2:
            var h2 = H2ClientConn(_core=h2_core.value())
            h2^.close(io)
        else:
            var h1 = H1ClientConn(_box=h1_box.value())
            h1^.close(io)

    def abort[I: Io](deinit self, mut io: I):
        var is_h2 = self._is_h2
        var h1_box = self._h1_box
        var h2_core = self._h2_core
        forget_deinit(self^)
        if is_h2:
            var h2 = H2ClientConn(_core=h2_core.value())
            h2^.abort(io)
        else:
            var h1 = H1ClientConn(_box=h1_box.value())
            h1^.abort(io)


struct ClientConnectionHandle[origin: MutOrigin](TrivialRegisterPassable):
    """Scoped handle yielded by `with conn.closing(io) as c:`."""

    var _ptr: MutPointer[ClientConnection, Self.origin]

    @inline(.always)
    def __init__(
        out self, ptr: MutPointer[ClientConnection, Self.origin]
    ) __accesses(none Self.origin):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(
        self,
    ) -> ref[Self.origin] ClientConnection __accesses(none Self.origin):
        return self._ptr[]

    @inline(.always)
    def is_h2(self) -> Bool __accesses(imm Self.origin):
        return self._ptr[].is_h2()

    @inline(.always)
    def is_usable[I: Io](self, mut io: I) -> Bool __accesses(imm Self.origin):
        return self._ptr[].is_usable(io)

    @inline(.always)
    def send[
        I: Io
    ](
        self,
        mut io: I,
        var req: Request,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].send(
            io, req^, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def call[
        I: Io
    ](
        self,
        mut io: I,
        var req: Request,
        tok: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].call(io, req^, tok)

    @inline(.always)
    def get[
        I: Io
    ](
        self,
        mut io: I,
        uri: String,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].get(io, uri, timeout=timeout, stop_token=stop_token)

    @inline(.always)
    def post[
        I: Io
    ](
        self,
        mut io: I,
        uri: String,
        var body: Body = Body.empty(),
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        return self._ptr[].post(
            io, uri, body^, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def peer_enable_connect_protocol(self) -> Bool __accesses(imm Self.origin):
        return self._ptr[].peer_enable_connect_protocol()

    @inline(.always)
    def wait_peer_settings[
        I: Io
    ](
        self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Bool:
        return self._ptr[].wait_peer_settings(
            io, timeout=timeout, stop_token=stop_token
        )

    @inline(.always)
    def open_extended_connect[
        I: Io
    ](
        self,
        mut io: I,
        var req: Request,
        protocol: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Tuple[Response, Optional[H2StreamIo]]:
        return self._ptr[].open_extended_connect(
            io, req^, protocol, timeout=timeout, stop_token=stop_token
        )


struct ClosingClientConnection[I: Io, io_origin: MutOrigin](
    not Deinitable else (
        "ClosingClientConnection must be consumed with `with` or .close()"
    ),
    Movable,
):
    """Linear `with`-block wrapper ensuring `ClientConnection.close(io)` runs on exit.
    """

    var conn: ClientConnection
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self, ref[Self.io_origin] io: Self.I, var conn: ClientConnection
    ):
        self.conn = conn^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> ClientConnectionHandle[origin_of(self.conn)] __accesses(
        none Self.io_origin
    ):
        return ClientConnectionHandle(Pointer(to=self.conn))

    @inline(.always)
    def into_inner(deinit self) -> ClientConnection:
        return self.conn^

    @inline(.always)
    def __exit__(deinit self):
        var io_ptr = self._io
        self.conn^.close(io_ptr[])

    @inline(.always)
    def close(deinit self):
        var io_ptr = self._io
        self.conn^.close(io_ptr[])
