"""Shard-local lock-free HTTP connection pool, DNS resolver, and single-flight H2 coalescing.

Features:
  - `PoolKey(is_https, host, port)` with ASCII lowercase host + RFC 5952 IPv6
    canonicalization + default port normalization (`80` / `443`).
  - DNS resolution via `AsyncDnsResolver` (when configured) or `resolve_host`.
  - Per-host LIFO idle stack for HTTP/1.1 with `pool_idle_timeout` and
    `max_conn_lifetime` checked against `io.io_now_ns()`, plus transport-safe
    staleness probing and cross-host LRU idle eviction before `POOL_EXHAUSTED`.
  - Multiplexed HTTP/2 pool with single-flight connect coalescing resilient to
    leader cancellation (`StopToken` / `connect_timeout`), automatic fallback to
    HTTP/1.1 when TLS ALPN negotiates `"http/1.1"` or `None`, and immediate
    eviction from the checkout table on `GOAWAY` while in-flight streams finish.
"""

from std.collections import Array, Dict, List
from std.ffi import c_int
from std.hash import Hasher
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.reflection import reflect
from std.sys import CompilationTarget

from perno.core.combinators import WithStopToken, WithTimeout
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.core.traits import Send
from perno.fiber.executor import FiberIo
from perno.io.dns import AsyncDnsResolver, resolve_host
from perno.io.tcp import ConnectSender, SockAddr, TcpStream
from perno.io.traits import Io, ProactorIo
from perno.proactor.linux_epoll import EpollProactor
from perno.proactor.linux_uring import IoUringProactor
from perno.proactor.macos_kqueue import KqueueProactor
from perno.proactor.noop import NoopProactor
from perno.proactor.sim import SimProactor
from perno.proactor.traits import Proactor
from perno.sync.primitives import LocalNotify
from perno.sys.posix import errno_val
from perno.sys.socket import (
    AF_UNIX,
    SOCK_CLOEXEC_LINUX,
    SOCK_NONBLOCK_LINUX,
    SOCK_STREAM,
    set_nonblocking,
    set_nosigpipe,
    set_tcp_nodelay,
    sockaddr_storage,
    sockaddr_storage_family,
    socket as sys_socket,
)
from perno_http._compat import forget_deinit, rebind_var
from perno_http.body import Body
from perno_http.error import HttpError, HttpErrorCode
from perno_http.h1_client import (
    H1ClientConn,
    H1PoolEvictFn,
    H1PoolReturnFn,
    _H1ClientBox,
)
from perno_http.h2_client import (
    H2ClientConn,
    H2GoawayCallbackFn,
    _H2ClientCore,
)
from perno_http.headers import HeaderMap
from perno_http.request import Request
from perno_http.response import Response
from perno_http.spi.h1_codec import H1Limits
from perno_http.spi.h2_codec import H2Config
from perno_http.uri import Uri
from perno_tls.connector import TlsConnector
from perno_tls.maybe_tls import MaybeTlsStream


# ===-----------------------------------------------------------------------===#
# Shared Pool, Timeout, and Redirect Policy Configs
# ===-----------------------------------------------------------------------===#


comptime _REDIRECT_NONE: UInt8 = 0
comptime _REDIRECT_FOLLOW: UInt8 = 1


@fieldwise_init
struct RedirectPolicy(
    Copyable,
    Defaultable,
    Equatable,
    Movable,
    Send,
    TrivialRegisterPassable,
    Writable,
):
    """Redirect policy for `HttpClient` (`NONE` by default)."""

    var _mode: UInt8
    var max_redirects: Int
    var allow_https_downgrade: Bool

    comptime NONE = Self(_REDIRECT_NONE, 0, False)

    @inline(.always)
    def __init__(out self):
        self._mode = _REDIRECT_NONE
        self.max_redirects = 0
        self.allow_https_downgrade = False

    @staticmethod
    @inline(.always)
    def none() -> Self:
        return Self(_REDIRECT_NONE, 0, False)

    @staticmethod
    @inline(.always)
    def follow(
        max_redirects: Int = 10, allow_https_downgrade: Bool = False
    ) -> Self:
        var m = max_redirects if max_redirects >= 0 else 0
        return Self(_REDIRECT_FOLLOW, m, allow_https_downgrade)

    @inline(.always)
    def is_follow(self) -> Bool:
        return self._mode == _REDIRECT_FOLLOW

    def write_to(self, mut writer: Some[Writer]):
        if self._mode == _REDIRECT_NONE:
            writer.write("RedirectPolicy.NONE")
        else:
            writer.write(
                "RedirectPolicy.FOLLOW(max_redirects=",
                self.max_redirects,
                ", allow_https_downgrade=",
                self.allow_https_downgrade,
                ")",
            )


@fieldwise_init
struct TimeoutConfig(Copyable, Defaultable, Equatable, Movable, Send):
    """Client connection, request, idle, and lifetime timeout settings."""

    var connect_timeout: Duration
    var request_timeout: Optional[Duration]
    var pool_idle_timeout: Duration
    var max_conn_lifetime: Optional[Duration]

    def __init__(out self):
        self.connect_timeout = Duration.secs(10)
        self.request_timeout = Optional(Duration.secs(30))
        self.pool_idle_timeout = Duration.secs(90)
        self.max_conn_lifetime = None


@fieldwise_init
struct PoolConfig(Copyable, Defaultable, Equatable, Movable, Send):
    """Shard-local connection pool capacity and protocol selection settings."""

    var max_idle_per_host: Int
    var max_total_conns: Int
    var pool_idle_timeout: Duration
    var max_conn_lifetime: Optional[Duration]
    var max_unread_body_drain_bytes: Int
    var enable_h1: Bool
    var enable_h2: Bool
    var h2_prior_knowledge: Bool

    def __init__(out self):
        self.max_idle_per_host = 32
        self.max_total_conns = 256
        self.pool_idle_timeout = Duration.secs(90)
        self.max_conn_lifetime = None
        self.max_unread_body_drain_bytes = 65536
        self.enable_h1 = True
        self.enable_h2 = True
        self.h2_prior_knowledge = False


# ===-----------------------------------------------------------------------===#
# PoolKey (Scheme, Normalized Lowercase/Canonical Host, Port)
# ===-----------------------------------------------------------------------===#


def _canonicalize_host(raw_host: String) -> String:
    var b = raw_host.as_bytes()
    var n = len(b)
    if n == 0:
        return String()
    var start = 0
    var end = n
    if n >= 2 and b[0] == UInt8(ord("[")) and b[n - 1] == UInt8(ord("]")):
        start = 1
        end = n - 1
    var has_colon = False
    var lower = String(capacity_bytes=end - start)
    for i in range(start, end):
        var ch = b[i]
        if ch == UInt8(ord(":")):
            has_colon = True
        if ch >= UInt8(ord("A")) and ch <= UInt8(ord("Z")):
            lower.append(Codepoint(ch + 32))
        else:
            lower.append(Codepoint(ch))
    if has_colon:
        try:
            var sa = SockAddr.parse_ip(lower, UInt16(80))
            var formatted = String(sa)
            var fb = formatted.as_bytes()
            var flen = len(fb)
            if flen >= 4 and fb[0] == UInt8(ord("[")):
                var close_br = -1
                for i in range(1, flen):
                    if fb[i] == UInt8(ord("]")):
                        close_br = i
                        break
                if close_br > 1:
                    var out = String(capacity_bytes=close_br - 1)
                    for i in range(1, close_br):
                        out.append(Codepoint(fb[i]))
                    return out^
        except:
            pass
    return lower^


struct PoolKey(
    Copyable, Defaultable, Equatable, Hashable, Movable, Send, Writable
):
    """Canonical connection-pool key `(scheme, normalized_host, port)`."""

    var is_https: Bool
    var host: String
    var port: UInt16

    def __init__(out self):
        self.is_https = False
        self.host = String()
        self.port = UInt16(80)

    def __init__(out self, is_https: Bool, var host: String, port: UInt16):
        self.is_https = is_https
        self.host = _canonicalize_host(host)
        self.port = port

    @staticmethod
    def from_uri(uri: Uri) raises HttpError -> Self:
        if not uri.is_absolute():
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI,
                (
                    "pooled HttpClient requires an absolute http:// or"
                    " https:// URI"
                ),
            )
        var is_https: Bool
        if uri.is_https():
            is_https = True
        elif uri.is_http():
            is_https = False
        else:
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI,
                "unsupported URI scheme (expected http or https)",
            )
        var norm = uri.normalized_host()
        if norm.byte_length() == 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "missing host in URI"
            )
        var eff_port = uri.effective_port().or_else(
            UInt16(443) if is_https else UInt16(80)
        )
        return Self(is_https=is_https, host=norm^, port=eff_port)

    @inline(.always)
    def scheme_str(self) -> StaticString:
        return "https" if self.is_https else "http"

    def __eq__(self, other: Self) -> Bool:
        return (
            self.is_https == other.is_https
            and self.port == other.port
            and self.host == other.host
        )

    def __hash__[H: Hasher](self, mut hasher: H):
        var hdr: Array[UInt8, 3] = [
            UInt8(1) if self.is_https else UInt8(0),
            UInt8(self.port >> 8),
            UInt8(self.port & 0xFF),
        ]
        hasher.update(Span(hdr))
        hasher.update(self.host.as_bytes())

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.scheme_str(), "://", self.host, ":", self.port)


# ===-----------------------------------------------------------------------===#
# Async Connect & DNS Helpers
# ===-----------------------------------------------------------------------===#


def _compute_deadline_ns[
    I: Io
](mut io: I, timeout: Optional[Duration]) -> Optional[UInt64]:
    if case .some(d) = timeout:
        var now = io.io_now_ns()
        var ns = d.as_ns()
        var dl = now + ns
        if dl < now:
            dl = UInt64.max
        return Optional(dl)
    return None


def _remaining_ns[
    I: Io
](mut io: I, deadline_ns: Optional[UInt64]) raises IoError -> Optional[UInt64]:
    guard case .some(dl) = deadline_ns else:
        return None
    var now = io.io_now_ns()
    if now >= dl:
        raise IoError.TIMED_OUT
    return Optional(dl - now)


def _create_posix_connect_fd(
    addr_storage: sockaddr_storage,
) raises IoError -> Int32:
    comptime if CompilationTarget.is_macos() or CompilationTarget.is_linux():
        var domain = sockaddr_storage_family(addr_storage)
        var sock_type = SOCK_STREAM
        comptime if CompilationTarget.is_linux():
            sock_type |= SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX
        var raw_fd = sys_socket(domain, sock_type, 0)
        if raw_fd < 0:
            raise IoError.from_errno(errno_val())
        comptime if CompilationTarget.is_macos():
            _ = set_nonblocking(raw_fd)
            _ = set_nosigpipe(raw_fd, True)
        if domain != AF_UNIX:
            _ = set_tcp_nodelay(raw_fd, True)
        return Int32(raw_fd)
    else:
        raise IoError.NOT_SUPPORTED


def _connect_sender_with_ctrl[
    P: Proactor
](
    mut fio: FiberIo[P],
    fd: Int32,
    addr: SockAddr,
    rem_opt: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> TcpStream:
    var pp = fio.proactor_ptr()
    try:
        if case .some(rem) = rem_opt:
            if stop_token.stop_possible():
                _ = fio.async_op(
                    WithStopToken(
                        WithTimeout(ConnectSender[P](pp, fd, addr), rem),
                        stop_token,
                    )
                )
            else:
                _ = fio.async_op(
                    WithTimeout(ConnectSender[P](pp, fd, addr), rem)
                )
        elif stop_token.stop_possible():
            _ = fio.async_op(
                WithStopToken(ConnectSender[P](pp, fd, addr), stop_token)
            )
        else:
            _ = fio.async_op(ConnectSender[P](pp, fd, addr))
        return TcpStream(fd)
    except err:
        try:
            fio.io_close(fd)
        except:
            pass
        raise err


def _connect_tcp_addr[
    I: Io
](
    mut io: I,
    addr: SockAddr,
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> TcpStream:
    if stop_token.stop_requested():
        raise IoError.STOPPED
    var rem_opt = _remaining_ns(io, deadline_ns)
    if not Bool(rem_opt) and not stop_token.stop_possible():
        return TcpStream.connect(io, addr)

    comptime if I == FiberIo[SimProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[SimProactor]]()
        var vfd = fio[].proactor_ptr()[].virtual_tcp_connect_addr(addr.storage)
        return _connect_sender_with_ctrl(fio[], vfd, addr, rem_opt, stop_token)
    elif I == FiberIo[KqueueProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[KqueueProactor]]()
        var fd = _create_posix_connect_fd(addr.storage)
        return _connect_sender_with_ctrl(fio[], fd, addr, rem_opt, stop_token)
    elif I == FiberIo[EpollProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[EpollProactor]]()
        var fd = _create_posix_connect_fd(addr.storage)
        return _connect_sender_with_ctrl(fio[], fd, addr, rem_opt, stop_token)
    elif I == FiberIo[IoUringProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[IoUringProactor]]()
        var fd = _create_posix_connect_fd(addr.storage)
        return _connect_sender_with_ctrl(fio[], fd, addr, rem_opt, stop_token)
    elif I == FiberIo[NoopProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[NoopProactor]]()
        var fd = _create_posix_connect_fd(addr.storage)
        return _connect_sender_with_ctrl(fio[], fd, addr, rem_opt, stop_token)
    elif reflect[I].base_name() == "ProactorIo":
        if io.io_is_simulated():
            var pio = Pointer(to=io).unsafe_bitcast[
                ProactorIo[origin=MutUntrackedOrigin, P=SimProactor]
            ]()
            var vfd = (
                pio[].proactor_ptr()[].virtual_tcp_connect_addr(addr.storage)
            )
            try:
                if case .some(rem) = rem_opt:
                    if stop_token.stop_possible():
                        _ = pio[].async_op(
                            WithStopToken(
                                WithTimeout(
                                    ConnectSender[SimProactor](
                                        pio[].proactor_ptr(), vfd, addr
                                    ),
                                    rem,
                                ),
                                stop_token,
                            )
                        )
                    else:
                        _ = pio[].async_op(
                            WithTimeout(
                                ConnectSender[SimProactor](
                                    pio[].proactor_ptr(), vfd, addr
                                ),
                                rem,
                            )
                        )
                else:
                    _ = pio[].async_op(
                        WithStopToken(
                            ConnectSender[SimProactor](
                                pio[].proactor_ptr(), vfd, addr
                            ),
                            stop_token,
                        )
                    )
                return TcpStream(vfd)
            except err:
                try:
                    io.io_close(vfd)
                except:
                    pass
                raise err
        return TcpStream.connect(io, addr)
    else:
        return TcpStream.connect(io, addr)


def _resolve_addrs[
    I: Io
](
    mut io: I,
    mut dns_resolver: Optional[AsyncDnsResolver],
    host: String,
    port: UInt16,
) raises HttpError -> List[SockAddr]:
    if dns_resolver:
        try:
            return dns_resolver.value().resolve(io, host, port)
        except err:
            raise HttpError.from_io_error(
                rebind_var[IoError](err), "async DNS resolution failed"
            )
    try:
        return resolve_host(io, host, port)
    except err:
        raise HttpError.from_io_error(
            rebind_var[IoError](err), "DNS resolution failed"
        )


def _dial_stream[
    I: Io
](
    mut io: I,
    mut dns_resolver: Optional[AsyncDnsResolver],
    ref tls_connector: Optional[TlsConnector],
    key: PoolKey,
    connect_timeout: Duration,
    stop_token: StopToken,
) raises HttpError -> MaybeTlsStream[TcpStream]:
    if stop_token.stop_requested():
        raise HttpError.simple(HttpErrorCode.STOPPED, "dial stopped")
    var dl_opt = _compute_deadline_ns(
        io,
        Optional(connect_timeout) if connect_timeout.as_ns() > 0 else None,
    )
    var addrs = _resolve_addrs(io, dns_resolver, key.host, key.port)
    if len(addrs) == 0:
        raise HttpError.simple(
            HttpErrorCode.IO, "DNS resolution returned no addresses"
        )

    var last_err = IoError.CONNREFUSED
    var connected: Optional[TcpStream] = None
    for i in range(len(addrs)):
        if stop_token.stop_requested():
            raise HttpError.simple(HttpErrorCode.STOPPED, "dial stopped")
        try:
            var tcp = _connect_tcp_addr(io, addrs[i], dl_opt, stop_token)
            connected = Optional(tcp^)
            break
        except err:
            last_err = rebind_var[IoError](err)
            if last_err == IoError.STOPPED or last_err == IoError.TIMED_OUT:
                raise HttpError.from_io_error(last_err, "TCP connect failed")
    if not connected:
        raise HttpError.from_io_error(last_err, "TCP connect failed")
    var tcp_stream = connected.unsafe_take()

    if not key.is_https:
        return MaybeTlsStream[TcpStream].plain(tcp_stream^)

    guard case .some(ref conn) = tls_connector else:
        try:
            tcp_stream^.close(io)
        except:
            pass
        raise HttpError.simple(
            HttpErrorCode.INVALID_CONFIG,
            "https request requires configured TlsConnector",
        )

    var tls_tmo: Optional[Duration] = None
    if case .some(dl) = dl_opt:
        var now = io.io_now_ns()
        if now >= dl:
            try:
                tcp_stream^.close(io)
            except:
                pass
            raise HttpError.simple(
                HttpErrorCode.TIMEOUT, "TLS handshake deadline exceeded"
            )
        tls_tmo = Optional(Duration(dl - now))

    try:
        var tls = conn.connect(
            io,
            tcp_stream^,
            key.host,
            port=key.port,
            timeout=tls_tmo,
            stop_token=stop_token,
        )
        return MaybeTlsStream[TcpStream].tls(tls^)
    except err:
        raise HttpError.from_tls_error(err, "TLS handshake failed")


# ===-----------------------------------------------------------------------===#
# Single-Flight Connect Coalescing State
# ===-----------------------------------------------------------------------===#


comptime _FLIGHT_PENDING: UInt8 = 0
comptime _FLIGHT_H2_READY: UInt8 = 1
comptime _FLIGHT_H1_FALLBACK: UInt8 = 2
comptime _FLIGHT_LEADER_ABORTED: UInt8 = 3
comptime _FLIGHT_ERROR: UInt8 = 4


struct _DialFlight(Deinitable, not Movable):
    var refs: Int
    var outcome: UInt8
    var err: Optional[HttpError]
    var notify: LocalNotify

    def __init__(out self):
        self.refs = 1
        self.outcome = _FLIGHT_PENDING
        self.err = None
        self.notify = LocalNotify()

    @staticmethod
    def allocate() -> MutPointer[Self, MutUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()

        def _mk() -> _DialFlight:
            return _DialFlight()

        ptr.unsafe_write(init_with=_mk)
        return ptr

    @inline(.always)
    def retain(mut self):
        self.refs += 1

    @staticmethod
    def release_ptr(ptr: MutPointer[Self, MutUntrackedOrigin]):
        ptr[].refs -= 1
        if ptr[].refs <= 0:
            ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[Self](
                    unsafe_owned_ptr=ptr,
                    layout=Layout[Self].single(),
                )
            )


# ===-----------------------------------------------------------------------===#
# Host Bucket & Pool Callbacks
# ===-----------------------------------------------------------------------===#


struct _HostBucket(Deinitable, Movable):
    var key: PoolKey
    var h1_idle: List[MutPointer[_H1ClientBox, MutUntrackedOrigin]]
    var h2_active: List[MutPointer[_H2ClientCore, MutUntrackedOrigin]]
    var dial_flight: Optional[MutPointer[_DialFlight, MutUntrackedOrigin]]

    def __init__(out self, var key: PoolKey):
        self.key = key^
        self.h1_idle = List[MutPointer[_H1ClientBox, MutUntrackedOrigin]]()
        self.h2_active = List[MutPointer[_H2ClientCore, MutUntrackedOrigin]]()
        self.dial_flight = None


def _pool_h1_return_cb(
    pool_ctx: MutOpaquePointer[MutUntrackedOrigin],
    box_opaque: MutOpaquePointer[MutUntrackedOrigin],
):
    var pool = pool_ctx.unsafe_bitcast[_ClientPoolBox]()
    var box = box_opaque.unsafe_bitcast[_H1ClientBox]()
    if pool[].closed:
        box[].abort_posix_fallback()
        _H1ClientBox.free_box(box)
        _ClientPoolBox.release_ptr(pool)
        return
    var idx = box[].pool_key_idx
    if idx < 0 or idx >= len(pool[].buckets):
        pool[].pending_h1_evict.append(box)
        return
    if not pool[].can_keep_h1_box(box):
        pool[].pending_h1_evict.append(box)
        return
    pool[].push_h1_idle(idx, box)


def _pool_h1_evict_cb(
    pool_ctx: MutOpaquePointer[MutUntrackedOrigin],
    box_opaque: MutOpaquePointer[MutUntrackedOrigin],
):
    var pool = pool_ctx.unsafe_bitcast[_ClientPoolBox]()
    var box = box_opaque.unsafe_bitcast[_H1ClientBox]()
    if pool[].closed:
        box[].abort_posix_fallback()
        _H1ClientBox.free_box(box)
        _ClientPoolBox.release_ptr(pool)
        return
    pool[].pending_h1_evict.append(box)


def _pool_h2_goaway_cb(
    pool_ctx: MutOpaquePointer[MutUntrackedOrigin],
    core_opaque: MutOpaquePointer[MutUntrackedOrigin],
):
    var pool = pool_ctx.unsafe_bitcast[_ClientPoolBox]()
    var core = core_opaque.unsafe_bitcast[_H2ClientCore]()
    pool[].evict_h2_to_draining(core)


# ===-----------------------------------------------------------------------===#
# _ClientPoolBox & ClientPool
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_simple_host(host: Span[UInt8, _]) -> Bool:
    var n = len(host)
    if n == 0:
        return False
    for i in range(n):
        var ch = host[i]
        if ch == UInt8(ord(":")) or ch == UInt8(ord("[")):
            return False
    return True


@inline(.always)
def _hash_pool_origin(
    is_https: Bool, port: UInt16, host: Span[UInt8, _]
) -> UInt64:
    var h: UInt64 = 14695981039346656037
    h ^= UInt64(1) if is_https else UInt64(0)
    h *= 1099511628211
    h ^= UInt64(port >> 8)
    h *= 1099511628211
    h ^= UInt64(port & 0xFF)
    h *= 1099511628211
    for i in range(len(host)):
        var ch = host[i]
        if ch >= UInt8(ord("A")) and ch <= UInt8(ord("Z")):
            ch += 32
        h ^= UInt64(ch)
        h *= 1099511628211
    return h


@inline(.always)
def _ascii_host_eq(canon_host: String, raw_host: Span[UInt8, _]) -> Bool:
    var cb = canon_host.as_bytes()
    var n = len(cb)
    if n != len(raw_host):
        return False
    for i in range(n):
        var ch = raw_host[i]
        if ch >= UInt8(ord("A")) and ch <= UInt8(ord("Z")):
            ch += 32
        if cb[i] != ch:
            return False
    return True


struct _ClientPoolBox(Deinitable, not Movable):
    var pool_config: PoolConfig
    var timeout_config: TimeoutConfig
    var tls_connector: Optional[TlsConnector]
    var dns_resolver: Optional[AsyncDnsResolver]
    var h2_settings: H2Config
    var h1_limits: H1Limits

    var key_map: Dict[PoolKey, Int]
    var buckets: List[_HostBucket]
    var _slot_buckets: List[Int]
    var _last_full_reap_ns: UInt64
    var h2_draining: List[MutPointer[_H2ClientCore, MutUntrackedOrigin]]
    var pending_h1_evict: List[MutPointer[_H1ClientBox, MutUntrackedOrigin]]
    var total_conns: Int
    var refs: Int
    var closed: Bool

    def __init__(
        out self,
        pool_config: PoolConfig,
        timeout_config: TimeoutConfig,
        var tls_connector: Optional[TlsConnector],
        var dns_resolver: Optional[AsyncDnsResolver],
        h2_settings: H2Config,
        h1_limits: H1Limits,
    ):
        self.pool_config = pool_config.copy()
        self.timeout_config = timeout_config.copy()
        self.tls_connector = tls_connector^
        self.dns_resolver = dns_resolver^
        self.h2_settings = h2_settings
        self.h1_limits = h1_limits
        self.key_map = Dict[PoolKey, Int]()
        self.buckets = List[_HostBucket]()
        self._slot_buckets = List[Int](capacity=32)
        for _ in range(32):
            self._slot_buckets.append(-1)
        self._last_full_reap_ns = 0
        self.h2_draining = List[MutPointer[_H2ClientCore, MutUntrackedOrigin]]()
        self.pending_h1_evict = List[
            MutPointer[_H1ClientBox, MutUntrackedOrigin]
        ]()
        self.total_conns = 0
        self.refs = 1
        self.closed = False

    @inline(.always)
    def retain(mut self):
        self.refs += 1

    @staticmethod
    def release_ptr(ptr: MutPointer[Self, MutUntrackedOrigin]):
        ptr[].refs -= 1
        if ptr[].refs <= 0:
            ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[Self](
                    unsafe_owned_ptr=ptr,
                    layout=Layout[Self].single(),
                )
            )

    @staticmethod
    def allocate(
        pool_config: PoolConfig,
        timeout_config: TimeoutConfig,
        var tls_connector: Optional[TlsConnector],
        var dns_resolver: Optional[AsyncDnsResolver],
        h2_settings: H2Config,
        h1_limits: H1Limits,
    ) -> MutPointer[Self, MutUntrackedOrigin]:
        var a = alloc(Layout[Self].single())
        var ptr = a^.unsafe_leak()
        var tc_ptr = Pointer(to=tls_connector).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var dr_ptr = Pointer(to=dns_resolver).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()

        def _mk() {
            pool_config,
            timeout_config,
            imm tc_ptr,
            imm dr_ptr,
            h2_settings,
            h1_limits,
        } -> _ClientPoolBox:
            return _ClientPoolBox(
                pool_config,
                timeout_config,
                tc_ptr.unsafe_take_pointee(),
                dr_ptr.unsafe_take_pointee(),
                h2_settings,
                h1_limits,
            )

        ptr.unsafe_write(init_with=_mk)
        forget_deinit(tls_connector^)
        forget_deinit(dns_resolver^)
        return ptr

    def _rebuild_slot_index(mut self, new_cap: Int):
        var slots = List[Int](capacity=new_cap)
        for _ in range(new_cap):
            slots.append(-1)
        var mask = new_cap - 1
        for i in range(len(self.buckets)):
            ref k = self.buckets[i].key
            var pos = Int(
                _hash_pool_origin(k.is_https, k.port, k.host.as_bytes())
                & UInt64(mask)
            )
            while slots[pos] >= 0:
                pos = (pos + 1) & mask
            slots[pos] = i
        self._slot_buckets = slots^

    def _insert_slot_index(mut self, bucket_idx: Int):
        if len(self.buckets) * 2 >= len(self._slot_buckets):
            self._rebuild_slot_index(len(self._slot_buckets) * 2)
            return
        var mask = len(self._slot_buckets) - 1
        ref k = self.buckets[bucket_idx].key
        var pos = Int(
            _hash_pool_origin(k.is_https, k.port, k.host.as_bytes())
            & UInt64(mask)
        )
        while self._slot_buckets[pos] >= 0:
            if self._slot_buckets[pos] == bucket_idx:
                return
            pos = (pos + 1) & mask
        self._slot_buckets[pos] = bucket_idx

    def _find_simple_bucket(
        self, is_https: Bool, port: UInt16, host: Span[UInt8, _]
    ) -> Int:
        var cap = len(self._slot_buckets)
        if cap == 0 or len(self.buckets) == 0:
            return -1
        var mask = cap - 1
        var pos = Int(_hash_pool_origin(is_https, port, host) & UInt64(mask))
        while True:
            var bidx = self._slot_buckets[pos]
            if bidx < 0:
                return -1
            ref k = self.buckets[bidx].key
            if (
                k.is_https == is_https
                and k.port == port
                and _ascii_host_eq(k.host, host)
            ):
                return bidx
            pos = (pos + 1) & mask

    def get_or_create_bucket(mut self, key: PoolKey) -> Int:
        if key in self.key_map:
            try:
                return self.key_map[key]
            except:
                pass
        var idx = len(self.buckets)
        self.buckets.append(_HostBucket(key.copy()))
        self.key_map[key.copy()] = idx
        self._insert_slot_index(idx)
        return idx

    def get_or_create_bucket_from_uri(
        mut self, uri: Uri
    ) raises HttpError -> Tuple[Int, Bool]:
        """Zero-alloc hot-path bucket lookup by `(scheme, host_span, port)`.

        Materializes a `PoolKey` only on first sight of an origin or for IPv6
        bracketed literals that require RFC 5952 canonicalization.
        """
        if not uri.is_absolute():
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI,
                (
                    "pooled HttpClient requires an absolute http:// or"
                    " https:// URI"
                ),
            )
        var is_https: Bool
        if uri.is_https():
            is_https = True
        elif uri.is_http():
            is_https = False
        else:
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI,
                "unsupported URI scheme (expected http or https)",
            )
        var host_sp = uri.host_span()
        if len(host_sp) == 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_URI, "missing host in URI"
            )
        var eff_port = uri.effective_port().or_else(
            UInt16(443) if is_https else UInt16(80)
        )
        if _is_simple_host(host_sp):
            var hit = self._find_simple_bucket(is_https, eff_port, host_sp)
            if hit >= 0:
                return (hit, is_https)
        var key = PoolKey.from_uri(uri)
        var idx = self.get_or_create_bucket(key)
        return (idx, is_https)

    @inline(.always)
    def can_keep_h1_box(
        self, box: MutPointer[_H1ClientBox, MutUntrackedOrigin]
    ) -> Bool:
        return (
            not self.closed
            and self.pool_config.max_idle_per_host > 0
            and box[].keep_alive
            and not box[].close_delimited
            and not box[].errored
            and not box[].needs_close
            and not box[].closed
            and not box[].stream.is_closed()
            and not box[].stream.is_poisoned()
            and box[].slab.readable_len() == 0
        )

    def push_h1_idle(
        mut self,
        bucket_idx: Int,
        box: MutPointer[_H1ClientBox, MutUntrackedOrigin],
    ):
        var max_idle = self.pool_config.max_idle_per_host
        if max_idle <= 0:
            self.pending_h1_evict.append(box)
            return
        ref idle = self.buckets[bucket_idx].h1_idle
        while len(idle) >= max_idle:
            # Evict oldest (FIFO front) to preserve LIFO freshness
            var oldest = idle[0]
            for i in range(1, len(idle)):
                idle[i - 1] = idle[i]
            _ = idle.pop()
            self.pending_h1_evict.append(oldest)
        idle.append(box)

    def evict_h2_to_draining(
        mut self, core: MutPointer[_H2ClientCore, MutUntrackedOrigin]
    ):
        for b in range(len(self.buckets)):
            ref act = self.buckets[b].h2_active
            for i in range(len(act)):
                if Int(act[i]) == Int(core):
                    var last = len(act) - 1
                    if i != last:
                        act[i] = act[last]
                    _ = act.pop()
                    self.h2_draining.append(core)
                    return

    def _is_idle_expired(
        self, last_used_ns: UInt64, created_ns: UInt64, now_ns: UInt64
    ) -> Bool:
        var idle_ns = self.pool_config.pool_idle_timeout.as_ns()
        if (
            idle_ns > 0
            and now_ns >= last_used_ns
            and (now_ns - last_used_ns) >= idle_ns
        ):
            return True
        if case .some(max_life) = self.pool_config.max_conn_lifetime:
            var life_ns = max_life.as_ns()
            if now_ns >= created_ns and (now_ns - created_ns) >= life_ns:
                return True
        return False

    def _is_lifetime_expired(self, created_ns: UInt64, now_ns: UInt64) -> Bool:
        if case .some(max_life) = self.pool_config.max_conn_lifetime:
            var life_ns = max_life.as_ns()
            if now_ns >= created_ns and (now_ns - created_ns) >= life_ns:
                return True
        return False

    def _close_h1_box[
        I: Io
    ](mut self, mut io: I, box: MutPointer[_H1ClientBox, MutUntrackedOrigin]):
        var had_pool_ref = Bool(box[].on_pool_return_fn) or Bool(
            box[].on_pool_evict_fn
        )
        box[].on_pool_return_fn = None
        box[].on_pool_evict_fn = None
        box[].close_with_io(io)
        _H1ClientBox.free_box(box)
        if self.total_conns > 0:
            self.total_conns -= 1
        if had_pool_ref:
            self.refs -= 1

    def _close_h2_core[
        I: Io
    ](mut self, mut io: I, core: MutPointer[_H2ClientCore, MutUntrackedOrigin]):
        core[].on_goaway_fn = None
        var conn = H2ClientConn(_core=core)
        conn^.close(io)
        if self.total_conns > 0:
            self.total_conns -= 1

    def _drain_pending_evictions[I: Io](mut self, mut io: I):
        # 1. Drain pending H1 evictions
        while len(self.pending_h1_evict) > 0:
            var box = self.pending_h1_evict.pop()
            self._close_h1_box(io, box)

        # 2. Drain finished H2 draining connections
        if len(self.h2_draining) > 0:
            var d_write = 0
            for i in range(len(self.h2_draining)):
                var core = self.h2_draining[i]
                if (
                    core[].active_stream_count() == 0
                    or core[].supervisor_exited
                ):
                    self._close_h2_core(io, core)
                else:
                    if d_write != i:
                        self.h2_draining[d_write] = core
                    d_write += 1
            while len(self.h2_draining) > d_write:
                _ = self.h2_draining.pop()

    def _reap_single_bucket[I: Io](mut self, mut io: I, b: Int, now_ns: UInt64):
        var h1_write = 0
        var h1_len = len(self.buckets[b].h1_idle)
        for i in range(h1_len):
            var box = self.buckets[b].h1_idle[i]
            if self._is_idle_expired(
                box[].last_used_ns, box[].created_ns, now_ns
            ):
                self._close_h1_box(io, box)
            else:
                if h1_write != i:
                    self.buckets[b].h1_idle[h1_write] = box
                h1_write += 1
        while len(self.buckets[b].h1_idle) > h1_write:
            _ = self.buckets[b].h1_idle.pop()

        var h2_write = 0
        var h2_len = len(self.buckets[b].h2_active)
        for i in range(h2_len):
            var core = self.buckets[b].h2_active[i]
            var core_usable = (
                not core[].closed
                and not Bool(core[].fatal_err)
                and not core[].goaway_received
                and not core[].supervisor_exited
            )
            var bad = (
                not core_usable
                or self._is_lifetime_expired(core[].created_ns, now_ns)
                or (
                    core[].active_stream_count() == 0
                    and self._is_idle_expired(
                        core[].last_used_ns, core[].created_ns, now_ns
                    )
                )
            )
            if bad:
                if core[].active_stream_count() == 0:
                    self._close_h2_core(io, core)
                else:
                    core[].on_goaway_fn = None
                    self.h2_draining.append(core)
            else:
                if h2_write != i:
                    self.buckets[b].h2_active[h2_write] = core
                h2_write += 1
        while len(self.buckets[b].h2_active) > h2_write:
            _ = self.buckets[b].h2_active.pop()

    @inline(.always)
    def _full_reap_interval_ns(self) -> UInt64:
        var interval: UInt64 = 1_000_000_000
        var idle_ns = self.pool_config.pool_idle_timeout.as_ns()
        if idle_ns > 0 and idle_ns < interval:
            interval = idle_ns
        if case .some(max_life) = self.pool_config.max_conn_lifetime:
            var life_ns = max_life.as_ns()
            if life_ns > 0 and life_ns < interval:
                interval = life_ns
        return interval

    def reap_for_send[
        I: Io
    ](mut self, mut io: I, bucket_idx: Int, now_ns: UInt64):
        """Hot-path pool maintenance: reaps only `bucket_idx` per request and
        amortizes full cross-bucket idle sweeps to at most once per interval.
        """
        self._drain_pending_evictions(io)
        if len(self.buckets) > 1:
            var interval = self._full_reap_interval_ns()
            if self._last_full_reap_ns == 0:
                self._last_full_reap_ns = now_ns
                self._reap_single_bucket(io, bucket_idx, now_ns)
            elif (
                now_ns >= self._last_full_reap_ns
                and (now_ns - self._last_full_reap_ns) >= interval
            ):
                self._last_full_reap_ns = now_ns
                for b in range(len(self.buckets)):
                    self._reap_single_bucket(io, b, now_ns)
            else:
                self._reap_single_bucket(io, bucket_idx, now_ns)
        elif bucket_idx < len(self.buckets):
            self._reap_single_bucket(io, bucket_idx, now_ns)

    def reap_pending_and_expired[I: Io](mut self, mut io: I):
        var now_ns = io.io_now_ns()
        self._last_full_reap_ns = now_ns
        self._drain_pending_evictions(io)

        # Sweep expired H1 idle and dead/expired H2 connections in-place
        # (zero allocations per request).
        for b in range(len(self.buckets)):
            self._reap_single_bucket(io, b, now_ns)

    def evict_one_lru_idle[I: Io](mut self, mut io: I) -> Bool:
        """Evicts the single oldest idle connection across all hosts."""
        var best_is_h1 = True
        var best_b = -1
        var best_idx = -1
        var best_ts = UInt64.max

        for b in range(len(self.buckets)):
            ref idle = self.buckets[b].h1_idle
            for i in range(len(idle)):
                var ts = idle[i][].last_used_ns
                if best_b < 0 or ts < best_ts:
                    best_is_h1 = True
                    best_b = b
                    best_idx = i
                    best_ts = ts

            ref h2s = self.buckets[b].h2_active
            for i in range(len(h2s)):
                if h2s[i][].active_stream_count() == 0:
                    var ts = h2s[i][].last_used_ns
                    if best_b < 0 or ts < best_ts:
                        best_is_h1 = False
                        best_b = b
                        best_idx = i
                        best_ts = ts

        if best_b < 0:
            return False

        if best_is_h1:
            ref idle = self.buckets[best_b].h1_idle
            var box = idle[best_idx]
            for i in range(best_idx + 1, len(idle)):
                idle[i - 1] = idle[i]
            _ = idle.pop()
            self._close_h1_box(io, box)
        else:
            ref h2s = self.buckets[best_b].h2_active
            var core = h2s[best_idx]
            var last = len(h2s) - 1
            if best_idx != last:
                h2s[best_idx] = h2s[last]
            _ = h2s.pop()
            self._close_h2_core(io, core)
        return True

    def ensure_capacity_for_new_conn[
        I: Io
    ](mut self, mut io: I) raises HttpError:
        self.reap_pending_and_expired(io)
        var cap = self.pool_config.max_total_conns
        if cap <= 0:
            raise HttpError.simple(
                HttpErrorCode.POOL_EXHAUSTED,
                "max_total_conns is 0",
            )
        while self.total_conns >= cap:
            if not self.evict_one_lru_idle(io):
                raise HttpError.simple(
                    HttpErrorCode.POOL_EXHAUSTED,
                    "connection pool exhausted (all connections active)",
                )

    def pop_healthy_h1[
        I: Io
    ](mut self, mut io: I, bucket_idx: Int) -> Optional[
        MutPointer[_H1ClientBox, MutUntrackedOrigin]
    ]:
        var now_ns = io.io_now_ns()
        while len(self.buckets[bucket_idx].h1_idle) > 0:
            var box = self.buckets[bucket_idx].h1_idle.pop()
            if self._is_idle_expired(
                box[].last_used_ns, box[].created_ns, now_ns
            ):
                self._close_h1_box(io, box)
                continue
            if not box[].is_connection_healthy(io):
                self._close_h1_box(io, box)
                continue
            return Optional(box)
        return None

    def find_usable_h2(
        self, bucket_idx: Int, now_ns: UInt64
    ) -> Optional[MutPointer[_H2ClientCore, MutUntrackedOrigin]]:
        ref h2s = self.buckets[bucket_idx].h2_active
        for i in range(len(h2s)):
            var core = h2s[i]
            if (
                not self._is_lifetime_expired(core[].created_ns, now_ns)
                and core[].can_accept_stream()
            ):
                return Optional(core)
        return None

    def close_all[I: Io](mut self, mut io: I):
        self.closed = True
        while len(self.pending_h1_evict) > 0:
            var box = self.pending_h1_evict.pop()
            self._close_h1_box(io, box)

        for b in range(len(self.buckets)):
            while len(self.buckets[b].h1_idle) > 0:
                var box = self.buckets[b].h1_idle.pop()
                self._close_h1_box(io, box)
            while len(self.buckets[b].h2_active) > 0:
                var core = self.buckets[b].h2_active.pop()
                self._close_h2_core(io, core)
            if case .some(fl) = self.buckets[b].dial_flight:
                fl[].outcome = _FLIGHT_LEADER_ABORTED
                fl[].notify.notify_all()
                _DialFlight.release_ptr(fl)
                self.buckets[b].dial_flight = None

        while len(self.h2_draining) > 0:
            var core = self.h2_draining.pop()
            self._close_h2_core(io, core)

        # Any H1ClientBox still owned by live user BodyStreams will clean up
        # deterministically when dropped.
        self.buckets.clear()
        self.key_map.clear()
        for i in range(len(self._slot_buckets)):
            self._slot_buckets[i] = -1


struct ClientPool(
    not Deinitable else "ClientPool must be consumed via .close(io)",
    Movable,
):
    """Shard-local lock-free HTTP/1.1 & HTTP/2 connection pool."""

    var _box: MutPointer[_ClientPoolBox, MutUntrackedOrigin]

    def __init__(
        out self,
        pool_config: PoolConfig = PoolConfig(),
        timeout_config: TimeoutConfig = TimeoutConfig(),
        var tls_connector: Optional[TlsConnector] = None,
        var dns_resolver: Optional[AsyncDnsResolver] = None,
        h2_settings: H2Config = H2Config(),
        h1_limits: H1Limits = H1Limits(),
    ):
        self._box = _ClientPoolBox.allocate(
            pool_config,
            timeout_config,
            tls_connector^,
            dns_resolver^,
            h2_settings,
            h1_limits,
        )

    @inline(.always)
    def total_conns(self) -> Int:
        return self._box[].total_conns

    def idle_count_for(self, key: PoolKey) -> Int:
        if key in self._box[].key_map:
            try:
                var idx = self._box[].key_map[key]
                return len(self._box[].buckets[idx].h1_idle)
            except:
                pass
        return 0

    def active_h2_count_for(self, key: PoolKey) -> Int:
        if key in self._box[].key_map:
            try:
                var idx = self._box[].key_map[key]
                return len(self._box[].buckets[idx].h2_active)
            except:
                pass
        return 0

    def _send_h1_with_retry[
        I: Io
    ](
        mut self,
        mut io: I,
        bucket_idx: Int,
        box: MutPointer[_H1ClientBox, MutUntrackedOrigin],
        var req: Request,
        is_reused: Bool,
        stop_token: StopToken,
    ) raises HttpError -> Response:
        var req_idempotent = req.method.is_idempotent()
        var req_replayable = req.body.is_replayable()
        var can_retry_unused = is_reused and req_idempotent and req_replayable
        var box_ptr = box
        var conn = H1ClientConn(_box=box_ptr)
        var pool_opaque = self._box.unsafe_bitcast[NoneType]()
        if not Bool(box_ptr[].on_pool_return_fn):
            self._box[].retain()
        conn.set_pool_hooks(
            pool_opaque,
            bucket_idx,
            Optional[H1PoolReturnFn](_pool_h1_return_cb),
            Optional[H1PoolEvictFn](_pool_h1_evict_cb),
        )
        try:
            var resp = conn._send_mut(
                io,
                req,
                timeout=self._box[].timeout_config.request_timeout,
                stop_token=stop_token,
            )
            box_ptr = conn^.into_box()
            if not box_ptr[].in_stream_use:
                if self._box[].can_keep_h1_box(box_ptr):
                    self._box[].push_h1_idle(bucket_idx, box_ptr)
                else:
                    self._box[]._close_h1_box(io, box_ptr)
            return resp^
        except err:
            var wrote = conn.wrote_to_wire()
            box_ptr = conn^.into_box()
            self._box[]._close_h1_box(io, box_ptr)
            if (
                can_retry_unused
                and not wrote
                and not stop_token.stop_requested()
            ):
                return self.send(io, req^, stop_token)
            raise err^

    def _send_on_h2_core[
        I: Io
    ](
        mut self,
        mut io: I,
        core: MutPointer[_H2ClientCore, MutUntrackedOrigin],
        var req: Request,
        stop_token: StopToken,
    ) raises HttpError -> Response:
        core[].retain()
        var conn = H2ClientConn(_core=core)
        try:
            var resp = conn.send(
                io,
                req^,
                timeout=self._box[].timeout_config.request_timeout,
                stop_token=stop_token,
            )
            forget_deinit(conn^)
            _H2ClientCore.release_ptr(core)
            return resp^
        except err:
            forget_deinit(conn^)
            _H2ClientCore.release_ptr(core)
            raise err^

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        stop_token: StopToken = StopToken(),
    ) raises HttpError -> Response:
        """Checks out (or dials with single-flight coalescing) a connection and sends `req`.
        """
        if self._box[].closed:
            raise HttpError.simple(
                HttpErrorCode.CONNECTION_CLOSED, "HttpClient pool is closed"
            )
        if stop_token.stop_requested():
            raise HttpError.simple(
                HttpErrorCode.STOPPED, "HttpClient request stopped"
            )

        var bucket_idx, is_https = self._box[].get_or_create_bucket_from_uri(
            req.uri
        )
        var want_h2 = self._box[].pool_config.enable_h2 and (
            is_https or self._box[].pool_config.h2_prior_knowledge
        )
        var force_h1_after_alpn = False

        while True:
            if stop_token.stop_requested():
                raise HttpError.simple(
                    HttpErrorCode.STOPPED, "HttpClient request stopped"
                )
            var now_ns = io.io_now_ns()
            self._box[].reap_for_send(io, bucket_idx, now_ns)

            # 1. Existing multiplexed H2 connection
            if want_h2 and not force_h1_after_alpn:
                if case .some(h2_core) = self._box[].find_usable_h2(
                    bucket_idx, now_ns
                ):
                    return self._send_on_h2_core(io, h2_core, req^, stop_token)

                # 2. Join active single-flight dial if one is in progress
                var active_flight = self._box[].buckets[bucket_idx].dial_flight
                if case .some(flight) = active_flight:
                    flight[].retain()
                    var wait_dl = _compute_deadline_ns(
                        io,
                        Optional(
                            self._box[].timeout_config.connect_timeout
                        ) if self._box[].timeout_config.connect_timeout.as_ns()
                        > 0 else None,
                    )
                    while flight[].outcome == _FLIGHT_PENDING:
                        if stop_token.stop_requested():
                            _DialFlight.release_ptr(flight)
                            raise HttpError.simple(
                                HttpErrorCode.STOPPED,
                                "waiter stopped while coalescing connect",
                            )
                        var wait_rem: Optional[UInt64] = None
                        if case .some(dl) = wait_dl:
                            var wnow = io.io_now_ns()
                            if wnow >= dl:
                                _DialFlight.release_ptr(flight)
                                raise HttpError.simple(
                                    HttpErrorCode.TIMEOUT,
                                    (
                                        "connect timeout waiting for"
                                        " single-flight leader"
                                    ),
                                )
                            wait_rem = Optional(dl - wnow)
                        try:
                            if case .some(rem) = wait_rem:
                                if stop_token.stop_possible():
                                    io.async_op(
                                        WithStopToken(
                                            WithTimeout(
                                                flight[].notify.notified(), rem
                                            ),
                                            stop_token,
                                        )
                                    )
                                else:
                                    io.async_op(
                                        WithTimeout(
                                            flight[].notify.notified(), rem
                                        )
                                    )
                            elif stop_token.stop_possible():
                                io.async_op(
                                    WithStopToken(
                                        flight[].notify.notified(), stop_token
                                    )
                                )
                            else:
                                io.async_op(flight[].notify.notified())
                        except err:
                            _DialFlight.release_ptr(flight)
                            raise HttpError.from_io_error(
                                err,
                                "waiter failed awaiting single-flight connect",
                            )

                    var outcome = flight[].outcome
                    var ferr = flight[].err.copy()
                    _DialFlight.release_ptr(flight)

                    if outcome == _FLIGHT_H2_READY:
                        continue
                    if outcome == _FLIGHT_LEADER_ABORTED:
                        continue
                    if outcome == _FLIGHT_H1_FALLBACK:
                        force_h1_after_alpn = True
                    elif outcome == _FLIGHT_ERROR:
                        if case .some(ref e) = ferr:
                            raise e.copy()
                        raise HttpError.simple(
                            HttpErrorCode.IO, "single-flight dial failed"
                        )

            # 3. H1.1 LIFO idle pool checkout
            if (
                self._box[].pool_config.enable_h1
                and not self._box[].pool_config.h2_prior_knowledge
            ):
                if case .some(h1_box) = self._box[].pop_healthy_h1(
                    io, bucket_idx
                ):
                    return self._send_h1_with_retry(
                        io,
                        bucket_idx,
                        h1_box,
                        req^,
                        is_reused=True,
                        stop_token=stop_token,
                    )

            # 4. Dial a new connection (respecting max_total_conns with LRU eviction)
            self._box[].ensure_capacity_for_new_conn(io)

            if (
                want_h2
                and not force_h1_after_alpn
                and io.supports_concurrency()
            ):
                # Single-flight leader
                var flight = _DialFlight.allocate()
                self._box[].buckets[bucket_idx].dial_flight = Optional(flight)
                self._box[].total_conns += 1

                var dial_key = self._box[].buckets[bucket_idx].key.copy()
                var stream: MaybeTlsStream[TcpStream]
                try:
                    stream = _dial_stream(
                        io,
                        self._box[].dns_resolver,
                        self._box[].tls_connector,
                        dial_key,
                        self._box[].timeout_config.connect_timeout,
                        stop_token,
                    )
                except err:
                    if self._box[].total_conns > 0:
                        self._box[].total_conns -= 1
                    self._box[].buckets[bucket_idx].dial_flight = None
                    if (
                        err.is_stopped()
                        or err.is_timeout()
                        or err.code == HttpErrorCode.CANCEL
                    ):
                        flight[].outcome = _FLIGHT_LEADER_ABORTED
                    else:
                        flight[].outcome = _FLIGHT_ERROR
                        flight[].err = Optional(err.copy())
                    flight[].notify.notify_all()
                    _DialFlight.release_ptr(flight)
                    raise err^

                # Check ALPN negotiation for HTTPS (or h2_prior_knowledge for HTTP)
                var negotiated_h2 = False
                if not is_https:
                    negotiated_h2 = self._box[].pool_config.h2_prior_knowledge
                else:
                    try:
                        if case .some(info) = stream.connection_info():
                            if case .some(proto) = info.alpn:
                                if proto == "h2":
                                    negotiated_h2 = True
                    except:
                        pass

                if negotiated_h2:
                    var h2_conn: H2ClientConn
                    try:
                        h2_conn = H2ClientConn.handshake(
                            io,
                            stream^,
                            config=self._box[].h2_settings,
                            is_https=is_https,
                            max_unread_body_drain_bytes=self._box[].pool_config.max_unread_body_drain_bytes,
                        )
                    except err:
                        if self._box[].total_conns > 0:
                            self._box[].total_conns -= 1
                        self._box[].buckets[bucket_idx].dial_flight = None
                        flight[].outcome = _FLIGHT_ERROR
                        flight[].err = Optional(err.copy())
                        flight[].notify.notify_all()
                        _DialFlight.release_ptr(flight)
                        raise err^

                    var core = h2_conn.core_ptr()
                    forget_deinit(h2_conn^)
                    var tmp_h2 = H2ClientConn(_core=core)
                    tmp_h2.set_goaway_callback(
                        self._box.unsafe_bitcast[NoneType](),
                        Optional[H2GoawayCallbackFn](_pool_h2_goaway_cb),
                    )
                    forget_deinit(tmp_h2^)
                    self._box[].buckets[bucket_idx].h2_active.append(core)
                    self._box[].buckets[bucket_idx].dial_flight = None
                    flight[].outcome = _FLIGHT_H2_READY
                    flight[].notify.notify_all()
                    _DialFlight.release_ptr(flight)
                    return self._send_on_h2_core(io, core, req^, stop_token)

                # ALPN fallback to HTTP/1.1 without discarding the established stream!
                if not self._box[].pool_config.enable_h1:
                    stream^.abort(io)
                    if self._box[].total_conns > 0:
                        self._box[].total_conns -= 1
                    self._box[].buckets[bucket_idx].dial_flight = None
                    var err = HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "ALPN did not negotiate h2 and HTTP/1.1 is disabled",
                    )
                    flight[].outcome = _FLIGHT_ERROR
                    flight[].err = Optional(err.copy())
                    flight[].notify.notify_all()
                    _DialFlight.release_ptr(flight)
                    raise err^

                self._box[].buckets[bucket_idx].dial_flight = None
                flight[].outcome = _FLIGHT_H1_FALLBACK
                flight[].notify.notify_all()
                _DialFlight.release_ptr(flight)

                var h1_conn = H1ClientConn(
                    io,
                    stream^,
                    limits=self._box[].h1_limits,
                    max_unread_body_drain_bytes=self._box[].pool_config.max_unread_body_drain_bytes,
                )
                var h1_box = h1_conn^.into_box()
                return self._send_h1_with_retry(
                    io,
                    bucket_idx,
                    h1_box,
                    req^,
                    is_reused=False,
                    stop_token=stop_token,
                )

            # Plain/TLS HTTP/1.1 dial (or H2 disabled)
            if not self._box[].pool_config.enable_h1:
                raise HttpError.simple(
                    HttpErrorCode.INVALID_CONFIG,
                    "both enable_h1 and enable_h2 are unavailable for target",
                )
            self._box[].total_conns += 1
            var dial_key = self._box[].buckets[bucket_idx].key.copy()
            var stream: MaybeTlsStream[TcpStream]
            try:
                stream = _dial_stream(
                    io,
                    self._box[].dns_resolver,
                    self._box[].tls_connector,
                    dial_key,
                    self._box[].timeout_config.connect_timeout,
                    stop_token,
                )
            except err:
                if self._box[].total_conns > 0:
                    self._box[].total_conns -= 1
                raise err^

            var h1_conn = H1ClientConn(
                io,
                stream^,
                limits=self._box[].h1_limits,
                max_unread_body_drain_bytes=self._box[].pool_config.max_unread_body_drain_bytes,
            )
            var h1_box = h1_conn^.into_box()
            return self._send_h1_with_retry(
                io,
                bucket_idx,
                h1_box,
                req^,
                is_reused=False,
                stop_token=stop_token,
            )

    def reap_expired[I: Io](mut self, mut io: I):
        self._box[].reap_pending_and_expired(io)

    def close[I: Io](deinit self, mut io: I):
        var box = self._box
        forget_deinit(self^)
        box[].close_all(io)
        _ClientPoolBox.release_ptr(box)
