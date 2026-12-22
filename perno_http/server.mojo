"""Top-level `HttpServer`, `ClosingHttpConnection`, ALPN/`h2c` dispatch, and multi-shard orchestration."""

from std.atomic import Atomic
from std.collections import List, Optional
from std.memory import MutPointer, Pointer

from perno import (
    Duration,
    FiberIo,
    IoError,
    IoGroup,
    Runtime,
    SockAddr,
    StopToken,
    TcpListener,
    TcpStream,
)
from perno.service import MakeService, Service, SharedMakeService
from perno.spi import (
    Deadline,
    Io,
    Proactor,
    Send,
    Sync,
)
from perno_tls import (
    MaybeTlsStream,
    TlsConnectionInfo,
    TlsIncoming,
    TlsListener,
    TlsStream,
)

from perno_http.connection_info import ArcConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.experimental import HttpRuntimeStats
from perno_http.h1_server import (
    serve_h1_connection,
    serve_h1_connection_with_slab,
)
from perno_http.h2_server import (
    serve_h2_connection,
    serve_h2_connection_with_slab,
)
from perno_http.server_config import (
    NoopUpgradeHandler,
    ServerConfig,
    UpgradeHandler,
)
from perno_http.slab import ConnReadSlab
from perno_http.spi.simd_scan import (
    H2_CLIENT_PREFACE,
    PrefaceMatch,
    is_h2_preface_prefix,
)


comptime HTTP_DEFAULT_FIBER_STACK_BYTES: Int = 256 * 1024


# ===-----------------------------------------------------------------------===#
# Low-level Stream Helpers & Protocol Dispatch
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _close_or_abort_stream[
    I: Io
](mut io: I, var stream: MaybeTlsStream[TcpStream]):
    try:
        stream^.close(io)
    except:
        pass


@inline(.always)
def _close_tcp_quiet[I: Io](mut io: I, var tcp: TcpStream):
    try:
        tcp^.close(io)
    except:
        pass


@inline(.always)
def _safe_peer_addr[I: Io](mut io: I, mut tcp: TcpStream) -> SockAddr:
    try:
        return tcp.peer_addr(io)
    except:
        return SockAddr()


@inline(.always)
def _safe_local_addr[I: Io](mut io: I, mut tcp: TcpStream) -> SockAddr:
    try:
        return tcp.local_addr(io)
    except:
        return SockAddr()


@inline(.always)
def _safe_tls_peer_addr[
    I: Io
](mut io: I, tls: TlsStream[TcpStream]) -> SockAddr:
    try:
        return tls.peer_addr(io)
    except:
        return SockAddr()


@inline(.always)
def _safe_tls_local_addr[
    I: Io
](mut io: I, tls: TlsStream[TcpStream]) -> SockAddr:
    try:
        return tls.local_addr(io)
    except:
        return SockAddr()


@inline(.always)
def _is_h2_alpn(alpn: Optional[String]) -> Bool:
    if case .some(ref proto) = alpn:
        return proto == "h2"
    return False


struct _StatsConnGuard(Deinitable, not Movable):
    var _stats: Optional[MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]]

    @inline(.always)
    def __init__(
        out self,
        stats: Optional[MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]],
    ):
        self._stats = stats
        if case .some(sp) = self._stats:
            sp[].record_accept()

    @inline(.always)
    def __deinit__(deinit self):
        if case .some(sp) = self._stats:
            sp[].record_close()


def serve_connection_stream[
    I: Io,
    S: Service & Copyable & Deinitable,
    U: UpgradeHandler,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    var upgrade_handler: U,
    conn_info: Optional[ArcConnectionInfo] = None,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    """Dispatches an already-established `MaybeTlsStream[TcpStream]` to H2 or H1.1.

    Routes TLS connections via negotiated ALPN (`"h2"` -> HTTP/2, otherwise HTTP/1.1),
    and plaintext connections via optional HTTP/2 prior-knowledge preface sniffing
    (`PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n`) without losing pre-read bytes.
    """
    var _stats_guard = _StatsConnGuard(stats)
    if stream.is_tls():
        var is_h2 = False
        if case .some(alpn) = stream.selected_alpn():
            is_h2 = alpn == "h2"
        elif case .some(ref ci) = conn_info:
            if ci.is_tls():
                is_h2 = _is_h2_alpn(ci.alpn())

        if is_h2:
            if config.enable_h2:
                serve_h2_connection(
                    io,
                    stream^,
                    conn_info,
                    svc,
                    date_cache,
                    config,
                    stop_token,
                    stats,
                )
            else:
                _close_or_abort_stream(io, stream^)
        else:
            if config.enable_h1:
                serve_h1_connection(
                    io,
                    stream^,
                    conn_info,
                    svc,
                    date_cache,
                    config,
                    upgrade_handler,
                    stop_token,
                    stats,
                )
            else:
                _close_or_abort_stream(io, stream^)
        return

    # Plaintext connection: if only h2c prior-knowledge is enabled, enter H2 directly
    # so server sends initial SETTINGS and replies GOAWAY(PROTOCOL_ERROR) on bad preface.
    if (
        config.enable_h2
        and config.enable_h2c_prior_knowledge
        and not config.enable_h1
    ):
        serve_h2_connection(
            io,
            stream^,
            conn_info,
            svc,
            date_cache,
            config,
            stop_token,
            stats,
        )
        return

    # Plaintext connection: detect h2c prior knowledge if both enabled.
    if config.enable_h2 and config.enable_h2c_prior_knowledge:
        var slab = ConnReadSlab(
            slab_size=config.limits.read_slab_size,
            min_read_chunk=config.limits.min_read_chunk,
        )
        var header_dl = Deadline.NEVER
        var header_dl_armed = False
        if case .some(hrt) = config.header_read_timeout:
            header_dl = Deadline.after(io, hrt)
            header_dl_armed = True

        while True:
            if stop_token.stop_requested():
                _close_or_abort_stream(io, stream^)
                return

            if slab.readable_len() > 0:
                var pm = is_h2_preface_prefix(slab.readable_span())
                if pm == PrefaceMatch.MATCHED:
                    serve_h2_connection_with_slab(
                        io,
                        stream^,
                        conn_info,
                        slab^,
                        svc,
                        date_cache,
                        config,
                        stop_token,
                        stats,
                    )
                    return
                if pm == PrefaceMatch.MISMATCH:
                    if config.enable_h1:
                        serve_h1_connection_with_slab(
                            io,
                            stream^,
                            conn_info,
                            slab^,
                            svc,
                            date_cache,
                            config,
                            upgrade_handler,
                            stop_token,
                            stats,
                        )
                    else:
                        serve_h2_connection_with_slab(
                            io,
                            stream^,
                            conn_info,
                            slab^,
                            svc,
                            date_cache,
                            config,
                            stop_token,
                            stats,
                        )
                    return

            var read_timeout: Optional[Duration] = None
            if header_dl_armed:
                var rem_ns = header_dl.remaining_ns(io)
                if rem_ns == 0:
                    _close_or_abort_stream(io, stream^)
                    return
                read_timeout = Optional(Duration.ns(rem_ns))

            slab.prepare_read()
            var wsp = slab.writable_span()
            if len(wsp) == 0:
                _close_or_abort_stream(io, stream^)
                return

            var n: Int
            try:
                n = stream.read_with(io, wsp, read_timeout, stop_token)
            except:
                _close_or_abort_stream(io, stream^)
                return

            if n <= 0:
                _close_or_abort_stream(io, stream^)
                return
            if case .some(stp) = stats:
                stp[].bytes_read += UInt64(n)
            slab.commit_read(n)

    if config.enable_h1:
        serve_h1_connection(
            io,
            stream^,
            conn_info,
            svc,
            date_cache,
            config,
            upgrade_handler,
            stop_token,
            stats,
        )
    elif config.enable_h2:
        serve_h2_connection(
            io,
            stream^,
            conn_info,
            svc,
            date_cache,
            config,
            stop_token,
            stats,
        )
    else:
        _close_or_abort_stream(io, stream^)


def serve_connection_stream[
    I: Io,
    S: Service & Copyable & Deinitable,
](
    mut io: I,
    var stream: MaybeTlsStream[TcpStream],
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    conn_info: Optional[ArcConnectionInfo] = None,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    """Dispatches a `MaybeTlsStream[TcpStream]` using `NoopUpgradeHandler`."""
    serve_connection_stream(
        io,
        stream^,
        svc,
        date_cache,
        config,
        NoopUpgradeHandler(),
        conn_info,
        stop_token,
        stats,
    )


def serve_accepted_tcp[
    I: Io,
    S: Service & Copyable & Deinitable,
    U: UpgradeHandler,
](
    mut io: I,
    var tcp: TcpStream,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    var upgrade_handler: U,
    peer_addr: Optional[SockAddr] = None,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    """Completes optional off-loop TLS handshake on `tcp`, populates `ArcConnectionInfo` if enabled, and serves.
    """
    if case .some(ref acc) = config.tls_acceptor:
        var paddr = peer_addr.value().copy() if peer_addr else (
            _safe_peer_addr(
                io, tcp
            ) if config.capture_connection_info else SockAddr()
        )
        var inc = TlsIncoming(
            tcp^, paddr, acc.copy(), config.tls_handshake_timeout
        )
        var tls: TlsStream[TcpStream]
        try:
            tls = inc^.handshake(io, config.tls_handshake_timeout, stop_token)
        except:
            # TlsIncoming.handshake closes `tcp` on any handshake error/timeout/stop.
            return
        var alpn_h2 = False
        var sel_alpn_str: Optional[String] = None
        if case .some(proto) = tls.selected_alpn():
            alpn_h2 = proto == "h2"
            if (
                config.capture_connection_info
                and not config.capture_tls_connection_info
            ):
                sel_alpn_str = Optional(String(proto))
        if (alpn_h2 and not config.enable_h2) or (
            not alpn_h2 and not config.enable_h1
        ):
            try:
                tls^.close(io, Optional(Duration.secs(2)))
            except:
                pass
            return
        var ci_opt: Optional[ArcConnectionInfo] = None
        if config.capture_connection_info:
            var laddr = _safe_tls_local_addr(io, tls)
            var tls_info: Optional[TlsConnectionInfo] = None
            if config.capture_tls_connection_info:
                try:
                    tls_info = Optional(tls.connection_info())
                except:
                    pass
            ci_opt = Optional(
                ArcConnectionInfo.create(
                    paddr, laddr, tls_info^, is_tls=True, alpn=sel_alpn_str
                )
            )
        serve_connection_stream(
            io,
            MaybeTlsStream[TcpStream].tls(tls^),
            svc,
            date_cache,
            config,
            upgrade_handler^,
            ci_opt,
            stop_token,
            stats,
        )
        return

    var ci_opt: Optional[ArcConnectionInfo] = None
    if config.capture_connection_info:
        var paddr = peer_addr.value().copy() if peer_addr else _safe_peer_addr(
            io, tcp
        )
        var laddr = _safe_local_addr(io, tcp)
        ci_opt = Optional(ArcConnectionInfo.create(paddr, laddr, None))
    serve_connection_stream(
        io,
        MaybeTlsStream[TcpStream].plain(tcp^),
        svc,
        date_cache,
        config,
        upgrade_handler^,
        ci_opt,
        stop_token,
        stats,
    )


def serve_accepted_tls[
    I: Io,
    S: Service & Copyable & Deinitable,
    U: UpgradeHandler,
](
    mut io: I,
    var inc: TlsIncoming,
    peer_addr: SockAddr,
    mut svc: S,
    mut date_cache: DateCache,
    config: ServerConfig,
    var upgrade_handler: U,
    stop_token: StopToken = StopToken(),
    stats: Optional[
        MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
    ] = None,
) raises:
    """Completes `TlsIncoming.handshake` inside the connection fiber, populates `ArcConnectionInfo` if enabled, and serves.
    """
    var tls: TlsStream[TcpStream]
    try:
        tls = inc^.handshake(io, config.tls_handshake_timeout, stop_token)
    except:
        return
    var alpn_h2 = False
    var sel_alpn_str: Optional[String] = None
    if case .some(proto) = tls.selected_alpn():
        alpn_h2 = proto == "h2"
        if (
            config.capture_connection_info
            and not config.capture_tls_connection_info
        ):
            sel_alpn_str = Optional(String(proto))
    if (alpn_h2 and not config.enable_h2) or (
        not alpn_h2 and not config.enable_h1
    ):
        try:
            tls^.close(io, Optional(Duration.secs(2)))
        except:
            pass
        return
    var ci_opt: Optional[ArcConnectionInfo] = None
    if config.capture_connection_info:
        var laddr = _safe_tls_local_addr(io, tls)
        var tls_info: Optional[TlsConnectionInfo] = None
        if config.capture_tls_connection_info:
            try:
                tls_info = Optional(tls.connection_info())
            except:
                pass
        ci_opt = Optional(
            ArcConnectionInfo.create(
                peer_addr, laddr, tls_info^, is_tls=True, alpn=sel_alpn_str
            )
        )
    serve_connection_stream(
        io,
        MaybeTlsStream[TcpStream].tls(tls^),
        svc,
        date_cache,
        config,
        upgrade_handler^,
        ci_opt,
        stop_token,
        stats,
    )


# ===-----------------------------------------------------------------------===#
# Linear ClosingHttpConnection (`not Deinitable`)
# ===-----------------------------------------------------------------------===#


struct ClosingHttpConnection[io_origin: MutOrigin, //, I: Io](
    not Deinitable, Movable
):
    """Linear accepted-connection guard preventing silent socket leaks.

    Must be explicitly consumed via `.serve(...)`, `.close()`, or `.abort()`.
    """

    var _io: MutPointer[Self.I, Self.io_origin]
    var _stream: MaybeTlsStream[TcpStream]
    var _conn_info: Optional[ArcConnectionInfo]

    def __init__(
        out self,
        ref[Self.io_origin] io: Self.I,
        var stream: MaybeTlsStream[TcpStream],
        conn_info: Optional[ArcConnectionInfo] = None,
    ):
        self._io = Pointer(to=io)
        self._stream = stream^
        self._conn_info = conn_info.copy()

    def __init__(out self, *, deinit move: Self):
        self._io = move._io
        self._stream = move._stream^
        self._conn_info = move._conn_info^

    @staticmethod
    def from_tcp(
        ref[Self.io_origin] io: Self.I,
        var tcp: TcpStream,
    ) -> Self:
        var paddr = _safe_peer_addr(io, tcp)
        var laddr = _safe_local_addr(io, tcp)
        var ci = ArcConnectionInfo.create(paddr, laddr, None)
        return Self(
            io,
            MaybeTlsStream[TcpStream].plain(tcp^),
            Optional(ci^),
        )

    @staticmethod
    def from_tls(
        ref[Self.io_origin] io: Self.I,
        var tls: TlsStream[TcpStream],
    ) -> Self:
        var paddr = _safe_tls_peer_addr(io, tls)
        var laddr = _safe_tls_local_addr(io, tls)
        var tls_info: Optional[TlsConnectionInfo] = None
        try:
            tls_info = Optional(tls.connection_info())
        except:
            pass
        var ci = ArcConnectionInfo.create(paddr, laddr, tls_info^)
        return Self(
            io,
            MaybeTlsStream[TcpStream].tls(tls^),
            Optional(ci^),
        )

    @inline(.always)
    def conn_info(self) -> Optional[ArcConnectionInfo]:
        return self._conn_info.copy()

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._stream.is_tls()

    def serve[
        S: Service & Copyable & Deinitable,
        U: UpgradeHandler,
    ](
        deinit self,
        mut svc: S,
        mut date_cache: DateCache,
        config: ServerConfig,
        var upgrade_handler: U,
        stop_token: StopToken = StopToken(),
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Serves the connection through H2/H1.1 and consumes this linear handle.
        """
        serve_connection_stream(
            self._io[],
            self._stream^,
            svc,
            date_cache,
            config,
            upgrade_handler^,
            self._conn_info,
            stop_token,
            stats,
        )

    def serve[
        S: Service & Copyable & Deinitable,
    ](
        deinit self,
        mut svc: S,
        mut date_cache: DateCache,
        config: ServerConfig,
        stop_token: StopToken = StopToken(),
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Serves the connection using `NoopUpgradeHandler` and consumes this linear handle.
        """
        serve_connection_stream(
            self._io[],
            self._stream^,
            svc,
            date_cache,
            config,
            NoopUpgradeHandler(),
            self._conn_info,
            stop_token,
            stats,
        )

    def close(deinit self):
        """Gracefully closes the underlying transport without serving requests.
        """
        _close_or_abort_stream(self._io[], self._stream^)

    def abort(deinit self):
        """Immediately aborts the underlying transport."""
        self._stream^.abort(self._io[])


# ===-----------------------------------------------------------------------===#
# Per-Shard State & Connection Fiber Tasks
# ===-----------------------------------------------------------------------===#


@align(128)
struct _ShardHttpSlot[U: UpgradeHandler & Copyable](Deinitable, Movable):
    """Cache-line-isolated per-shard `DateCache`, `UpgradeHandler`, and `HttpRuntimeStats`.
    """

    var date_cache: DateCache
    var upgrade_handler: Self.U
    var stats: HttpRuntimeStats

    def __init__(out self, var upgrade_handler: Self.U):
        self.date_cache = DateCache()
        self.upgrade_handler = upgrade_handler^
        self.stats = HttpRuntimeStats()


struct _TcpConnTaskArg[
    S: Service & Copyable & Deinitable, U: UpgradeHandler & Copyable
](Deinitable, Movable):
    var tcp: TcpStream
    var svc: Self.S
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin]
    var uh: Self.U
    var tok: StopToken
    var stats: Optional[MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]]

    def __init__(
        out self,
        var tcp: TcpStream,
        var svc: Self.S,
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin],
        var uh: Self.U,
        tok: StopToken,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self.tcp = tcp^
        self.svc = svc^
        self.dc = dc
        self.cfg = cfg
        self.uh = uh^
        self.tok = tok.copy()
        self.stats = stats

    def into_parts(
        deinit self,
    ) -> Tuple[TcpStream, Self.S, Self.U, StopToken]:
        return (self.tcp^, self.svc^, self.uh^, self.tok^)


def _tcp_conn_fiber[
    I: Io,
    S: Service & Copyable & Deinitable,
    U: UpgradeHandler & Copyable,
](mut cio: I, var arg: _TcpConnTaskArg[S, U]) raises:
    var dc_ptr = arg.dc
    var cfg_ptr = arg.cfg
    var stats_ptr = arg.stats
    var c, conn_svc, conn_uh, tok = arg^.into_parts()
    try:
        serve_accepted_tcp(
            cio,
            c^,
            conn_svc,
            dc_ptr[],
            cfg_ptr[],
            conn_uh^,
            None,
            tok,
            stats_ptr,
        )
    except:
        pass


struct _TlsConnTaskArg[
    S: Service & Copyable & Deinitable, U: UpgradeHandler & Copyable
](Deinitable, Movable):
    var inc: TlsIncoming
    var paddr: SockAddr
    var svc: Self.S
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin]
    var uh: Self.U
    var tok: StopToken
    var stats: Optional[MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]]

    def __init__(
        out self,
        var inc: TlsIncoming,
        paddr: SockAddr,
        var svc: Self.S,
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUnsafeUntrackedOrigin],
        var uh: Self.U,
        tok: StopToken,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self.inc = inc^
        self.paddr = paddr.copy()
        self.svc = svc^
        self.dc = dc
        self.cfg = cfg
        self.uh = uh^
        self.tok = tok.copy()
        self.stats = stats

    def into_parts(
        deinit self,
    ) -> Tuple[TlsIncoming, SockAddr, Self.S, Self.U, StopToken]:
        return (self.inc^, self.paddr^, self.svc^, self.uh^, self.tok^)


def _tls_conn_fiber[
    I: Io,
    S: Service & Copyable & Deinitable,
    U: UpgradeHandler & Copyable,
](mut cio: I, var arg: _TlsConnTaskArg[S, U]) raises:
    var dc_ptr = arg.dc
    var cfg_ptr = arg.cfg
    var stats_ptr = arg.stats
    var inc, paddr, conn_svc, conn_uh, tok = arg^.into_parts()
    try:
        serve_accepted_tls(
            cio,
            inc^,
            paddr,
            conn_svc,
            dc_ptr[],
            cfg_ptr[],
            conn_uh^,
            tok,
            stats_ptr,
        )
    except:
        pass


# ===-----------------------------------------------------------------------===#
# HttpServer Public Facade
# ===-----------------------------------------------------------------------===#


struct HttpServer(Copyable, Defaultable, Deinitable, Movable, Send):
    """High-performance HTTP/1.1 + HTTP/2 server facade over `perno` and `perno-tls`.
    """

    var config: ServerConfig

    def __init__(out self):
        self.config = ServerConfig()

    def __init__(out self, var config: ServerConfig):
        self.config = config^

    def __init__(out self, *, copy: Self):
        self.config = copy.config.copy()

    def serve_connection[
        I: Io,
        S: Service & Copyable & Deinitable,
    ](
        self,
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        mut svc: S,
        mut date_cache: DateCache,
        conn_info: Optional[ArcConnectionInfo] = None,
        stop_token: StopToken = StopToken(),
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Serves a single `MaybeTlsStream[TcpStream]` connection with `NoopUpgradeHandler`.
        """
        serve_connection_stream(
            io,
            stream^,
            svc,
            date_cache,
            self.config,
            NoopUpgradeHandler(),
            conn_info,
            stop_token,
            stats,
        )

    def serve_connection[
        I: Io,
        S: Service & Copyable & Deinitable,
        U: UpgradeHandler,
    ](
        self,
        mut io: I,
        var stream: MaybeTlsStream[TcpStream],
        mut svc: S,
        mut date_cache: DateCache,
        var upgrade_handler: U,
        conn_info: Optional[ArcConnectionInfo] = None,
        stop_token: StopToken = StopToken(),
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Serves a single `MaybeTlsStream[TcpStream]` connection with a custom `UpgradeHandler`.
        """
        serve_connection_stream(
            io,
            stream^,
            svc,
            date_cache,
            self.config,
            upgrade_handler^,
            conn_info,
            stop_token,
            stats,
        )

    def serve_listener[
        I: Io,
        S: Service & Copyable & Deinitable,
        U: UpgradeHandler & Copyable,
    ](
        self,
        mut io: I,
        var listener: TcpListener,
        mut svc: S,
        mut date_cache: DateCache,
        var upgrade_handler: U,
        stop_token: StopToken = StopToken(),
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Accepts and serves connections on a single shard over any `I: Io` (including `SimProactor`).
        """
        var grp = IoGroup.for_io(io)
        if self.config.max_connections_per_shard > 0:
            grp.set_max_concurrency(self.config.max_connections_per_shard)

        var cfg_copy = self.config.copy()
        var dc_ptr = Pointer(to=date_cache).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var cfg_ptr = Pointer(to=cfg_copy).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        var loop_err: Optional[Error] = None
        try:
            with listener^.closing(io) as l:
                while not stop_token.stop_requested():
                    var tcp: TcpStream
                    try:
                        tcp = l[].accept_resilient(io, stop_token)
                    except acc_err:
                        if (
                            acc_err == IoError.STOPPED
                            or acc_err == IoError.CANCELED
                        ):
                            break
                        raise acc_err.to_error()

                    var carg = _TcpConnTaskArg[S, U](
                        tcp^,
                        svc.copy(),
                        dc_ptr,
                        cfg_ptr,
                        upgrade_handler.copy(),
                        stop_token,
                        stats,
                    )
                    grp.spawn(
                        io,
                        carg^,
                        _tcp_conn_fiber[I, S, U],
                        usable_stack_bytes,
                    )
                    _ = grp.reap_completed(io.worker())
        except e:
            loop_err = Optional(e^)

        _ = grp^.wait_all(io)
        svc.on_shard_shutdown(io)
        _ = cfg_copy^
        _ = upgrade_handler^
        if case .some(ref err) = loop_err:
            raise err.copy()

    def serve_listener[
        I: Io,
        S: Service & Copyable & Deinitable,
    ](
        self,
        mut io: I,
        var listener: TcpListener,
        mut svc: S,
        mut date_cache: DateCache,
        stop_token: StopToken = StopToken(),
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Accepts and serves connections on a single shard using `NoopUpgradeHandler`.
        """
        self.serve_listener(
            io,
            listener^,
            svc,
            date_cache,
            NoopUpgradeHandler(),
            stop_token,
            usable_stack_bytes,
            stats,
        )

    def serve_tls_listener[
        I: Io,
        S: Service & Copyable & Deinitable,
        U: UpgradeHandler & Copyable,
    ](
        self,
        mut io: I,
        var listener: TlsListener,
        mut svc: S,
        mut date_cache: DateCache,
        var upgrade_handler: U,
        stop_token: StopToken = StopToken(),
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Accepts via `TlsListener.accept_incoming` and handshakes off-loop in connection fibers.
        """
        var grp = IoGroup.for_io(io)
        if self.config.max_connections_per_shard > 0:
            grp.set_max_concurrency(self.config.max_connections_per_shard)

        var cfg_copy = self.config.copy()
        var dc_ptr = Pointer(to=date_cache).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var cfg_ptr = Pointer(to=cfg_copy).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        var tls_backoff_ns: UInt64 = 5_000_000
        var loop_err: Optional[Error] = None
        try:
            with listener^.closing(io) as l:
                while not stop_token.stop_requested():
                    var accepted: Tuple[TlsIncoming, SockAddr]
                    try:
                        accepted = l[].accept_incoming(io, stop_token)
                        tls_backoff_ns = 5_000_000
                    except acc_err:
                        if (
                            acc_err == IoError.STOPPED
                            or acc_err == IoError.CANCELED
                        ):
                            break
                        if (
                            acc_err == IoError.CONNABORTED
                            or acc_err == IoError.CONNRESET
                            or acc_err == IoError.INTR
                            or acc_err == IoError.AGAIN
                        ):
                            continue
                        if (
                            acc_err.is_transient_accept_error()
                            or acc_err.is_transient()
                        ):
                            if stop_token.stop_requested():
                                break
                            try:
                                io.io_sleep_ns(tls_backoff_ns)
                            except:
                                break
                            var next_b = tls_backoff_ns * 2
                            tls_backoff_ns = (
                                next_b if next_b
                                <= 100_000_000 else UInt64(100_000_000)
                            )
                            continue
                        raise acc_err.to_error()

                    var inc, paddr = accepted^
                    var carg = _TlsConnTaskArg[S, U](
                        inc^,
                        paddr,
                        svc.copy(),
                        dc_ptr,
                        cfg_ptr,
                        upgrade_handler.copy(),
                        stop_token,
                        stats,
                    )
                    grp.spawn(
                        io,
                        carg^,
                        _tls_conn_fiber[I, S, U],
                        usable_stack_bytes,
                    )
                    _ = grp.reap_completed(io.worker())
        except e:
            loop_err = Optional(e^)

        _ = grp^.wait_all(io)
        svc.on_shard_shutdown(io)
        _ = cfg_copy^
        _ = upgrade_handler^
        if case .some(ref err) = loop_err:
            raise err.copy()

    def serve_tls_listener[
        I: Io,
        S: Service & Copyable & Deinitable,
    ](
        self,
        mut io: I,
        var listener: TlsListener,
        mut svc: S,
        mut date_cache: DateCache,
        stop_token: StopToken = StopToken(),
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Accepts via `TlsListener.accept_incoming` using `NoopUpgradeHandler`.
        """
        self.serve_tls_listener(
            io,
            listener^,
            svc,
            date_cache,
            NoopUpgradeHandler(),
            stop_token,
            usable_stack_bytes,
            stats,
        )

    def serve_all_shards[
        P: Proactor,
        M: MakeService & Sync,
        U: UpgradeHandler & Copyable & Send,
    ](
        self,
        mut rt: Runtime[P],
        addr: SockAddr,
        mut make_svc: M,
        var upgrade_handler: U,
        on_bound: Optional[
            MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
        ] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Runs shared-nothing HTTP server across all P-core shards of `Runtime[P]`.

        Delegates Linux `SO_REUSEPORT` port-0 bind coordination and macOS
        Shard-0 FD handoff to `Runtime.serve_service_all_shards` /
        `ShardedTcpListener`. Each shard instantiates its own `!Send` `M.Svc`
        via `make_svc.make_service(shard_idx)`, runs off-loop TLS handshakes
        inside connection fibers, drains all active connection fibers via
        `IoGroup.wait_all(io)`, and invokes `make_svc.on_shard_shutdown(io, svc)`
        before dropping `svc` on its owning shard thread.

        When `stats` is provided, each shard updates its own cache-line-isolated
        `HttpRuntimeStats` counter with zero cross-thread contention and merges
        all shard totals into `stats.value()[]` after shutdown completes.
        """
        var n_shards = rt.num_p_shards()
        if n_shards < 1:
            n_shards = 1
        var slots = List[_ShardHttpSlot[U]](capacity=n_shards)
        for _ in range(n_shards):
            slots.append(_ShardHttpSlot[U](upgrade_handler.copy()))
        var slots_ptr = slots.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var cfg_copy = self.config.copy()
        var cfg_ptr = Pointer(to=cfg_copy).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var track_stats = Bool(stats)

        def _http_conn_handler(
            mut cio: FiberIo[P],
            var tcp: TcpStream,
            peer_addr: SockAddr,
            var conn_svc: M.Svc,
            shard_idx: Int,
            tok: StopToken,
        ) raises {imm slots_ptr, imm cfg_ptr, imm n_shards, imm track_stats}:
            var sidx = shard_idx if shard_idx < n_shards else 0
            ref slot = slots_ptr[unsafe_offset=sidx]
            var shard_stats: Optional[
                MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
            ] = None
            if track_stats:
                shard_stats = Optional(
                    Pointer(to=slot.stats).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                )
            serve_accepted_tcp(
                cio,
                tcp^,
                conn_svc,
                slot.date_cache,
                cfg_ptr[],
                slot.upgrade_handler.copy(),
                Optional(peer_addr.copy()),
                tok,
                shard_stats,
            )

        rt.serve_service_all_shards(
            addr,
            make_svc,
            _http_conn_handler,
            reuse_port=self.config.reuse_port,
            backlog=self.config.backlog,
            max_connections_per_shard=self.config.max_connections_per_shard,
            usable_stack_bytes=usable_stack_bytes,
            on_bound=on_bound,
            ready_flag=ready_flag,
        )
        if case .some(out_stats) = stats:
            for i in range(n_shards):
                out_stats[].add_from(slots[i].stats)
        _ = cfg_copy^
        _ = slots^
        _ = upgrade_handler^

    def serve_all_shards[
        P: Proactor,
        M: MakeService & Sync,
    ](
        self,
        mut rt: Runtime[P],
        addr: SockAddr,
        mut make_svc: M,
        on_bound: Optional[
            MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
        ] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Runs `serve_all_shards` across all P-core shards using `NoopUpgradeHandler`.
        """
        self.serve_all_shards(
            rt,
            addr,
            make_svc,
            NoopUpgradeHandler(),
            on_bound,
            ready_flag,
            usable_stack_bytes,
            stats,
        )

    def serve_all_shards[
        P: Proactor,
        S: Service & Copyable & Deinitable & Send,
        U: UpgradeHandler & Copyable & Send,
    ](
        self,
        mut rt: Runtime[P],
        addr: SockAddr,
        var svc: S,
        var upgrade_handler: U,
        on_bound: Optional[
            MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
        ] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Convenience overload wrapping a `Copyable + Send` `Service` with a custom `UpgradeHandler`.
        """
        var make = SharedMakeService[S](svc^)
        self.serve_all_shards(
            rt,
            addr,
            make,
            upgrade_handler^,
            on_bound,
            ready_flag,
            usable_stack_bytes,
            stats,
        )

    def serve_all_shards[
        P: Proactor,
        S: Service & Copyable & Deinitable & Send,
    ](
        self,
        mut rt: Runtime[P],
        addr: SockAddr,
        var svc: S,
        on_bound: Optional[
            MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
        ] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises:
        """Convenience overload wrapping a `Copyable + Send` `Service` in `SharedMakeService`.
        """
        var make = SharedMakeService[S](svc^)
        self.serve_all_shards(
            rt,
            addr,
            make,
            NoopUpgradeHandler(),
            on_bound,
            ready_flag,
            usable_stack_bytes,
            stats,
        )
