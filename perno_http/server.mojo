"""Top-level `HttpServer`, `ClosingHttpConnection`, ALPN/`h2c` dispatch, and multi-shard orchestration."""

from std.atomic import Atomic, fence, Ordering
from std.collections import List, Optional
from std.memory import (
    Allocation,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.sys import CompilationTarget

from perno.core.combinators import with_stop_token
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.core.traits import Send, Sync
from perno.fiber.stack_pool import FIBER_STACK_USABLE_BYTES
from perno.io.tcp import SockAddr, TcpListener, TcpStream
from perno.io.traits import Deadline, Io, IoGroup
from perno.sched.runtime import (
    FiberIo,
    Proactor,
    Runtime,
    RuntimeHandle,
    ShardWaker,
    SimProactor,
)
from perno.service import Service
from perno.sync.primitives import Notify
from perno.sync.spsc import RigtorpSpsc
from perno.sys.arch import cpu_relax
from perno_tls.error import TlsError
from perno_tls.listener import TlsIncoming, TlsListener
from perno_tls.maybe_tls import MaybeTlsStream
from perno_tls.session import TlsConnectionInfo
from perno_tls.stream import TlsStream

from perno_http.connection_info import ArcConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.experimental import HttpRuntimeStats
from perno_http.h1_server import (
    _h1_stream_read_with,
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
from perno_http.service import MakeService, SharedMakeService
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
def _is_h2_alpn(alpn: Optional[String]) -> Bool:
    if case .some(ref proto) = alpn:
        return proto == "h2"
    return False


struct _StatsConnGuard(Deinitable, not Movable):
    var _stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]]

    @inline(.always)
    def __init__(
        out self,
        stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]],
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
    stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]] = None,
) raises:
    """Dispatches an already-established `MaybeTlsStream[TcpStream]` to H2 or H1.1.

    Routes TLS connections via negotiated ALPN (`"h2"` -> HTTP/2, otherwise HTTP/1.1),
    and plaintext connections via optional HTTP/2 prior-knowledge preface sniffing
    (`PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n`) without losing pre-read bytes.
    """
    var _stats_guard = _StatsConnGuard(stats)
    var eff_ci = conn_info.value().copy() if conn_info else ArcConnectionInfo()
    if stream.is_tls():
        var is_h2 = False
        if eff_ci.is_tls():
            is_h2 = _is_h2_alpn(eff_ci.alpn())
        else:
            try:
                var tls_info = stream.connection_info()
                if case .some(ref info) = tls_info:
                    is_h2 = _is_h2_alpn(info.alpn)
            except:
                pass

        if is_h2:
            if config.enable_h2:
                serve_h2_connection(
                    io,
                    stream^,
                    eff_ci,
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
                    eff_ci,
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
            eff_ci,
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
                        eff_ci,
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
                            eff_ci,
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
                            eff_ci,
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
                n = _h1_stream_read_with(
                    stream, io, wsp, read_timeout, stop_token
                )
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
            eff_ci,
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
            eff_ci,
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
    stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]] = None,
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
    stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]] = None,
) raises:
    """Completes optional off-loop TLS handshake on `tcp`, populates `ArcConnectionInfo`, and serves.
    """
    var paddr = peer_addr.value().copy() if peer_addr else _safe_peer_addr(
        io, tcp
    )
    var laddr = _safe_local_addr(io, tcp)

    if case .some(ref acc) = config.tls_acceptor:
        var inc = TlsIncoming(
            tcp^, paddr, acc.copy(), config.tls_handshake_timeout
        )
        var tls: TlsStream[TcpStream]
        try:
            tls = inc^.handshake(io, config.tls_handshake_timeout, stop_token)
        except:
            # TlsIncoming.handshake closes `tcp` on any handshake error/timeout/stop.
            return
        var tls_info: Optional[TlsConnectionInfo] = None
        try:
            tls_info = Optional(tls.connection_info())
        except:
            pass
        var ci = ArcConnectionInfo.create(paddr, laddr, tls_info^)
        serve_connection_stream(
            io,
            MaybeTlsStream[TcpStream].tls(tls^),
            svc,
            date_cache,
            config,
            upgrade_handler^,
            Optional(ci^),
            stop_token,
            stats,
        )
        return

    var ci = ArcConnectionInfo.create(paddr, laddr, None)
    serve_connection_stream(
        io,
        MaybeTlsStream[TcpStream].plain(tcp^),
        svc,
        date_cache,
        config,
        upgrade_handler^,
        Optional(ci^),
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
    stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]] = None,
) raises:
    """Completes `TlsIncoming.handshake` inside the connection fiber, populates `ArcConnectionInfo`, and serves.
    """
    var laddr = _safe_local_addr(io, inc.tcp)
    var tls: TlsStream[TcpStream]
    try:
        tls = inc^.handshake(io, config.tls_handshake_timeout, stop_token)
    except:
        return
    var tls_info: Optional[TlsConnectionInfo] = None
    try:
        tls_info = Optional(tls.connection_info())
    except:
        pass
    var ci = ArcConnectionInfo.create(peer_addr, laddr, tls_info^)
    serve_connection_stream(
        io,
        MaybeTlsStream[TcpStream].tls(tls^),
        svc,
        date_cache,
        config,
        upgrade_handler^,
        Optional(ci^),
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
        var paddr = _safe_peer_addr(io, tls.stream)
        var laddr = _safe_local_addr(io, tls.stream)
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
# Multi-Shard State & macOS FD Handoff
# ===-----------------------------------------------------------------------===#


@align(128)
struct _HttpShardHandoff(Defaultable, not Movable):
    var ring: RigtorpSpsc[Int32, 1024]
    var notify: Notify
    var closed: Atomic[UInt8]
    var waker: Optional[ShardWaker]

    def __init__(out self):
        self.ring = RigtorpSpsc[Int32, 1024]()
        self.notify = Notify()
        self.closed = Atomic[UInt8](0)
        self.waker = None


struct _HttpMultiShardShared[
    M: MakeService & Sync,
    U: UpgradeHandler & Copyable & Send,
](not Movable):
    var make_svc: MutPointer[Self.M, MutUntrackedOrigin]
    var make_lock: Atomic[UInt8]
    var config: ServerConfig
    var upgrade_handler: Self.U
    var addr: SockAddr
    var usable_stack_bytes: Int
    var n_shards: Int
    var use_mac_handoff: Bool
    var bound_addr: SockAddr
    var bound_ready: Atomic[UInt8]
    var bound_failed: Atomic[UInt8]
    var shards_ready: Atomic[Int]
    var handoff_slots: MutPointer[_HttpShardHandoff, MutUntrackedOrigin]
    var bound_notifies: MutPointer[Notify, MutUntrackedOrigin]
    var shard_wakers: List[ShardWaker]
    var on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]]
    var ready_flag: Optional[MutPointer[Atomic[UInt8], MutUntrackedOrigin]]
    var has_slots: Bool
    var has_notifies: Bool

    def __init__(
        out self,
        make_svc: MutPointer[Self.M, MutUntrackedOrigin],
        config: ServerConfig,
        var upgrade_handler: Self.U,
        addr: SockAddr,
        usable_stack_bytes: Int,
        n_shards: Int,
        use_mac_handoff: Bool,
        var shard_wakers: List[ShardWaker],
        on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]],
        ready_flag: Optional[MutPointer[Atomic[UInt8], MutUntrackedOrigin]],
    ):
        self.make_svc = make_svc
        self.make_lock = Atomic[UInt8](UInt8(0))
        self.config = config.copy()
        self.upgrade_handler = upgrade_handler^
        self.addr = addr.copy()
        self.usable_stack_bytes = usable_stack_bytes
        self.n_shards = n_shards
        self.use_mac_handoff = use_mac_handoff
        self.bound_addr = addr.copy()
        self.bound_ready = Atomic[UInt8](0)
        self.bound_failed = Atomic[UInt8](0)
        self.shards_ready = Atomic[Int](0)
        self.shard_wakers = shard_wakers^
        self.on_bound = on_bound
        self.ready_flag = ready_flag

        var slots_alloc = alloc(Layout[_HttpShardHandoff](length=n_shards))
        self.handoff_slots = slots_alloc^.unsafe_leak()
        for i in range(n_shards):

            def _mk_slot() -> _HttpShardHandoff:
                return _HttpShardHandoff()

            self.handoff_slots.unsafe_offset(i).unsafe_write(init_with=_mk_slot)
            if i < len(self.shard_wakers):
                self.handoff_slots.unsafe_offset(i)[].waker = Optional(
                    self.shard_wakers[i].copy()
                )
        self.has_slots = True

        var notif_alloc = alloc(Layout[Notify](length=n_shards))
        self.bound_notifies = notif_alloc^.unsafe_leak()
        for i in range(n_shards):

            def _mk_notify() -> Notify:
                return Notify()

            self.bound_notifies.unsafe_offset(i).unsafe_write(
                init_with=_mk_notify
            )
        self.has_notifies = True

    def __deinit__(deinit self):
        if self.has_slots:
            for i in range(self.n_shards):
                self.handoff_slots.unsafe_offset(i).unsafe_deinit_pointee()
            dealloc(
                Allocation[_HttpShardHandoff](
                    unsafe_owned_ptr=self.handoff_slots,
                    layout=Layout[_HttpShardHandoff](length=self.n_shards),
                )
            )
        if self.has_notifies:
            for i in range(self.n_shards):
                self.bound_notifies.unsafe_offset(i).unsafe_deinit_pointee()
            dealloc(
                Allocation[Notify](
                    unsafe_owned_ptr=self.bound_notifies,
                    layout=Layout[Notify](length=self.n_shards),
                )
            )


struct _TcpConnTaskArg[
    S: Service & Copyable & Deinitable, U: UpgradeHandler & Copyable
](Deinitable, Movable):
    var tcp: TcpStream
    var svc: Self.S
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUntrackedOrigin]
    var uh: Self.U
    var tok: StopToken
    var stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]]

    def __init__(
        out self,
        var tcp: TcpStream,
        var svc: Self.S,
        dc: MutPointer[DateCache, MutUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUntrackedOrigin],
        var uh: Self.U,
        tok: StopToken,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var cfg: MutPointer[ServerConfig, MutUntrackedOrigin]
    var uh: Self.U
    var tok: StopToken
    var stats: Optional[MutPointer[HttpRuntimeStats, MutUntrackedOrigin]]

    def __init__(
        out self,
        var inc: TlsIncoming,
        paddr: SockAddr,
        var svc: Self.S,
        dc: MutPointer[DateCache, MutUntrackedOrigin],
        cfg: MutPointer[ServerConfig, MutUntrackedOrigin],
        var uh: Self.U,
        tok: StopToken,
        stats: Optional[
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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


def _mark_shard_ready[
    M: MakeService & Sync,
    U: UpgradeHandler & Copyable & Send,
](sh: MutPointer[_HttpMultiShardShared[M, U], MutUntrackedOrigin]):
    var prev = sh[].shards_ready.fetch_add[ordering=Ordering.sequential](1)
    if prev + 1 == sh[].n_shards:
        if case .some(bp) = sh[].on_bound:
            bp[] = sh[].bound_addr.copy()
        if case .some(rf) = sh[].ready_flag:
            fence[ordering=Ordering.sequential]()
            rf[].store[ordering=Ordering.release](UInt8(1))


def _http_shard_worker[
    P: Proactor,
    M: MakeService & Sync,
    U: UpgradeHandler & Copyable & Send,
](
    mut io: FiberIo[P],
    sid: Int,
    tok: StopToken,
    sh: MutPointer[_HttpMultiShardShared[M, U], MutUntrackedOrigin],
) raises:
    while True:
        var expected: UInt8 = 0
        if sh[].make_lock.compare_exchange[
            success_ordering=Ordering.acquire,
            failure_ordering=Ordering.relaxed,
        ](expected, UInt8(1)):
            break
        while sh[].make_lock.load[ordering=Ordering.relaxed]() != 0:
            cpu_relax()

    var config = sh[].config.copy()
    var uh = sh[].upgrade_handler.copy()
    var svc: M.Svc
    try:
        svc = sh[].make_svc[].make_service(sid)
    except make_err:
        sh[].make_lock.store[ordering=Ordering.release](UInt8(0))
        raise make_err^
    sh[].make_lock.store[ordering=Ordering.release](UInt8(0))

    var date_cache = DateCache()
    var grp = IoGroup.for_io(io)
    if config.max_connections_per_shard > 0:
        grp.set_max_concurrency(config.max_connections_per_shard)

    var svc_ptr = Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin]()
    var dc_ptr = Pointer(to=date_cache).unsafe_origin_cast[MutUntrackedOrigin]()
    var cfg_ptr = Pointer(to=config).unsafe_origin_cast[MutUntrackedOrigin]()
    var uh_ptr = Pointer(to=uh).unsafe_origin_cast[MutUntrackedOrigin]()
    var tok_ptr = Pointer(to=tok).unsafe_origin_cast[MutUntrackedOrigin]()
    var stack_bytes = sh[].usable_stack_bytes
    var n_shards = sh[].n_shards
    var use_mac = sh[].use_mac_handoff

    var my_waker: Optional[ShardWaker] = None
    if sid < len(sh[].shard_wakers):
        my_waker = Optional(sh[].shard_wakers[sid].copy())

    var loop_err: Optional[Error] = None
    try:
        if use_mac and sid > 0:
            # macOS worker shard: wait for shard 0 bind status then drain handoff ring.
            while (
                sh[].bound_ready.load[ordering=Ordering.acquire]() == 0
                and sh[].bound_failed.load[ordering=Ordering.acquire]() == 0
                and not tok.stop_requested()
            ):
                try:
                    io.async_op(
                        sh[]
                        .bound_notifies.unsafe_offset(sid)[]
                        .notified(my_waker.copy())
                        | with_stop_token(tok)
                    )
                except:
                    break

            if (
                sh[].bound_failed.load[ordering=Ordering.acquire]() == 0
                and not tok.stop_requested()
            ):
                _mark_shard_ready(sh)
                var slot = sh[].handoff_slots.unsafe_offset(sid)
                while True:
                    var drained_any = False
                    while case .some(fd) = slot[].ring.try_pop():
                        drained_any = True
                        if tok.stop_requested():
                            try:
                                io.io_close(fd)
                            except:
                                pass
                            continue
                        var conn = TcpStream.from_fd(fd)
                        var carg = _TcpConnTaskArg[M.Svc, U](
                            conn^,
                            svc.copy(),
                            dc_ptr,
                            cfg_ptr,
                            uh_ptr[].copy(),
                            tok,
                        )
                        grp.spawn(
                            io,
                            carg^,
                            _tcp_conn_fiber[FiberIo[P], M.Svc, U],
                            stack_bytes,
                        )
                        _ = grp.reap_completed(io.worker())

                    if (
                        tok.stop_requested()
                        or slot[].closed.load[ordering=Ordering.acquire]() != 0
                    ):
                        while case .some(rem_fd) = slot[].ring.try_pop():
                            try:
                                io.io_close(rem_fd)
                            except:
                                pass
                        break

                    if not drained_any:
                        try:
                            io.async_op(
                                slot[].notify.notified(my_waker.copy())
                                | with_stop_token(tok)
                            )
                        except:
                            break
        else:
            # Listener shard:
            # - Linux SO_REUSEPORT: Shard 0 binds first (resolving port 0), notifies others.
            # - macOS / single-shard: Shard 0 binds alone.
            if sid > 0:
                while (
                    sh[].bound_ready.load[ordering=Ordering.acquire]() == 0
                    and sh[].bound_failed.load[ordering=Ordering.acquire]() == 0
                    and not tok.stop_requested()
                ):
                    try:
                        io.async_op(
                            sh[]
                            .bound_notifies.unsafe_offset(sid)[]
                            .notified(my_waker.copy())
                            | with_stop_token(tok)
                        )
                    except:
                        break

            if (
                sh[].bound_failed.load[ordering=Ordering.acquire]() == 0
                and not tok.stop_requested()
            ):
                var target_addr = (
                    sh[].addr.copy() if sid == 0 else sh[].bound_addr.copy()
                )
                var listener: TcpListener
                try:
                    listener = TcpListener.bind(
                        io,
                        target_addr,
                        reuse_port=config.reuse_port,
                        backlog=config.backlog,
                    )
                except bind_err:
                    if sid == 0:
                        sh[].bound_failed.store[ordering=Ordering.release](
                            UInt8(1)
                        )
                        for k in range(1, n_shards):
                            sh[].bound_notifies.unsafe_offset(k)[].notify_one()
                            sh[].handoff_slots.unsafe_offset(k)[].closed.store[
                                ordering=Ordering.release
                            ](UInt8(1))
                            sh[].handoff_slots.unsafe_offset(
                                k
                            )[].notify.notify_one()
                    raise bind_err.to_error()

                if sid == 0:
                    try:
                        sh[].bound_addr = listener.local_addr()
                    except:
                        sh[].bound_addr = listener.addr.copy()
                    sh[].bound_ready.store[ordering=Ordering.release](UInt8(1))
                    for k in range(1, n_shards):
                        sh[].bound_notifies.unsafe_offset(k)[].notify_one()

                _mark_shard_ready(sh)

                var rr = 0
                with listener^.closing(io) as l:
                    while not tok.stop_requested():
                        var stream: TcpStream
                        try:
                            stream = l[].accept_resilient(io, tok)
                        except acc_err:
                            if (
                                acc_err == IoError.STOPPED
                                or acc_err == IoError.CANCELED
                            ):
                                break
                            raise acc_err.to_error()

                        var handed_off = False
                        comptime if CompilationTarget.is_macos() and P != SimProactor:
                            if use_mac and n_shards > 1:
                                var dst = rr % n_shards
                                rr += 1
                                if dst > 0:
                                    var raw_fd = stream.fd
                                    var dst_slot = (
                                        sh[].handoff_slots.unsafe_offset(dst)
                                    )
                                    if dst_slot[].ring.try_push(raw_fd):
                                        dst_slot[].notify.notify_one()
                                        handed_off = True

                        if not handed_off:
                            var carg = _TcpConnTaskArg[M.Svc, U](
                                stream^,
                                svc.copy(),
                                dc_ptr,
                                cfg_ptr,
                                uh_ptr[].copy(),
                                tok,
                            )
                            grp.spawn(
                                io,
                                carg^,
                                _tcp_conn_fiber[FiberIo[P], M.Svc, U],
                                stack_bytes,
                            )
                            _ = grp.reap_completed(io.worker())

                if sid == 0 and use_mac:
                    for k in range(1, n_shards):
                        sh[].handoff_slots.unsafe_offset(k)[].closed.store[
                            ordering=Ordering.release
                        ](UInt8(1))
                        sh[].handoff_slots.unsafe_offset(
                            k
                        )[].notify.notify_one()
    except e:
        loop_err = Optional(e^)

    # Critical lifecycle guarantee: wait for ALL active connection fibers on this
    # shard BEFORE destroying shard-local `date_cache` and `!Send` `svc`!
    _ = grp^.wait_all(io)
    _ = tok_ptr
    _ = svc_ptr
    _ = config^
    _ = date_cache^
    _ = svc^

    if case .some(ref err) = loop_err:
        raise err.copy()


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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
        ] = None,
    ) raises:
        """Accepts and serves connections on a single shard over any `I: Io` (including `SimProactor`).
        """
        var grp = IoGroup.for_io(io)
        if self.config.max_connections_per_shard > 0:
            grp.set_max_concurrency(self.config.max_connections_per_shard)

        var cfg_copy = self.config.copy()
        var dc_ptr = Pointer(to=date_cache).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var cfg_ptr = Pointer(to=cfg_copy).unsafe_origin_cast[
            MutUntrackedOrigin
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
        ] = None,
    ) raises:
        """Accepts via `TlsListener.accept_incoming` and handshakes off-loop in connection fibers.
        """
        var grp = IoGroup.for_io(io)
        if self.config.max_connections_per_shard > 0:
            grp.set_max_concurrency(self.config.max_connections_per_shard)

        var cfg_copy = self.config.copy()
        var dc_ptr = Pointer(to=date_cache).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var cfg_ptr = Pointer(to=cfg_copy).unsafe_origin_cast[
            MutUntrackedOrigin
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
            MutPointer[HttpRuntimeStats, MutUntrackedOrigin]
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
        on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
    ) raises:
        """Runs shared-nothing HTTP server across all P-core shards of `Runtime[P]`.

        Each shard instantiates its own `!Send` `M.Svc` and `DateCache` on the shard
        thread and destroys them only after `IoGroup.wait_all(io)` drains every active
        connection fiber on that shard.
        """
        var n_shards = rt.num_p_shards()
        if n_shards < 1:
            n_shards = 1
        var use_mac_handoff = False
        comptime if CompilationTarget.is_macos() and P != SimProactor:
            use_mac_handoff = n_shards > 1

        var wakers = List[ShardWaker](capacity=n_shards)
        for i in range(n_shards):
            wakers.append(rt.waker(i))

        var shared = _HttpMultiShardShared[M, U](
            Pointer(to=make_svc).unsafe_origin_cast[MutUntrackedOrigin](),
            self.config,
            upgrade_handler^,
            addr,
            usable_stack_bytes,
            n_shards,
            use_mac_handoff,
            wakers^,
            on_bound,
            ready_flag,
        )
        var sh_ptr = Pointer(to=shared).unsafe_origin_cast[MutUntrackedOrigin]()

        def _shard_entry(
            mut io: FiberIo[P], sid: Int, tok: StopToken
        ) raises {imm sh_ptr}:
            _http_shard_worker[P, M, U](io, sid, tok, sh_ptr)

        rt.run_on_all_shards(_shard_entry, usable_stack_bytes)
        _ = shared^

    def serve_all_shards[
        P: Proactor,
        M: MakeService & Sync,
    ](
        self,
        mut rt: Runtime[P],
        addr: SockAddr,
        mut make_svc: M,
        on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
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
        )

    def serve_all_shards[
        P: Proactor,
        S: Service & Copyable & Deinitable & Send,
    ](
        self,
        mut rt: Runtime[P],
        addr: SockAddr,
        var svc: S,
        on_bound: Optional[MutPointer[SockAddr, MutUntrackedOrigin]] = None,
        ready_flag: Optional[
            MutPointer[Atomic[UInt8], MutUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = HTTP_DEFAULT_FIBER_STACK_BYTES,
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
        )
