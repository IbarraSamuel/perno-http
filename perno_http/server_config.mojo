"""HTTP server configuration (`ServerConfig`, `H2SettingsConfig`, `LimitsConfig`, `UpgradeHandler`)."""

from perno import Duration, StopToken
from perno.spi import Io, Send
from perno_tls import TlsAcceptor
from perno_http.request import Request
from perno_http.response import Response
from perno_http.spi.h1_codec import H1Limits
from perno_http.spi.h2_codec import H2Config
from perno_http.spi.h2_frame import (
    H2_DEFAULT_INITIAL_WINDOW_SIZE,
    H2_DEFAULT_MAX_FRAME_SIZE,
)
from perno_http.upgrade import UpgradedIo


# ===-----------------------------------------------------------------------===#
# UpgradeHandler Trait & Default NoopUpgradeHandler
# ===-----------------------------------------------------------------------===#


trait UpgradeHandler(Deinitable, Movable):
    """Callback trait invoked when an HTTP/1.1 handler returns `101` or `2xx CONNECT`.
    """

    def on_upgrade[
        I: Io
    ](
        mut self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        ...


struct NoopUpgradeHandler(
    Copyable, Defaultable, Deinitable, Movable, Send, UpgradeHandler
):
    """Default upgrade handler that cleanly closes the upgraded transport."""

    def __init__(out self):
        pass

    def on_upgrade[
        I: Io
    ](
        mut self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        _ = req^
        _ = resp^
        _ = stop_token
        upgraded^.close(io)


# ===-----------------------------------------------------------------------===#
# LimitsConfig & H2SettingsConfig
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct LimitsConfig(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """HTTP/1.1 parser, pipelining, buffer, and unread-body drain caps."""

    var max_request_line_bytes: Int
    var max_header_bytes: Int
    var max_header_count: Int
    var max_chunk_ext_bytes: Int
    var max_chunk_size: Int
    var max_body_bytes: Int
    var strict_crlf: Bool
    var require_host_in_h11: Bool
    var max_pipelined_requests: Int
    var max_outbound_batch_bytes: Int
    var max_unread_body_drain_bytes: Int
    var read_slab_size: Int
    var min_read_chunk: Int
    var write_scratch_size: Int

    def __init__(out self):
        self.max_request_line_bytes = 8192
        self.max_header_bytes = 65536
        self.max_header_count = 100
        self.max_chunk_ext_bytes = 1024
        self.max_chunk_size = 64 * 1024 * 1024
        self.max_body_bytes = 16 * 1024 * 1024
        self.strict_crlf = True
        self.require_host_in_h11 = True
        self.max_pipelined_requests = 16
        self.max_outbound_batch_bytes = 65536
        self.max_unread_body_drain_bytes = 65536
        self.read_slab_size = 65536
        self.min_read_chunk = 4096
        self.write_scratch_size = 16384

    @inline(.always)
    def to_h1_limits(self) -> H1Limits:
        var lim = H1Limits()
        lim.max_request_line_bytes = self.max_request_line_bytes
        lim.max_header_bytes = self.max_header_bytes
        lim.max_header_count = self.max_header_count
        lim.max_chunk_ext_bytes = self.max_chunk_ext_bytes
        lim.max_chunk_size = self.max_chunk_size
        lim.strict_crlf = self.strict_crlf
        lim.require_host_in_h11 = self.require_host_in_h11
        return lim


@fieldwise_init
struct H2SettingsConfig(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """RFC 9113 HTTP/2 settings, flow-control, queue, and DoS/CVE caps."""

    var max_concurrent_streams: UInt32
    var initial_window_size: UInt32
    var connection_window_size: UInt32
    var max_frame_size: UInt32
    var max_header_list_size: UInt32
    var header_table_size: UInt32
    var max_continuation_frames: Int
    var max_header_block_bytes: Int
    var flood_window_ns: UInt64
    var max_rst_streams_per_window: Int
    var max_pings_per_window: Int
    var max_settings_per_window: Int
    var max_empty_data_frames_per_window: Int
    var goaway_grace_ns: UInt64
    var outbound_data_queue_capacity: Int
    var enable_connect_protocol: Bool

    def __init__(out self):
        self.max_concurrent_streams = 128
        self.initial_window_size = UInt32(H2_DEFAULT_INITIAL_WINDOW_SIZE)
        self.connection_window_size = UInt32(H2_DEFAULT_INITIAL_WINDOW_SIZE)
        self.max_frame_size = UInt32(H2_DEFAULT_MAX_FRAME_SIZE)
        self.max_header_list_size = 65536
        self.header_table_size = 4096
        self.max_continuation_frames = 8
        self.max_header_block_bytes = 65536
        self.flood_window_ns = 1_000_000_000
        self.max_rst_streams_per_window = 200
        self.max_pings_per_window = 100
        self.max_settings_per_window = 100
        self.max_empty_data_frames_per_window = 100
        self.goaway_grace_ns = 1_000_000_000
        self.outbound_data_queue_capacity = 64
        self.enable_connect_protocol = False

    @inline(.always)
    def to_h2_config(self) -> H2Config:
        var cfg = H2Config()
        cfg.max_concurrent_streams = self.max_concurrent_streams
        cfg.initial_window_size = self.initial_window_size
        cfg.connection_window_size = self.connection_window_size
        cfg.max_frame_size = self.max_frame_size
        cfg.max_header_list_size = self.max_header_list_size
        cfg.header_table_size = self.header_table_size
        cfg.max_continuation_frames = self.max_continuation_frames
        cfg.max_header_block_bytes = self.max_header_block_bytes
        cfg.flood_window_ns = self.flood_window_ns
        cfg.max_rst_streams_per_window = self.max_rst_streams_per_window
        cfg.max_pings_per_window = self.max_pings_per_window
        cfg.max_settings_per_window = self.max_settings_per_window
        cfg.max_empty_data_frames_per_window = (
            self.max_empty_data_frames_per_window
        )
        cfg.goaway_grace_ns = self.goaway_grace_ns
        cfg.auto_window_update_on_recv = False
        cfg.enable_connect_protocol = self.enable_connect_protocol
        return cfg


# ===-----------------------------------------------------------------------===#
# ServerConfig
# ===-----------------------------------------------------------------------===#


struct ServerConfig(Copyable, Defaultable, Deinitable, Movable, Send):
    """Top-level configuration for `HttpServer`, H1.1, and H2 drivers."""

    var limits: LimitsConfig
    var h2: H2SettingsConfig
    var header_read_timeout: Optional[Duration]
    var idle_keepalive_timeout: Optional[Duration]
    var body_read_timeout: Optional[Duration]
    var body_drain_timeout: Optional[Duration]
    var tls_handshake_timeout: Optional[Duration]
    var graceful_shutdown_timeout: Duration
    var enable_h1: Bool
    var enable_h2: Bool
    var enable_h2c_prior_knowledge: Bool
    var inject_date_header: Bool
    var capture_connection_info: Bool
    var capture_tls_connection_info: Bool
    var backlog: Int32
    var reuse_port: Bool
    var max_connections_per_shard: Int
    var tls_acceptor: Optional[TlsAcceptor]

    def __init__(out self):
        self.limits = LimitsConfig()
        self.h2 = H2SettingsConfig()
        self.header_read_timeout = Optional(Duration.secs(10))
        self.idle_keepalive_timeout = Optional(Duration.secs(60))
        self.body_read_timeout = Optional(Duration.secs(30))
        self.body_drain_timeout = Optional(Duration.secs(5))
        self.tls_handshake_timeout = Optional(Duration.secs(10))
        self.graceful_shutdown_timeout = Duration.secs(5)
        self.enable_h1 = True
        self.enable_h2 = True
        self.enable_h2c_prior_knowledge = True
        self.inject_date_header = True
        self.capture_connection_info = True
        self.capture_tls_connection_info = True
        self.backlog = 1024
        self.reuse_port = True
        self.max_connections_per_shard = 0
        self.tls_acceptor = None

    def __init__(
        out self,
        *,
        limits: LimitsConfig = LimitsConfig(),
        h2: H2SettingsConfig = H2SettingsConfig(),
        header_read_timeout: Optional[Duration] = Optional(Duration.secs(10)),
        idle_keepalive_timeout: Optional[Duration] = Optional(
            Duration.secs(60)
        ),
        body_read_timeout: Optional[Duration] = Optional(Duration.secs(30)),
        body_drain_timeout: Optional[Duration] = Optional(Duration.secs(5)),
        tls_handshake_timeout: Optional[Duration] = Optional(Duration.secs(10)),
        graceful_shutdown_timeout: Duration = Duration.secs(5),
        enable_h1: Bool = True,
        enable_h2: Bool = True,
        enable_h2c_prior_knowledge: Bool = True,
        inject_date_header: Bool = True,
        capture_connection_info: Bool = True,
        capture_tls_connection_info: Bool = True,
        backlog: Int32 = 1024,
        reuse_port: Bool = True,
        max_connections_per_shard: Int = 0,
        var tls_acceptor: Optional[TlsAcceptor] = None,
    ):
        self.limits = limits
        self.h2 = h2
        self.header_read_timeout = header_read_timeout
        self.idle_keepalive_timeout = idle_keepalive_timeout
        self.body_read_timeout = body_read_timeout
        self.body_drain_timeout = body_drain_timeout
        self.tls_handshake_timeout = tls_handshake_timeout
        self.graceful_shutdown_timeout = graceful_shutdown_timeout
        self.enable_h1 = enable_h1
        self.enable_h2 = enable_h2
        self.enable_h2c_prior_knowledge = enable_h2c_prior_knowledge
        self.inject_date_header = inject_date_header
        self.capture_connection_info = capture_connection_info
        self.capture_tls_connection_info = capture_tls_connection_info
        self.backlog = backlog
        self.reuse_port = reuse_port
        self.max_connections_per_shard = max_connections_per_shard
        self.tls_acceptor = tls_acceptor^

    def __init__(out self, *, copy: Self):
        self.limits = copy.limits
        self.h2 = copy.h2
        self.header_read_timeout = copy.header_read_timeout
        self.idle_keepalive_timeout = copy.idle_keepalive_timeout
        self.body_read_timeout = copy.body_read_timeout
        self.body_drain_timeout = copy.body_drain_timeout
        self.tls_handshake_timeout = copy.tls_handshake_timeout
        self.graceful_shutdown_timeout = copy.graceful_shutdown_timeout
        self.enable_h1 = copy.enable_h1
        self.enable_h2 = copy.enable_h2
        self.enable_h2c_prior_knowledge = copy.enable_h2c_prior_knowledge
        self.inject_date_header = copy.inject_date_header
        self.capture_connection_info = copy.capture_connection_info
        self.capture_tls_connection_info = copy.capture_tls_connection_info
        self.backlog = copy.backlog
        self.reuse_port = copy.reuse_port
        self.max_connections_per_shard = copy.max_connections_per_shard
        self.tls_acceptor = copy.tls_acceptor.copy()
