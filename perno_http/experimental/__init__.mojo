"""Tier 3 Experimental (`perno_http.experimental`) — Evolving HTTP Diagnostics & Previews."""


struct HttpRuntimeStats(Copyable, Defaultable, Movable, Writable):
    """Opt-in shard-local HTTP diagnostic counters (zero global overhead)."""

    var connections_accepted: UInt64
    var connections_closed: UInt64
    var h1_requests: UInt64
    var h2_requests: UInt64
    var h2_streams_opened: UInt64
    var h2_streams_reset: UInt64
    var upgrades_completed: UInt64
    var bytes_read: UInt64
    var bytes_written: UInt64
    var active_connections: UInt64

    @inline(.always)
    def __init__(out self):
        self.connections_accepted = 0
        self.connections_closed = 0
        self.h1_requests = 0
        self.h2_requests = 0
        self.h2_streams_opened = 0
        self.h2_streams_reset = 0
        self.upgrades_completed = 0
        self.bytes_read = 0
        self.bytes_written = 0
        self.active_connections = 0

    @inline(.always)
    def reset(mut self):
        self.connections_accepted = 0
        self.connections_closed = 0
        self.h1_requests = 0
        self.h2_requests = 0
        self.h2_streams_opened = 0
        self.h2_streams_reset = 0
        self.upgrades_completed = 0
        self.bytes_read = 0
        self.bytes_written = 0
        self.active_connections = 0

    @inline(.always)
    def record_accept(mut self):
        self.connections_accepted += 1
        self.active_connections += 1

    @inline(.always)
    def record_close(mut self):
        self.connections_closed += 1
        if self.active_connections > 0:
            self.active_connections -= 1

    @inline(.always)
    def record_h1_request(mut self):
        self.h1_requests += 1

    @inline(.always)
    def record_h2_stream_open(mut self):
        self.h2_requests += 1
        self.h2_streams_opened += 1

    @inline(.always)
    def record_h2_stream_reset(mut self):
        self.h2_streams_reset += 1

    @inline(.always)
    def record_upgrade(mut self):
        self.upgrades_completed += 1

    @inline(.always)
    def add_from(mut self, other: Self):
        """Accumulates counters from another shard-local `HttpRuntimeStats`."""
        self.connections_accepted += other.connections_accepted
        self.connections_closed += other.connections_closed
        self.h1_requests += other.h1_requests
        self.h2_requests += other.h2_requests
        self.h2_streams_opened += other.h2_streams_opened
        self.h2_streams_reset += other.h2_streams_reset
        self.upgrades_completed += other.upgrades_completed
        self.bytes_read += other.bytes_read
        self.bytes_written += other.bytes_written
        self.active_connections += other.active_connections

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "HttpRuntimeStats(accepted=",
            self.connections_accepted,
            ", closed=",
            self.connections_closed,
            ", active=",
            self.active_connections,
            ", h1_reqs=",
            self.h1_requests,
            ", h2_reqs=",
            self.h2_requests,
            ", h2_resets=",
            self.h2_streams_reset,
            ", upgrades=",
            self.upgrades_completed,
            ")",
        )
