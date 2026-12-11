"""Automatic virtual-clock (`io.io_now_ns()`) WebSocket ping/pong keepalive helper (`WsHeartbeat`)."""

from std.collections import Array, Span

from perno import Duration, StopToken
from perno.spi import Io, Send
from perno_ws.codec import WsMessage
from perno_ws.error import WsCloseCode, WsError, WsErrorCode
from perno_ws.session import WebSocket


struct WsHeartbeatConfig(
    Copyable, Defaultable, Equatable, Movable, Send, TrivialRegisterPassable
):
    """Configuration for automatic WebSocket ping/pong keepalive (`WsHeartbeat`).
    """

    var ping_interval: Duration
    var pong_timeout: Duration
    var max_missed_pongs: Int
    var deliver_pongs: Bool
    var deliver_pings: Bool

    @inline(.always)
    def __init__(
        out self,
        ping_interval: Duration = Duration.secs(30),
        pong_timeout: Duration = Duration.secs(10),
        max_missed_pongs: Int = 1,
        deliver_pongs: Bool = False,
        deliver_pings: Bool = False,
    ):
        self.ping_interval = ping_interval
        self.pong_timeout = pong_timeout
        self.max_missed_pongs = max_missed_pongs
        self.deliver_pongs = deliver_pongs
        self.deliver_pings = deliver_pings

    def __eq__(self, other: Self) -> Bool:
        return (
            self.ping_interval == other.ping_interval
            and self.pong_timeout == other.pong_timeout
            and self.max_missed_pongs == other.max_missed_pongs
            and self.deliver_pongs == other.deliver_pongs
            and self.deliver_pings == other.deliver_pings
        )


struct WsHeartbeat(Copyable, Defaultable, Deinitable, Movable):
    """Deterministic ping/pong keepalive driver driven strictly by `io.io_now_ns()`.

    Works identically over live OS proactors and `SimProactor` DST (zero wall-clock
    sleeps or ambient TLS clocks), over both HTTP/1.1 `UpgradedIo` and HTTP/2 `H2StreamIo`.
    """

    var config: WsHeartbeatConfig
    var _initialized: Bool
    var _last_activity_ns: UInt64
    var _last_ping_sent_ns: UInt64
    var _awaiting_pong: Bool
    var _missed_pongs: Int
    var _ping_seq: UInt64
    var _pings_sent: UInt64
    var _pongs_received: UInt64

    @inline(.always)
    def __init__(out self, config: WsHeartbeatConfig = WsHeartbeatConfig()):
        self.config = config
        self._initialized = False
        self._last_activity_ns = 0
        self._last_ping_sent_ns = 0
        self._awaiting_pong = False
        self._missed_pongs = 0
        self._ping_seq = 0
        self._pings_sent = 0
        self._pongs_received = 0

    @staticmethod
    def start[
        I: Io
    ](mut io: I, config: WsHeartbeatConfig = WsHeartbeatConfig()) -> Self:
        var hb = Self(config)
        hb.reset(io)
        return hb^

    @inline(.always)
    def reset[I: Io](mut self, mut io: I):
        var now = io.io_now_ns()
        self._initialized = True
        self._last_activity_ns = now
        self._last_ping_sent_ns = now
        self._awaiting_pong = False
        self._missed_pongs = 0

    @inline(.always)
    def pings_sent(self) -> UInt64:
        return self._pings_sent

    @inline(.always)
    def pongs_received(self) -> UInt64:
        return self._pongs_received

    @inline(.always)
    def missed_pongs(self) -> Int:
        return self._missed_pongs

    @inline(.always)
    def is_awaiting_pong(self) -> Bool:
        return self._awaiting_pong

    @inline(.always)
    def _ensure_init[I: Io](mut self, mut io: I):
        if not self._initialized:
            self.reset(io)

    def _encode_ping_seq(mut self) -> Array[UInt8, 8]:
        self._ping_seq += 1
        var v = self._ping_seq
        var buf = Array[UInt8, 8](fill=UInt8(0))
        for i in range(8):
            buf[i] = UInt8((v >> UInt64((7 - i) * 8)) & 0xFF)
        return buf^

    def next_message[
        I: Io
    ](
        mut self,
        mut ws: WebSocket,
        mut io: I,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        """Receives the next application `WsMessage` while automatically sending PINGs and checking PONG timeouts.

        Raises `WsError(WsErrorCode.TIMEOUT)` (after best-effort Close `1001`) if
        `max_missed_pongs` consecutive `pong_timeout` windows expire without peer PONG.
        """
        self._ensure_init(io)
        var max_missed = (
            self.config.max_missed_pongs if self.config.max_missed_pongs
            > 0 else 1
        )
        while True:
            if stop_token.stop_requested():
                return None

            var now = io.io_now_ns()
            var target_ns: UInt64
            if self._awaiting_pong:
                target_ns = (
                    self._last_ping_sent_ns + self.config.pong_timeout.as_ns()
                )
            else:
                target_ns = (
                    self._last_activity_ns + self.config.ping_interval.as_ns()
                )

            var wait_ns = target_ns - now if target_ns > now else UInt64(0)
            if wait_ns == 0:
                if self._awaiting_pong:
                    self._missed_pongs += 1
                    if self._missed_pongs >= max_missed:
                        ws._send_close_code_best_effort(
                            io, WsCloseCode.GOING_AWAY
                        )
                        raise WsError.simple(
                            WsErrorCode.TIMEOUT,
                            "websocket heartbeat pong timeout",
                            close_code=Optional(WsCloseCode.GOING_AWAY),
                        )
                var payload = self._encode_ping_seq()
                ws.send_ping(io, Span(payload))
                self._awaiting_pong = True
                self._last_ping_sent_ns = io.io_now_ns()
                self._pings_sent += 1
                continue

            var msg_opt: Optional[WsMessage]
            try:
                msg_opt = ws.recv_with(
                    io, Optional(Duration.ns(wait_ns)), stop_token
                )
            except err:
                if err.code == WsErrorCode.TIMEOUT:
                    if self._awaiting_pong:
                        self._missed_pongs += 1
                        if self._missed_pongs >= max_missed:
                            ws._send_close_code_best_effort(
                                io, WsCloseCode.GOING_AWAY
                            )
                            raise WsError.simple(
                                WsErrorCode.TIMEOUT,
                                "websocket heartbeat pong timeout",
                                close_code=Optional(WsCloseCode.GOING_AWAY),
                            )
                    var payload = self._encode_ping_seq()
                    ws.send_ping(io, Span(payload))
                    self._awaiting_pong = True
                    self._last_ping_sent_ns = io.io_now_ns()
                    self._pings_sent += 1
                    continue
                raise err^

            if not msg_opt:
                return None

            var msg = msg_opt.unsafe_take()
            self._last_activity_ns = io.io_now_ns()
            if msg.is_pong():
                self._awaiting_pong = False
                self._missed_pongs = 0
                self._pongs_received += 1
                if self.config.deliver_pongs:
                    return Optional(msg^)
                continue
            if msg.is_ping():
                if self.config.deliver_pings:
                    return Optional(msg^)
                continue
            return Optional(msg^)
