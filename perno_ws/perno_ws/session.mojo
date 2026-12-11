"""Full-duplex RFC 6455 / RFC 7692 / RFC 8441 `WebSocket`, `WsReadHalf`, and `WsWriteHalf`."""

from std.collections import Array, List, Span

from perno import Duration, IoError, StopToken
from perno.bytes import BytesMut
from perno.spi import Io
from perno_http import UpgradedIo
from perno_http.spi import H2StreamIo
from perno_ws.codec import (
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
    WsConfig,
    WsFrameCodec,
    WsMessage,
    _WsOutboundDeflate,
)
from perno_ws.error import WsCloseCode, WsError, WsErrorCode
from perno_ws.extensions import NegotiatedPerMessageDeflate
from perno_ws.transport import WsReadTransport, WsTransport, WsWriteTransport


def _make_outbound_mask_key[
    I: Io
](mut io: I, is_server: Bool) raises WsError -> Optional[Array[UInt8, 4]]:
    if is_server:
        return None
    var mk = Array[UInt8, 4](fill=UInt8(0))
    try:
        io.io_fill_random(Span(mk))
    except err:
        raise WsError.from_io_error(
            err, "failed to generate client websocket mask key"
        )
    return Optional(mk^)


struct WsReadHalf(Deinitable, Movable):
    """Read half of a split full-duplex `WebSocket` (works over H1 `UpgradedIo` and H2 `H2StreamIo`).
    """

    var _half: WsReadTransport
    var _codec: WsFrameCodec
    var _stop_token: StopToken
    var _closed: Bool
    var _read_buf: List[UInt8]

    def __init__(
        out self,
        var half: WsReadTransport,
        var codec: WsFrameCodec,
        stop_token: StopToken,
        var read_buf: List[UInt8],
    ):
        self._half = half^
        self._codec = codec^
        self._stop_token = stop_token.copy()
        self._closed = False
        self._read_buf = read_buf^
        if len(self._read_buf) < 4096:
            self._read_buf.resize(4096, UInt8(0))

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^
        self._codec = move._codec^
        self._stop_token = move._stop_token^
        self._closed = move._closed
        self._read_buf = move._read_buf^

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._half.is_h2()

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._codec.is_deflate_enabled()

    def recv[I: Io](mut self, mut io: I) raises WsError -> Optional[WsMessage]:
        """Reads and decodes the next WebSocket message."""
        var tok = self._stop_token.copy()
        return self.recv_with(io, None, tok)

    def recv_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        """Reads the next WebSocket message with bounded `timeout` and `stop_token`.
        """
        if self._closed:
            return None
        var eff_stop = (
            stop_token.copy() if stop_token.stop_possible() else self._stop_token.copy()
        )
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            deadline_ns = Optional(io.io_now_ns() + dur.as_ns())
        while True:
            try:
                var msg_opt = self._codec.next_message()
                if msg_opt:
                    var msg = msg_opt.unsafe_take()
                    if msg.is_close():
                        self._closed = True
                    return Optional(msg^)
            except err:
                self._closed = True
                raise err.to_ws_error()

            if eff_stop.stop_requested() or self._stop_token.stop_requested():
                self._closed = True
                return None

            var rem_tmo: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                rem_tmo = Optional(Duration.ns(dl - now))

            var n: Int
            try:
                n = self._half.read_with(
                    io, Span(self._read_buf), rem_tmo, eff_stop
                )
            except err:
                if err == IoError.STOPPED or err == IoError.CANCELED:
                    self._closed = True
                    return None
                if err == IoError.TIMED_OUT:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                self._closed = True
                raise WsError.from_io_error(err, "websocket read failed")
            if n <= 0:
                self._closed = True
                return None
            self._codec.feed(
                Span(self._read_buf).unsafe_subspan(offset=0, length=n)
            )

    def close[I: Io](deinit self, mut io: I) raises WsError:
        try:
            self._half^.close(io)
        except err:
            raise WsError.from_io_error(err, "websocket read half close failed")

    def abort[I: Io](deinit self, mut io: I):
        self._half^.abort(io)


struct WsWriteHalf(Deinitable, Movable):
    """Write half of a split full-duplex `WebSocket` (works over H1 `UpgradedIo` and H2 `H2StreamIo`).
    """

    var _half: WsWriteTransport
    var _config: WsConfig
    var _is_server: Bool
    var _close_sent: Bool
    var _tx_buf: BytesMut
    var _deflate: _WsOutboundDeflate

    def __init__(
        out self,
        var half: WsWriteTransport,
        config: WsConfig,
        is_server: Bool,
        var tx_buf: BytesMut,
        var deflate: _WsOutboundDeflate,
        close_sent: Bool = False,
    ):
        self._half = half^
        self._config = config
        self._is_server = is_server
        self._close_sent = close_sent
        self._tx_buf = tx_buf^
        self._deflate = deflate^

    def __init__(out self, *, deinit move: Self):
        self._half = move._half^
        self._config = move._config
        self._is_server = move._is_server
        self._close_sent = move._close_sent
        self._tx_buf = move._tx_buf^
        self._deflate = move._deflate^

    @inline(.always)
    def is_h2(self) -> Bool:
        return self._half.is_h2()

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._deflate.enabled

    def _send_frame_raw[
        I: Io
    ](
        mut self,
        mut io: I,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        if self._close_sent and opcode < 0x8:
            raise WsError.simple(
                WsErrorCode.CLOSED,
                "cannot send WebSocket data frame after Close frame was sent",
            )
        var mask_key = _make_outbound_mask_key(io, self._is_server)
        self._tx_buf.clear()
        try:
            self._deflate.encode_frame_maybe_compressed(
                self._tx_buf, fin, opcode, payload, mask_key
            )
        except err:
            raise err.to_ws_error()
        try:
            self._half.write_all(
                io, self._tx_buf.as_span(), stop_token=stop_token
            )
        except err:
            raise WsError.from_io_error(err, "websocket write failed")

    def send[
        I: Io
    ](
        mut self,
        mut io: I,
        msg: WsMessage,
        stop_token: StopToken = StopToken(),
    ) raises WsError:
        if msg.kind == WsMessage.KIND_TEXT:
            self._send_frame_raw(
                io, True, WS_OPCODE_TEXT, msg.data.as_span(), stop_token
            )
            return
        if msg.kind == WsMessage.KIND_BINARY:
            self._send_frame_raw(
                io, True, WS_OPCODE_BINARY, msg.data.as_span(), stop_token
            )
            return
        if msg.kind == WsMessage.KIND_PING:
            self._send_frame_raw(
                io, True, WS_OPCODE_PING, msg.data.as_span(), stop_token
            )
            return
        if msg.kind == WsMessage.KIND_PONG:
            self._send_frame_raw(
                io, True, WS_OPCODE_PONG, msg.data.as_span(), stop_token
            )
            return
        var mask_key = _make_outbound_mask_key(io, self._is_server)
        self._tx_buf.clear()
        var need = 14 + msg.close_reason.byte_length()
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(self._tx_buf, msg, mask_key)
        except err:
            raise err.to_ws_error()
        self._close_sent = True
        try:
            self._half.write_all(
                io, self._tx_buf.as_span(), stop_token=stop_token
            )
        except err:
            raise WsError.from_io_error(err, "websocket write failed")

    @inline(.always)
    def send_text[I: Io](mut self, mut io: I, text: StringSpan) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_TEXT, text.as_bytes())

    @inline(.always)
    def send_binary[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_BINARY, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PING, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PONG, data)

    def close_frame[
        I: Io
    ](
        mut self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WsError:
        if not self._close_sent:
            self.send(io, WsMessage.close(code, String(reason)))

    def close[I: Io](deinit self, mut io: I) raises WsError:
        var cfg = self._config
        try:
            self._half^.close_with(io, Optional(cfg.close_timeout))
        except err:
            raise WsError.from_io_error(
                err, "websocket write half close failed"
            )

    def abort[I: Io](deinit self, mut io: I):
        self._half^.abort(io)


struct WebSocket(Deinitable, Movable):
    """RFC 6455 / RFC 7692 / RFC 8441 WebSocket session over H1 `UpgradedIo` or H2 `H2StreamIo`.
    """

    var _stream: Optional[WsTransport]
    var _codec: WsFrameCodec
    var _deflate: _WsOutboundDeflate
    var _config: WsConfig
    var _is_server: Bool
    var _stop_token: StopToken
    var _protocol: Optional[String]
    var _negotiated_deflate: Optional[NegotiatedPerMessageDeflate]
    var _close_sent: Bool
    var _close_received: Bool
    var _read_buf: List[UInt8]
    var _tx_buf: BytesMut

    def __init__(
        out self,
        var stream: UpgradedIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ):
        self._stream = Optional(WsTransport.from_h1(stream^))
        self._codec = WsFrameCodec(
            config=config,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )
        self._deflate = _WsOutboundDeflate(
            config, is_server, negotiated_deflate
        )
        self._config = config
        self._is_server = is_server
        self._stop_token = stop_token.copy()
        self._protocol = protocol^
        self._negotiated_deflate = negotiated_deflate
        self._close_sent = False
        self._close_received = False
        self._read_buf = List[UInt8](capacity=4096)
        self._read_buf.resize(4096, UInt8(0))
        self._tx_buf = BytesMut(capacity=4096)

    def __init__(
        out self,
        var transport: WsTransport,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ):
        self._stream = Optional(transport^)
        self._codec = WsFrameCodec(
            config=config,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )
        self._deflate = _WsOutboundDeflate(
            config, is_server, negotiated_deflate
        )
        self._config = config
        self._is_server = is_server
        self._stop_token = stop_token.copy()
        self._protocol = protocol^
        self._negotiated_deflate = negotiated_deflate
        self._close_sent = False
        self._close_received = False
        self._read_buf = List[UInt8](capacity=4096)
        self._read_buf.resize(4096, UInt8(0))
        self._tx_buf = BytesMut(capacity=4096)

    def __init__(out self, *, deinit move: Self):
        self._stream = move._stream^
        self._codec = move._codec^
        self._deflate = move._deflate^
        self._config = move._config
        self._is_server = move._is_server
        self._stop_token = move._stop_token^
        self._protocol = move._protocol^
        self._negotiated_deflate = move._negotiated_deflate
        self._close_sent = move._close_sent
        self._close_received = move._close_received
        self._read_buf = move._read_buf^
        self._tx_buf = move._tx_buf^

    @staticmethod
    def from_upgraded(
        var stream: UpgradedIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ) -> Self:
        return Self(
            WsTransport.from_h1(stream^),
            config=config,
            stop_token=stop_token,
            protocol=protocol^,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )

    @staticmethod
    def from_h2_stream(
        var stream: H2StreamIo,
        config: WsConfig = WsConfig(),
        stop_token: StopToken = StopToken(),
        var protocol: Optional[String] = None,
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ) -> Self:
        return Self(
            WsTransport.from_h2(stream^),
            config=config,
            stop_token=stop_token,
            protocol=protocol^,
            is_server=is_server,
            negotiated_deflate=negotiated_deflate,
        )

    @inline(.always)
    def protocol(ref self) -> ref[self] Optional[String]:
        return self._protocol

    @inline(.always)
    def negotiated_deflate(self) -> Optional[NegotiatedPerMessageDeflate]:
        return self._negotiated_deflate

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._deflate.enabled

    @inline(.always)
    def is_server(self) -> Bool:
        return self._is_server

    @inline(.always)
    def is_h2(self) -> Bool:
        if case .some(ref s) = self._stream:
            return s.is_h2()
        return False

    @inline(.always)
    def is_tls(self) -> Bool:
        if case .some(ref s) = self._stream:
            return s.is_tls()
        return False

    def _send_frame_raw[
        I: Io
    ](
        mut self,
        mut io: I,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
    ) raises WsError:
        if not self._stream:
            raise WsError.simple(WsErrorCode.CLOSED, "websocket closed")
        if self._close_sent and opcode < 0x8:
            raise WsError.simple(
                WsErrorCode.CLOSED,
                "cannot send WebSocket data frame after Close frame was sent",
            )
        var mask_key = _make_outbound_mask_key(io, self._is_server)
        self._tx_buf.clear()
        try:
            self._deflate.encode_frame_maybe_compressed(
                self._tx_buf, fin, opcode, payload, mask_key
            )
        except err:
            raise err.to_ws_error()
        try:
            self._stream.value().write_all(
                io, self._tx_buf.as_span(), stop_token=self._stop_token
            )
        except err:
            raise WsError.from_io_error(err, "websocket write failed")

    def _send_close_code_best_effort[I: Io](mut self, mut io: I, code: UInt16):
        if self._close_sent or not self._stream:
            return
        self._close_sent = True
        self._tx_buf.clear()
        if self._tx_buf.spare_capacity() < 12:
            self._tx_buf.reserve(12)
        try:
            var mask_key = _make_outbound_mask_key(io, self._is_server)
            var payload: Array[UInt8, 2] = [
                UInt8((code >> 8) & 0xFF),
                UInt8(code & 0xFF),
            ]
            WsFrameCodec.encode_frame(
                self._tx_buf, True, WS_OPCODE_CLOSE, Span(payload), mask_key
            )
            self._stream.value().write_all(io, self._tx_buf.as_span())
        except:
            pass

    def _close_stream_quiet[I: Io](mut self, mut io: I):
        if self._stream:
            var st = self._stream.unsafe_take()
            try:
                st^.close(
                    io,
                    Optional(self._config.close_timeout),
                    self._stop_token,
                )
            except:
                pass

    def recv[I: Io](mut self, mut io: I) raises WsError -> Optional[WsMessage]:
        """Receives the next WebSocket message (auto-ponging `PING` if `auto_pong=True` and echoing `CLOSE`).
        """
        var tok = self._stop_token.copy()
        return self.recv_with(io, None, tok)

    def recv_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WsError -> Optional[WsMessage]:
        """Receives the next WebSocket message with bounded `timeout` and `stop_token`.
        """
        if self._close_received or not self._stream:
            return None
        var eff_stop = (
            stop_token.copy() if stop_token.stop_possible() else self._stop_token.copy()
        )
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            deadline_ns = Optional(io.io_now_ns() + dur.as_ns())
        while True:
            var msg_opt: Optional[WsMessage]
            try:
                msg_opt = self._codec.next_message()
            except err:
                self._close_received = True
                self._send_close_code_best_effort(io, err.close_code)
                self._close_stream_quiet(io)
                raise err.to_ws_error()
            if msg_opt:
                var msg = msg_opt.unsafe_take()
                if msg.is_ping() and self._config.auto_pong:
                    self._send_frame_raw(
                        io, True, WS_OPCODE_PONG, msg.data.as_span()
                    )
                elif msg.is_close():
                    self._close_received = True
                    if not self._close_sent:
                        var echo_code = (
                            WsCloseCode.NORMAL if msg.close_code
                            == WsCloseCode.NO_STATUS_RECEIVED else msg.close_code
                        )
                        self._send_close_code_best_effort(io, echo_code)
                return Optional(msg^)

            if eff_stop.stop_requested() or self._stop_token.stop_requested():
                return None

            var rem_tmo: Optional[Duration] = None
            if case .some(dl) = deadline_ns:
                var now = io.io_now_ns()
                if now >= dl:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                rem_tmo = Optional(Duration.ns(dl - now))

            var n: Int
            try:
                n = self._stream.value().read_with(
                    io, Span(self._read_buf), rem_tmo, eff_stop
                )
            except err:
                if err == IoError.STOPPED or err == IoError.CANCELED:
                    return None
                if err == IoError.TIMED_OUT:
                    raise WsError.simple(
                        WsErrorCode.TIMEOUT, "websocket read timed out"
                    )
                raise WsError.from_io_error(err, "websocket read failed")
            if n <= 0:
                return None
            self._codec.feed(
                Span(self._read_buf).unsafe_subspan(offset=0, length=n)
            )

    def send[I: Io](mut self, mut io: I, msg: WsMessage) raises WsError:
        """Sends a `WsMessage` (masked for clients, unmasked for servers; RFC 7692 if enabled).
        """
        if not self._stream:
            raise WsError.simple(WsErrorCode.CLOSED, "websocket closed")
        if msg.kind == WsMessage.KIND_TEXT:
            self._send_frame_raw(io, True, WS_OPCODE_TEXT, msg.data.as_span())
            return
        if msg.kind == WsMessage.KIND_BINARY:
            self._send_frame_raw(io, True, WS_OPCODE_BINARY, msg.data.as_span())
            return
        if msg.kind == WsMessage.KIND_PING:
            self._send_frame_raw(io, True, WS_OPCODE_PING, msg.data.as_span())
            return
        if msg.kind == WsMessage.KIND_PONG:
            self._send_frame_raw(io, True, WS_OPCODE_PONG, msg.data.as_span())
            return
        var mask_key = _make_outbound_mask_key(io, self._is_server)
        self._tx_buf.clear()
        var need = 14 + msg.close_reason.byte_length()
        if self._tx_buf.spare_capacity() < need:
            self._tx_buf.reserve(need)
        try:
            WsFrameCodec.encode_message(self._tx_buf, msg, mask_key)
        except err:
            raise err.to_ws_error()
        self._close_sent = True
        try:
            self._stream.value().write_all(
                io, self._tx_buf.as_span(), stop_token=self._stop_token
            )
        except err:
            raise WsError.from_io_error(err, "websocket write failed")

    @inline(.always)
    def send_text[I: Io](mut self, mut io: I, text: StringSpan) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_TEXT, text.as_bytes())

    @inline(.always)
    def send_binary[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_BINARY, data)

    @inline(.always)
    def send_ping[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PING, data)

    @inline(.always)
    def send_pong[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    ) raises WsError:
        self._send_frame_raw(io, True, WS_OPCODE_PONG, data)

    def close[
        I: Io
    ](
        deinit self,
        mut io: I,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: StringSpan = "",
    ) raises WsError:
        """Initiates/completes the RFC 6455 close handshake with bounded peer-ack wait and closes transport.
        """
        var stream_opt = self._stream^
        var codec = self._codec^
        _ = self._deflate^
        var cfg = self._config
        var is_srv = self._is_server
        var stop_tok = self._stop_token^
        var close_sent = self._close_sent
        var close_received = self._close_received
        var read_buf = self._read_buf^
        var tx_buf = self._tx_buf^
        _ = self._protocol^

        if not stream_opt:
            return
        var stream = stream_opt.unsafe_take()
        var close_deadline_ns = io.io_now_ns() + cfg.close_timeout.as_ns()

        if not close_sent:
            var mask_key: Optional[Array[UInt8, 4]]
            try:
                mask_key = _make_outbound_mask_key(io, is_srv)
            except err:
                stream^.abort(io)
                raise err^
            tx_buf.clear()
            var need = 14 + reason.byte_length()
            if tx_buf.spare_capacity() < need:
                tx_buf.reserve(need)
            try:
                WsFrameCodec.encode_message(
                    tx_buf, WsMessage.close(code, String(reason)), mask_key
                )
            except err:
                stream^.abort(io)
                raise err.to_ws_error()
            try:
                stream.write_all(
                    io,
                    tx_buf.as_span(),
                    timeout=Optional(cfg.close_timeout),
                    stop_token=stop_tok,
                )
            except:
                stream^.abort(io)
                return

        if not close_received and not stop_tok.stop_requested():
            if len(read_buf) < 1024:
                read_buf.resize(1024, UInt8(0))
            var rounds = 0
            while not close_received and rounds < 32:
                rounds += 1
                var now = io.io_now_ns()
                if now >= close_deadline_ns or stop_tok.stop_requested():
                    break
                try:
                    var m_opt = codec.next_message()
                    if m_opt:
                        if m_opt.unsafe_take().is_close():
                            break
                        continue
                except:
                    break
                var rem_ns = close_deadline_ns - now
                var n: Int
                try:
                    n = stream.read_with(
                        io,
                        Span(read_buf),
                        timeout=Optional(Duration.ns(rem_ns)),
                        stop_token=stop_tok,
                    )
                except:
                    break
                if n <= 0:
                    break
                codec.feed(Span(read_buf).unsafe_subspan(offset=0, length=n))

        var rem_close_now = io.io_now_ns()
        var rem_close_dur = Duration.ns(
            close_deadline_ns - rem_close_now if close_deadline_ns
            > rem_close_now else 0
        )
        try:
            stream^.close(io, Optional(rem_close_dur), stop_tok)
        except err:
            if (
                err != IoError.EOF
                and err != IoError.PIPE
                and err != IoError.CONNRESET
            ):
                raise WsError.from_io_error(
                    err, "websocket stream close failed"
                )

    def abort[I: Io](deinit self, mut io: I):
        var stream_opt = self._stream^
        _ = self._codec^
        _ = self._deflate^
        _ = self._stop_token^
        _ = self._protocol^
        _ = self._read_buf^
        _ = self._tx_buf^
        if stream_opt:
            stream_opt.unsafe_take().abort(io)

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises WsError -> Tuple[WsReadHalf, WsWriteHalf]:
        """Splits `WebSocket` into independent `(WsReadHalf, WsWriteHalf)` (works over both H1 and H2).
        """
        var stream_opt = self._stream^
        var codec = self._codec^
        var deflate = self._deflate^
        var cfg = self._config
        var is_srv = self._is_server
        var stop_tok = self._stop_token^
        var close_sent = self._close_sent
        var read_buf = self._read_buf^
        var tx_buf = self._tx_buf^
        _ = self._protocol^

        if not stream_opt:
            raise WsError.simple(WsErrorCode.CLOSED, "websocket closed")
        var stream = stream_opt.unsafe_take()
        var r_tr: WsReadTransport
        var w_tr: WsWriteTransport
        try:
            r_tr, w_tr = stream^.into_split(io)
        except err:
            raise WsError.from_io_error(
                err, "failed to split websocket transport"
            )
        var rh = WsReadHalf(r_tr^, codec^, stop_tok, read_buf^)
        var wh = WsWriteHalf(w_tr^, cfg, is_srv, tx_buf^, deflate^, close_sent)
        return (rh^, wh^)
