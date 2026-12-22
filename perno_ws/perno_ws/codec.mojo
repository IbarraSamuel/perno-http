"""Sans-I/O RFC 6455 & RFC 7692 (`permessage-deflate`) WebSocket frame codec."""

from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    Layout,
    MutPointer,
    alloc,
    dealloc,
)

from perno import Duration
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import Send
from perno_compress import CompressErrorCode, DecompressionLimits
from perno_compress.spi import (
    RawDeflateStreamDecoder,
    RawDeflateStreamEncoder,
)
from perno_ws.error import WsCloseCode, WsCodecError, WsErrorCode
from perno_ws.extensions import (
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
)


comptime WS_OPCODE_CONTINUATION: UInt8 = 0x0
comptime WS_OPCODE_TEXT: UInt8 = 0x1
comptime WS_OPCODE_BINARY: UInt8 = 0x2
comptime WS_OPCODE_CLOSE: UInt8 = 0x8
comptime WS_OPCODE_PING: UInt8 = 0x9
comptime WS_OPCODE_PONG: UInt8 = 0xA
comptime _WS_BASELINE_BUF_CAP: Int = 4096


@inline(.always)
def _shrink_bytes_mut_if_oversized(
    mut buf: BytesMut, max_retained: Int, baseline: Int
):
    """Shrinks an empty `BytesMut` back to `baseline` when its capacity exceeds `max_retained`.
    """
    if max_retained > 0 and len(buf) == 0:
        _ = buf.reclaim_if_unique()
        if buf.capacity() > max_retained:
            buf = BytesMut(capacity=baseline) if baseline > 0 else BytesMut()


struct WsConfig(Copyable, Defaultable, Movable, Send, TrivialRegisterPassable):
    """WebSocket framing, close-handshake, buffer-retention, and RFC 7692 `permessage-deflate` limits.
    """

    var max_frame_bytes: Int
    var max_message_bytes: Int
    var auto_pong: Bool
    var close_timeout: Duration
    var permessage_deflate: PerMessageDeflateConfig
    var close_drain_max_bytes: Int
    var max_retained_buffer_bytes: Int

    @inline(.always)
    def __init__(
        out self,
        max_frame_bytes: Int = 1 * 1024 * 1024,
        max_message_bytes: Int = 16 * 1024 * 1024,
        auto_pong: Bool = True,
        close_timeout: Duration = Duration.secs(5),
        permessage_deflate: PerMessageDeflateConfig = PerMessageDeflateConfig(),
        close_drain_max_bytes: Int = 1 * 1024 * 1024,
        max_retained_buffer_bytes: Int = 256 * 1024,
    ):
        self.max_frame_bytes = max_frame_bytes
        self.max_message_bytes = max_message_bytes
        self.auto_pong = auto_pong
        self.close_timeout = close_timeout
        self.permessage_deflate = permessage_deflate
        self.close_drain_max_bytes = close_drain_max_bytes
        self.max_retained_buffer_bytes = max_retained_buffer_bytes

    @inline(.always)
    def effective_max_decompressed_bytes(self) -> Int:
        var configured = self.permessage_deflate.max_decompressed_message_bytes
        if configured > 0:
            return configured
        return self.max_message_bytes

    @inline(.always)
    def decompression_limits(self) -> DecompressionLimits:
        var max_out = self.effective_max_decompressed_bytes()
        return DecompressionLimits(
            max_compressed_bytes=self.max_message_bytes,
            max_output_bytes=max_out,
            max_expansion_ratio=self.permessage_deflate.max_expansion_ratio,
            ratio_floor_bytes=self.permessage_deflate.ratio_floor_bytes,
            max_encoding_layers=1,
        )


struct WsMessage(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    """RFC 6455 WebSocket message (`TEXT`, `BINARY`, `PING`, `PONG`, `CLOSE`).
    """

    comptime KIND_TEXT: UInt8 = 1
    comptime KIND_BINARY: UInt8 = 2
    comptime KIND_PING: UInt8 = 3
    comptime KIND_PONG: UInt8 = 4
    comptime KIND_CLOSE: UInt8 = 5

    var kind: UInt8
    var data: Bytes
    var close_code: UInt16
    var close_reason: String

    @inline(.always)
    def __init__(out self):
        self.kind = Self.KIND_TEXT
        self.data = Bytes()
        self.close_code = WsCloseCode.NORMAL
        self.close_reason = String()

    @inline(.always)
    def __init__(
        out self,
        kind: UInt8,
        var data: Bytes = Bytes(),
        close_code: UInt16 = WsCloseCode.NORMAL,
        var close_reason: String = String(),
    ):
        self.kind = kind
        self.data = data^
        self.close_code = close_code
        self.close_reason = close_reason^

    def __init__(out self, *, copy: Self):
        self.kind = copy.kind
        self.data = copy.data.copy()
        self.close_code = copy.close_code
        self.close_reason = copy.close_reason

    @staticmethod
    @inline(.always)
    def text(var s: String) -> Self:
        return Self(
            kind=Self.KIND_TEXT,
            data=Bytes.copy_from(s.as_bytes()),
        )

    @staticmethod
    @inline(.always)
    def text_static(s: StaticString) -> Self:
        return Self(kind=Self.KIND_TEXT, data=Bytes.from_static(s))

    @staticmethod
    @inline(.always)
    def text_bytes(var b: Bytes) -> Self:
        return Self(kind=Self.KIND_TEXT, data=b^)

    @staticmethod
    @inline(.always)
    def binary(var b: Bytes) -> Self:
        return Self(kind=Self.KIND_BINARY, data=b^)

    @staticmethod
    @inline(.always)
    def ping(var b: Bytes = Bytes()) -> Self:
        return Self(kind=Self.KIND_PING, data=b^)

    @staticmethod
    @inline(.always)
    def pong(var b: Bytes = Bytes()) -> Self:
        return Self(kind=Self.KIND_PONG, data=b^)

    @staticmethod
    @inline(.always)
    def close(
        code: UInt16 = WsCloseCode.NORMAL, var reason: String = String()
    ) -> Self:
        return Self(
            kind=Self.KIND_CLOSE,
            data=Bytes(),
            close_code=code,
            close_reason=reason^,
        )

    @inline(.always)
    def is_text(self) -> Bool:
        return self.kind == Self.KIND_TEXT

    @inline(.always)
    def is_binary(self) -> Bool:
        return self.kind == Self.KIND_BINARY

    @inline(.always)
    def is_ping(self) -> Bool:
        return self.kind == Self.KIND_PING

    @inline(.always)
    def is_pong(self) -> Bool:
        return self.kind == Self.KIND_PONG

    @inline(.always)
    def is_close(self) -> Bool:
        return self.kind == Self.KIND_CLOSE

    @inline(.always)
    def as_text(self) -> String:
        return String(unsafe_from_utf8=self.data.as_span())

    @inline(.always)
    def as_text_slice(
        ref self,
    ) -> StringSpan[ImmOrigin(origin_of(self))]:
        """Returns a zero-copy UTF-8 `StringSpan` borrowing the message payload.
        """
        return StringSpan(unsafe_from_utf8=self.as_bytes())

    @inline(.always)
    def as_bytes(
        ref self,
    ) -> Span[UInt8, ImmOrigin(origin_of(self))]:
        return self.data.as_span().unsafe_origin_cast[
            ImmOrigin(origin_of(self))
        ]()

    def __eq__(self, other: Self) -> Bool:
        return (
            self.kind == other.kind
            and self.data == other.data
            and self.close_code == other.close_code
            and self.close_reason == other.close_reason
        )


@inline(.always)
def _xor_mask_into(
    mut dst: BytesMut,
    src: Span[UInt8, _],
    m0: UInt8,
    m1: UInt8,
    m2: UInt8,
    m3: UInt8,
):
    """Portable 16-byte SIMD XOR masking/unmasking directly into `dst`."""
    var n = len(src)
    if n == 0:
        return
    var spare = dst.writable_spare_span(n)
    var sptr = src.unsafe_ptr()
    var dptr = spare.unsafe_ptr()
    var mask16 = SIMD[DType.uint8, 16](
        m0,
        m1,
        m2,
        m3,
        m0,
        m1,
        m2,
        m3,
        m0,
        m1,
        m2,
        m3,
        m0,
        m1,
        m2,
        m3,
    )
    var i = 0
    while i + 16 <= n:
        var v = sptr.unsafe_offset(i).unsafe_load[width=16]()
        dptr.unsafe_offset(i).unsafe_store(v ^ mask16)
        i += 16
    var mask4: Array[UInt8, 4] = [m0, m1, m2, m3]
    while i < n:
        dptr.unsafe_offset(i)[] = src[i] ^ mask4[i & 3]
        i += 1
    dst.commit_written(n)


struct WsFrameCodec(Deinitable, Movable):
    """Sans-I/O RFC 6455 + RFC 7692 (`permessage-deflate`) WebSocket frame codec.

    Uses pure-Mojo pooled DEFLATE (`perno_compress.spi.RawDeflateStreamDecoder`)
    when `permessage-deflate` is negotiated — zero `zstd`/`brotli` `dlopen` cost.
    """

    var config: WsConfig
    var is_server: Bool
    var _rx: BytesMut
    var _frag_opcode: UInt8
    var _frag_compressed: Bool
    var _frag_buf: BytesMut
    var _payload_slab: BytesMut
    var _deflate_enabled: Bool
    var _peer_no_context_takeover: Bool
    var _deflate_decoder: Optional[
        MutPointer[RawDeflateStreamDecoder, MutUnsafeUntrackedOrigin]
    ]
    var _decomp_slab: BytesMut

    def __init__(
        out self,
        config: WsConfig = WsConfig(),
        is_server: Bool = True,
        negotiated_deflate: Optional[NegotiatedPerMessageDeflate] = None,
    ):
        self.config = config
        self.is_server = is_server
        self._rx = BytesMut(capacity=4096)
        self._frag_opcode = 0
        self._frag_compressed = False
        self._frag_buf = BytesMut()
        self._payload_slab = BytesMut(capacity=4096)
        if case .some(neg) = negotiated_deflate:
            self._deflate_enabled = True
            self._peer_no_context_takeover = neg.peer_no_context_takeover(
                is_server
            )
            var a = alloc(Layout[RawDeflateStreamDecoder].single())
            var p = a^.unsafe_leak()
            p.unsafe_write(RawDeflateStreamDecoder())
            self._deflate_decoder = Optional(p)
            self._decomp_slab = BytesMut(capacity=4096)
        else:
            self._deflate_enabled = False
            self._peer_no_context_takeover = True
            self._deflate_decoder = None
            self._decomp_slab = BytesMut()

    def __init__(out self, *, deinit move: Self):
        self.config = move.config
        self.is_server = move.is_server
        self._rx = move._rx^
        self._frag_opcode = move._frag_opcode
        self._frag_compressed = move._frag_compressed
        self._frag_buf = move._frag_buf^
        self._payload_slab = move._payload_slab^
        self._deflate_enabled = move._deflate_enabled
        self._peer_no_context_takeover = move._peer_no_context_takeover
        self._deflate_decoder = move._deflate_decoder
        self._decomp_slab = move._decomp_slab^

    def __deinit__(deinit self):
        if case .some(p) = self._deflate_decoder:
            p.unsafe_deinit_pointee()
            dealloc(
                Allocation[RawDeflateStreamDecoder](
                    unsafe_owned_ptr=p,
                    layout=Layout[RawDeflateStreamDecoder].single(),
                )
            )
        _ = self._rx^
        _ = self._frag_buf^
        _ = self._payload_slab^
        _ = self._decomp_slab^

    @inline(.always)
    def buffered_len(self) -> Int:
        return len(self._rx)

    @inline(.always)
    def is_deflate_enabled(self) -> Bool:
        return self._deflate_enabled

    @inline(.always)
    def rx_capacity(self) -> Int:
        return self._rx.capacity()

    @inline(.always)
    def frag_capacity(self) -> Int:
        return self._frag_buf.capacity()

    @inline(.always)
    def payload_slab_capacity(self) -> Int:
        return self._payload_slab.capacity()

    @inline(.always)
    def decomp_slab_capacity(self) -> Int:
        return self._decomp_slab.capacity()

    def shrink_buffers(mut self):
        """Shrinks any idle internal buffers exceeding `config.max_retained_buffer_bytes` back to baseline.
        """
        var limit = self.config.max_retained_buffer_bytes
        if limit <= 0:
            return
        _shrink_bytes_mut_if_oversized(self._rx, limit, _WS_BASELINE_BUF_CAP)
        if self._frag_opcode == 0:
            _shrink_bytes_mut_if_oversized(self._frag_buf, limit, 0)
        _shrink_bytes_mut_if_oversized(
            self._payload_slab, limit, _WS_BASELINE_BUF_CAP
        )
        var decomp_base = _WS_BASELINE_BUF_CAP if self._deflate_enabled else 0
        _shrink_bytes_mut_if_oversized(self._decomp_slab, limit, decomp_base)

    @inline(.always)
    def feed(mut self, data: Span[UInt8, _]):
        if len(data) > 0:
            if len(self._rx) == 0:
                _ = self._rx.reclaim_if_unique()
            self._rx.extend(data)

    def _decompress_payload(
        mut self, compressed: Span[UInt8, _]
    ) raises WsCodecError -> Bytes:
        if not self._deflate_decoder:
            raise WsCodecError(
                WsCloseCode.PROTOCOL_ERROR,
                WsErrorCode.COMPRESSION_ERROR,
                "permessage-deflate decoder not initialized",
            )
        self._decomp_slab.clear()
        _ = self._decomp_slab.reclaim_if_unique()
        var limits = self.config.decompression_limits()
        try:
            self._deflate_decoder.value()[].decompress_message_sync_flush(
                compressed,
                self._decomp_slab,
                limits,
                no_context_takeover=self._peer_no_context_takeover,
            )
        except err:
            self._decomp_slab.clear()
            _shrink_bytes_mut_if_oversized(
                self._decomp_slab,
                self.config.max_retained_buffer_bytes,
                _WS_BASELINE_BUF_CAP,
            )
            if (
                err.code == CompressErrorCode.OUTPUT_TOO_LARGE
                or err.code == CompressErrorCode.DECOMPRESSION_BOMB
            ):
                raise WsCodecError(
                    WsCloseCode.MESSAGE_TOO_BIG,
                    WsErrorCode.MESSAGE_TOO_BIG,
                    "decompressed websocket message exceeds limit",
                )
            raise WsCodecError(
                WsCloseCode.PROTOCOL_ERROR,
                WsErrorCode.COMPRESSION_ERROR,
                "invalid permessage-deflate stream",
            )
        var out_len = len(self._decomp_slab)
        var max_ret = self.config.max_retained_buffer_bytes
        var was_oversized = (
            max_ret > 0 and self._decomp_slab.capacity() > max_ret
        )
        if out_len == 0:
            if was_oversized:
                self._decomp_slab = BytesMut(capacity=_WS_BASELINE_BUF_CAP)
            return Bytes()
        var out = self._decomp_slab.split_to(out_len).freeze()
        if was_oversized:
            self._decomp_slab = BytesMut(capacity=_WS_BASELINE_BUF_CAP)
        return out^

    def next_message(mut self) raises WsCodecError -> Optional[WsMessage]:
        """Decodes the next complete `WsMessage` (handling fragmentation, interleaved control frames, and RFC 7692).
        """
        while True:
            var avail = len(self._rx)
            if avail < 2:
                return None
            var sp = self._rx.as_span()
            var b0 = sp[0]
            var b1 = sp[1]

            var fin = (b0 & 0x80) != 0
            var rsv1 = (b0 & 0x40) != 0
            var rsv23 = b0 & 0x30
            var opcode = b0 & 0x0F
            var masked = (b1 & 0x80) != 0
            var len7 = Int(b1 & 0x7F)

            if rsv23 != 0:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WsErrorCode.PROTOCOL_ERROR,
                    "reserved RSV2/RSV3 bits must be 0",
                )
            if rsv1 and not self._deflate_enabled:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WsErrorCode.PROTOCOL_ERROR,
                    "RSV1 set without negotiated permessage-deflate",
                )

            if not (
                opcode == WS_OPCODE_CONTINUATION
                or opcode == WS_OPCODE_TEXT
                or opcode == WS_OPCODE_BINARY
                or opcode == WS_OPCODE_CLOSE
                or opcode == WS_OPCODE_PING
                or opcode == WS_OPCODE_PONG
            ):
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WsErrorCode.PROTOCOL_ERROR,
                    "unknown websocket opcode",
                )

            if self.is_server and not masked:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WsErrorCode.PROTOCOL_ERROR,
                    "client frame must be masked",
                )
            if (not self.is_server) and masked:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WsErrorCode.PROTOCOL_ERROR,
                    "server frame must not be masked",
                )

            var is_ctrl = opcode >= 0x8
            if is_ctrl:
                if rsv1:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "control frame must not set RSV1",
                    )
                if not fin:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "control frame must have FIN=1",
                    )
                if len7 > 125:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "control frame payload exceeds 125 bytes",
                    )
            elif opcode == WS_OPCODE_CONTINUATION and rsv1:
                raise WsCodecError(
                    WsCloseCode.PROTOCOL_ERROR,
                    WsErrorCode.PROTOCOL_ERROR,
                    "continuation frame must not set RSV1",
                )

            var hdr_len = 2
            var payload_len: Int = len7
            if len7 == 126:
                if avail < 4:
                    return None
                payload_len = (Int(sp[2]) << 8) | Int(sp[3])
                if payload_len < 126:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "non-minimal 16-bit payload length",
                    )
                hdr_len = 4
            elif len7 == 127:
                if avail < 10:
                    return None
                if (sp[2] & 0x80) != 0:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "64-bit payload length MSB must be 0",
                    )
                var u64_len: UInt64 = 0
                for j in range(8):
                    u64_len = (u64_len << 8) | UInt64(sp[2 + j])
                if u64_len < UInt64(65536):
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "non-minimal 64-bit payload length",
                    )
                if u64_len > UInt64(self.config.max_frame_bytes):
                    raise WsCodecError(
                        WsCloseCode.MESSAGE_TOO_BIG,
                        WsErrorCode.MESSAGE_TOO_BIG,
                        "websocket frame exceeds max_frame_bytes",
                    )
                payload_len = Int(u64_len)
                hdr_len = 10

            if payload_len > self.config.max_frame_bytes:
                raise WsCodecError(
                    WsCloseCode.MESSAGE_TOO_BIG,
                    WsErrorCode.MESSAGE_TOO_BIG,
                    "websocket frame exceeds max_frame_bytes",
                )

            if not is_ctrl:
                if self._frag_opcode == 0:
                    if opcode == WS_OPCODE_CONTINUATION:
                        raise WsCodecError(
                            WsCloseCode.PROTOCOL_ERROR,
                            WsErrorCode.PROTOCOL_ERROR,
                            "unexpected continuation frame",
                        )
                    if payload_len > self.config.max_message_bytes:
                        raise WsCodecError(
                            WsCloseCode.MESSAGE_TOO_BIG,
                            WsErrorCode.MESSAGE_TOO_BIG,
                            "websocket message exceeds max_message_bytes",
                        )
                else:
                    if opcode != WS_OPCODE_CONTINUATION:
                        raise WsCodecError(
                            WsCloseCode.PROTOCOL_ERROR,
                            WsErrorCode.PROTOCOL_ERROR,
                            (
                                "expected continuation frame before new data"
                                " message"
                            ),
                        )
                    if (
                        len(self._frag_buf) + payload_len
                        > self.config.max_message_bytes
                    ):
                        raise WsCodecError(
                            WsCloseCode.MESSAGE_TOO_BIG,
                            WsErrorCode.MESSAGE_TOO_BIG,
                            (
                                "fragmented websocket message exceeds"
                                " max_message_bytes"
                            ),
                        )

            var mask_off = hdr_len
            if masked:
                hdr_len += 4
            if avail < hdr_len + payload_len:
                return None

            var mask0: UInt8 = 0
            var mask1: UInt8 = 0
            var mask2: UInt8 = 0
            var mask3: UInt8 = 0
            if masked:
                mask0 = sp[mask_off + 0]
                mask1 = sp[mask_off + 1]
                mask2 = sp[mask_off + 2]
                mask3 = sp[mask_off + 3]

            var max_ret = self.config.max_retained_buffer_bytes
            var payload: Bytes
            if payload_len == 0:
                payload = Bytes()
            else:
                self._payload_slab.clear()
                _ = self._payload_slab.reclaim_if_unique()
                if self._payload_slab.spare_capacity() < payload_len:
                    self._payload_slab.reserve(payload_len)
                var raw_payload = sp.unsafe_subspan(
                    offset=hdr_len, length=payload_len
                )
                if not masked:
                    self._payload_slab.extend(raw_payload)
                else:
                    _xor_mask_into(
                        self._payload_slab,
                        raw_payload,
                        mask0,
                        mask1,
                        mask2,
                        mask3,
                    )
                var slab_oversized = (
                    max_ret > 0 and self._payload_slab.capacity() > max_ret
                )
                payload = self._payload_slab.split_to(payload_len).freeze()
                if slab_oversized:
                    self._payload_slab = BytesMut(capacity=_WS_BASELINE_BUF_CAP)

            self._rx.advance(hdr_len + payload_len)
            if len(self._rx) == 0:
                _shrink_bytes_mut_if_oversized(
                    self._rx, max_ret, _WS_BASELINE_BUF_CAP
                )
                _ = self._rx.reclaim_if_unique()

            # Control frames (may interleave inside fragmented messages)
            if opcode == WS_OPCODE_PING:
                return Optional(WsMessage.ping(payload^))
            if opcode == WS_OPCODE_PONG:
                return Optional(WsMessage.pong(payload^))
            if opcode == WS_OPCODE_CLOSE:
                var plen = len(payload)
                if plen == 1:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "close frame payload length cannot be 1",
                    )
                if plen == 0:
                    return Optional(
                        WsMessage.close(
                            WsCloseCode.NO_STATUS_RECEIVED, String()
                        )
                    )
                var psp = payload.as_span()
                var code = (UInt16(psp[0]) << 8) | UInt16(psp[1])
                if not WsCloseCode.is_valid_wire_code(code):
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "invalid websocket close status code",
                    )
                var reason_sp = psp.unsafe_subspan(offset=2, length=plen - 2)
                if len(reason_sp) > 0 and not validate_utf8(reason_sp):
                    raise WsCodecError(
                        WsCloseCode.INVALID_PAYLOAD,
                        WsErrorCode.INVALID_UTF8,
                        "invalid utf-8 in close reason",
                    )
                return Optional(
                    WsMessage.close(code, String(unsafe_from_utf8=reason_sp))
                )

            # Data frames
            if opcode == WS_OPCODE_TEXT or opcode == WS_OPCODE_BINARY:
                if fin:
                    var final_payload = payload^
                    if rsv1:
                        final_payload = self._decompress_payload(
                            final_payload.as_span()
                        )
                    if opcode == WS_OPCODE_TEXT and not validate_utf8(
                        final_payload.as_span()
                    ):
                        raise WsCodecError(
                            WsCloseCode.INVALID_PAYLOAD,
                            WsErrorCode.INVALID_UTF8,
                            "invalid utf-8 in text frame",
                        )
                    var kind = (
                        WsMessage.KIND_TEXT if opcode
                        == WS_OPCODE_TEXT else WsMessage.KIND_BINARY
                    )
                    return Optional(WsMessage(kind=kind, data=final_payload^))
                self._frag_opcode = opcode
                self._frag_compressed = rsv1
                self._frag_buf.clear()
                _ = self._frag_buf.reclaim_if_unique()
                self._frag_buf.extend(payload)
                continue

            # WS_OPCODE_CONTINUATION
            self._frag_buf.extend(payload)
            if fin:
                var op = self._frag_opcode
                var was_compressed = self._frag_compressed
                self._frag_opcode = 0
                self._frag_compressed = False
                var frag_oversized = (
                    max_ret > 0 and self._frag_buf.capacity() > max_ret
                )
                var full: Bytes
                if was_compressed:
                    var raw_comp = self._frag_buf.split_to(
                        len(self._frag_buf)
                    ).freeze()
                    full = self._decompress_payload(raw_comp.as_span())
                    _ = raw_comp^
                    if frag_oversized:
                        self._frag_buf = BytesMut()
                    else:
                        self._frag_buf.clear()
                        _ = self._frag_buf.reclaim_if_unique()
                else:
                    full = self._frag_buf.split_to(len(self._frag_buf)).freeze()
                    if frag_oversized:
                        self._frag_buf = BytesMut()
                if op == WS_OPCODE_TEXT and not validate_utf8(full.as_span()):
                    raise WsCodecError(
                        WsCloseCode.INVALID_PAYLOAD,
                        WsErrorCode.INVALID_UTF8,
                        "invalid utf-8 in fragmented text message",
                    )
                var kind = (
                    WsMessage.KIND_TEXT if op
                    == WS_OPCODE_TEXT else WsMessage.KIND_BINARY
                )
                return Optional(WsMessage(kind=kind, data=full^))

    @staticmethod
    def encode_frame(
        mut out: BytesMut,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
        mask_key: Optional[Array[UInt8, 4]] = None,
        rsv1: Bool = False,
    ) raises WsCodecError:
        """Encodes a single RFC 6455 (or RFC 7692 `RSV1=1`) frame into `out`."""
        var plen = len(payload)
        var is_ctrl = opcode >= 0x8
        if is_ctrl and (not fin or plen > 125 or rsv1):
            raise WsCodecError(
                WsCloseCode.PROTOCOL_ERROR,
                WsErrorCode.PROTOCOL_ERROR,
                "invalid control frame",
            )
        var b0: UInt8 = (
            (UInt8(0x80) if fin else UInt8(0x00))
            | (UInt8(0x40) if rsv1 else UInt8(0x00))
            | (opcode & 0x0F)
        )
        out.push(b0)

        var mask_bit: UInt8 = UInt8(0x80) if Bool(mask_key) else UInt8(0x00)
        if plen <= 125:
            out.push(mask_bit | UInt8(plen))
        elif plen <= 65535:
            out.push(mask_bit | UInt8(126))
            out.push(UInt8((plen >> 8) & 0xFF))
            out.push(UInt8(plen & 0xFF))
        else:
            out.push(mask_bit | UInt8(127))
            var u64_len = UInt64(plen)
            for s in range(8):
                out.push(UInt8((u64_len >> UInt64((7 - s) * 8)) & 0xFF))

        if case .some(mk) = mask_key:
            out.push(mk[0])
            out.push(mk[1])
            out.push(mk[2])
            out.push(mk[3])
            _xor_mask_into(out, payload, mk[0], mk[1], mk[2], mk[3])
        else:
            out.extend(payload)

    @staticmethod
    def encode_message(
        mut out: BytesMut,
        msg: WsMessage,
        mask_key: Optional[Array[UInt8, 4]] = None,
    ) raises WsCodecError:
        """Encodes `WsMessage` as an uncompressed RFC 6455 frame into `out`."""
        if msg.kind == WsMessage.KIND_TEXT:
            Self.encode_frame(
                out, True, WS_OPCODE_TEXT, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_BINARY:
            Self.encode_frame(
                out, True, WS_OPCODE_BINARY, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_PING:
            Self.encode_frame(
                out, True, WS_OPCODE_PING, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_PONG:
            Self.encode_frame(
                out, True, WS_OPCODE_PONG, msg.data.as_span(), mask_key
            )
        elif msg.kind == WsMessage.KIND_CLOSE:
            if msg.close_code == WsCloseCode.NO_STATUS_RECEIVED:
                Self.encode_frame(
                    out,
                    True,
                    WS_OPCODE_CLOSE,
                    Span[UInt8, ImmStaticOrigin](),
                    mask_key,
                )
            else:
                if not WsCloseCode.is_valid_wire_code(msg.close_code):
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "invalid close code",
                    )
                var rb = msg.close_reason.as_bytes()
                if len(rb) > 123:
                    raise WsCodecError(
                        WsCloseCode.PROTOCOL_ERROR,
                        WsErrorCode.PROTOCOL_ERROR,
                        "close reason exceeds 123 bytes",
                    )
                var payload = Array[UInt8, 125](fill=UInt8(0))
                payload[0] = UInt8((msg.close_code >> 8) & 0xFF)
                payload[1] = UInt8(msg.close_code & 0xFF)
                for i in range(len(rb)):
                    payload[2 + i] = rb[i]
                Self.encode_frame(
                    out,
                    True,
                    WS_OPCODE_CLOSE,
                    Span(payload).unsafe_subspan(offset=0, length=2 + len(rb)),
                    mask_key,
                )


struct _WsOutboundDeflate(Deinitable, Movable):
    """Per-writer RFC 7692 `permessage-deflate` compressor state (pure-Mojo DEFLATE).
    """

    var enabled: Bool
    var no_context_takeover: Bool
    var min_compress_bytes: Int
    var max_retained_buffer_bytes: Int
    var encoder: Optional[
        MutPointer[RawDeflateStreamEncoder, MutUnsafeUntrackedOrigin]
    ]
    var scratch: BytesMut

    def __init__(
        out self,
        config: WsConfig,
        is_server: Bool,
        negotiated: Optional[NegotiatedPerMessageDeflate],
    ):
        self.max_retained_buffer_bytes = config.max_retained_buffer_bytes
        if case .some(neg) = negotiated:
            self.enabled = True
            self.no_context_takeover = neg.local_no_context_takeover(is_server)
            self.min_compress_bytes = (
                config.permessage_deflate.min_compress_bytes
            )
            var a = alloc(Layout[RawDeflateStreamEncoder].single())
            var p = a^.unsafe_leak()
            p.unsafe_write(
                RawDeflateStreamEncoder(
                    level=config.permessage_deflate.compression_level
                )
            )
            self.encoder = Optional(p)
            self.scratch = BytesMut(capacity=_WS_BASELINE_BUF_CAP)
        else:
            self.enabled = False
            self.no_context_takeover = True
            self.min_compress_bytes = 64
            self.encoder = None
            self.scratch = BytesMut()

    def __init__(out self, *, deinit move: Self):
        self.enabled = move.enabled
        self.no_context_takeover = move.no_context_takeover
        self.min_compress_bytes = move.min_compress_bytes
        self.max_retained_buffer_bytes = move.max_retained_buffer_bytes
        self.encoder = move.encoder
        self.scratch = move.scratch^

    def __deinit__(deinit self):
        if case .some(p) = self.encoder:
            p.unsafe_deinit_pointee()
            dealloc(
                Allocation[RawDeflateStreamEncoder](
                    unsafe_owned_ptr=p,
                    layout=Layout[RawDeflateStreamEncoder].single(),
                )
            )
        _ = self.scratch^

    def encode_frame_maybe_compressed(
        mut self,
        mut out: BytesMut,
        fin: Bool,
        opcode: UInt8,
        payload: Span[UInt8, _],
        mask_key: Optional[Array[UInt8, 4]],
    ) raises WsCodecError:
        var is_data = opcode == WS_OPCODE_TEXT or opcode == WS_OPCODE_BINARY
        if (
            self.enabled
            and fin
            and is_data
            and len(payload) >= self.min_compress_bytes
            and Bool(self.encoder)
        ):
            self.scratch.clear()
            try:
                self.encoder.value()[].compress_message_sync_flush(
                    payload,
                    self.scratch,
                    no_context_takeover=self.no_context_takeover,
                )
            except:
                self.scratch.clear()
                _shrink_bytes_mut_if_oversized(
                    self.scratch,
                    self.max_retained_buffer_bytes,
                    _WS_BASELINE_BUF_CAP,
                )
                raise WsCodecError(
                    WsCloseCode.INTERNAL_ERROR,
                    WsErrorCode.COMPRESSION_ERROR,
                    "permessage-deflate compression failed",
                )
            var comp_sp = self.scratch.as_span()
            var need = 14 + len(comp_sp)
            if out.spare_capacity() < need:
                out.reserve(need)
            WsFrameCodec.encode_frame(
                out, True, opcode, comp_sp, mask_key, rsv1=True
            )
            self.scratch.clear()
            _shrink_bytes_mut_if_oversized(
                self.scratch,
                self.max_retained_buffer_bytes,
                _WS_BASELINE_BUF_CAP,
            )
            return

        var need = 14 + len(payload)
        if out.spare_capacity() < need:
            out.reserve(need)
        WsFrameCodec.encode_frame(
            out, fin, opcode, payload, mask_key, rsv1=False
        )
