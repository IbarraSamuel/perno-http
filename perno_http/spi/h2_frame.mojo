"""RFC 9113 HTTP/2 9-byte frame header and typed payload codecs (`perno_http.spi.h2_frame`)."""

from std.collections import List, Span

from perno.bytes import Bytes, BytesMut
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode


comptime H2_FRAME_HEADER_LEN: Int = 9
comptime H2_DEFAULT_MAX_FRAME_SIZE: Int = 16384
comptime H2_MAX_FRAME_SIZE_CEILING: Int = 16777215
comptime H2_DEFAULT_INITIAL_WINDOW_SIZE: Int = 65535
comptime H2_MAX_WINDOW_SIZE: UInt32 = 0x7FFF_FFFF


@fieldwise_init
struct H2FrameType(Equatable, TrivialRegisterPassable, Writable):
    """RFC 9113 Section 6 HTTP/2 frame type identifiers."""

    var code: UInt8

    comptime DATA = Self(0x0)
    comptime HEADERS = Self(0x1)
    comptime PRIORITY = Self(0x2)
    comptime RST_STREAM = Self(0x3)
    comptime SETTINGS = Self(0x4)
    comptime PUSH_PROMISE = Self(0x5)
    comptime PING = Self(0x6)
    comptime GOAWAY = Self(0x7)
    comptime WINDOW_UPDATE = Self(0x8)
    comptime CONTINUATION = Self(0x9)

    def write_to(self, mut writer: Some[Writer]):
        match self.code:
            case 0x0:
                writer.write("DATA")
            case 0x1:
                writer.write("HEADERS")
            case 0x2:
                writer.write("PRIORITY")
            case 0x3:
                writer.write("RST_STREAM")
            case 0x4:
                writer.write("SETTINGS")
            case 0x5:
                writer.write("PUSH_PROMISE")
            case 0x6:
                writer.write("PING")
            case 0x7:
                writer.write("GOAWAY")
            case 0x8:
                writer.write("WINDOW_UPDATE")
            case 0x9:
                writer.write("CONTINUATION")
            case _:
                writer.write("EXT(", self.code, ")")


struct H2Flags:
    """RFC 9113 frame flag bitmasks."""

    comptime NONE: UInt8 = 0x0
    comptime END_STREAM: UInt8 = 0x1
    comptime ACK: UInt8 = 0x1
    comptime END_HEADERS: UInt8 = 0x4
    comptime PADDED: UInt8 = 0x8
    comptime PRIORITY: UInt8 = 0x20


struct H2SettingId:
    """RFC 9113 Section 6.5.2 HTTP/2 SETTINGS parameter identifiers."""

    comptime HEADER_TABLE_SIZE: UInt16 = 0x1
    comptime ENABLE_PUSH: UInt16 = 0x2
    comptime MAX_CONCURRENT_STREAMS: UInt16 = 0x3
    comptime INITIAL_WINDOW_SIZE: UInt16 = 0x4
    comptime MAX_FRAME_SIZE: UInt16 = 0x5
    comptime MAX_HEADER_LIST_SIZE: UInt16 = 0x6
    comptime ENABLE_CONNECT_PROTOCOL: UInt16 = 0x8


@fieldwise_init
struct H2Setting(Equatable, TrivialRegisterPassable, Writable):
    """Single 6-byte `(id, value)` HTTP/2 SETTINGS entry."""

    var id: UInt16
    var value: UInt32

    def write_to(self, mut writer: Some[Writer]):
        writer.write("H2Setting(id=", self.id, ", value=", self.value, ")")


@fieldwise_init
struct H2FrameHeader(Defaultable, Equatable, TrivialRegisterPassable, Writable):
    """RFC 9113 Section 4.1 9-byte HTTP/2 frame header."""

    var length: UInt32
    var frame_type: UInt8
    var flags: UInt8
    var stream_id: UInt32

    def __init__(out self):
        self.length = 0
        self.frame_type = 0
        self.flags = 0
        self.stream_id = 0

    @staticmethod
    @inline(.always)
    def decode(data: Span[UInt8, _]) raises HttpError -> Self:
        if len(data) < H2_FRAME_HEADER_LEN:
            raise HttpError.simple(
                HttpErrorCode.INCOMPLETE, "incomplete HTTP/2 frame header"
            )
        var length = (
            (UInt32(data[0]) << 16) | (UInt32(data[1]) << 8) | UInt32(data[2])
        )
        var ftype = data[3]
        var flags = data[4]
        var sid = (
            ((UInt32(data[5]) & UInt32(0x7F)) << 24)
            | (UInt32(data[6]) << 16)
            | (UInt32(data[7]) << 8)
            | UInt32(data[8])
        )
        return Self(length=length, frame_type=ftype, flags=flags, stream_id=sid)

    @inline(.always)
    def encode(self, mut dst: BytesMut):
        encode_frame_header(
            dst, Int(self.length), self.frame_type, self.flags, self.stream_id
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "H2FrameHeader(type=",
            H2FrameType(self.frame_type),
            ", len=",
            self.length,
            ", flags=0x",
            hex(self.flags, prefix=""),
            ", stream=",
            self.stream_id,
            ")",
        )


struct H2GoawayPayload(Deinitable, Movable):
    """Decoded HTTP/2 `GOAWAY` frame payload."""

    var last_stream_id: UInt32
    var error_code: H2ErrorCode
    var debug_data: Bytes

    def __init__(
        out self,
        last_stream_id: UInt32,
        error_code: H2ErrorCode,
        var debug_data: Bytes = Bytes(),
    ):
        self.last_stream_id = last_stream_id
        self.error_code = error_code
        self.debug_data = debug_data^


# ===-----------------------------------------------------------------------===#
# Payload Parsers & Validators (RFC 9113 §6)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _read_u16_be(sp: Span[UInt8, _], off: Int) -> UInt16:
    return (UInt16(sp[off]) << 8) | UInt16(sp[off + 1])


@inline(.always)
def _read_u32_be(sp: Span[UInt8, _], off: Int) -> UInt32:
    return (
        (UInt32(sp[off]) << 24)
        | (UInt32(sp[off + 1]) << 16)
        | (UInt32(sp[off + 2]) << 8)
        | UInt32(sp[off + 3])
    )


@inline(.always)
def _read_u64_be(sp: Span[UInt8, _], off: Int) -> UInt64:
    var hi = UInt64(_read_u32_be(sp, off))
    var lo = UInt64(_read_u32_be(sp, off + 4))
    return (hi << 32) | lo


def parse_data_payload(
    flags: UInt8, stream_id: UInt32, var payload: Bytes
) raises HttpError -> Bytes:
    """Validates `DATA` frame stream_id & optional `PADDED`, returning unpadded data.
    """
    if stream_id == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "DATA frame on stream 0"
        )
    if (flags & H2Flags.PADDED) == 0:
        return payload^
    var n = len(payload)
    if n == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR,
            "PADDED DATA frame with 0-byte payload",
        )
    var pad_len = Int(payload[0])
    if pad_len >= n:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "DATA padding length >= payload length"
        )
    return payload.slice(1, n - pad_len)


def parse_headers_payload(
    flags: UInt8, stream_id: UInt32, var payload: Bytes
) raises HttpError -> Bytes:
    """Validates `HEADERS` frame stream_id, `PADDED`, and deprecated `PRIORITY` fields.

    Returns the header block fragment slice.
    """
    if stream_id == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "HEADERS frame on stream 0"
        )
    var n = len(payload)
    var start = 0
    var end = n
    if (flags & H2Flags.PADDED) != 0:
        if n == 0:
            raise HttpError.from_h2_error(
                H2ErrorCode.FRAME_SIZE_ERROR,
                "PADDED HEADERS frame with 0-byte payload",
            )
        var pad_len = Int(payload[0])
        start = 1
        end = n - pad_len
        if end < start:
            raise HttpError.from_h2_error(
                H2ErrorCode.PROTOCOL_ERROR,
                "HEADERS padding exceeds payload length",
            )
    if (flags & H2Flags.PRIORITY) != 0:
        if end - start < 5:
            raise HttpError.from_h2_error(
                H2ErrorCode.FRAME_SIZE_ERROR,
                "PRIORITY HEADERS frame too short for 5-byte priority field",
            )
        # RFC 9113 §6.2: PRIORITY fields are deprecated; skip 5 bytes after check
        start += 5
    return payload.slice(start, end)


def validate_priority_frame(
    stream_id: UInt32, payload: Span[UInt8, _]
) raises HttpError:
    """Validates deprecated `PRIORITY` frame framing (stream != 0, len == 5)."""
    if stream_id == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "PRIORITY frame on stream 0"
        )
    if len(payload) != 5:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR, "PRIORITY frame length must be 5"
        )


def parse_rst_stream_payload(
    stream_id: UInt32, payload: Span[UInt8, _]
) raises HttpError -> H2ErrorCode:
    if stream_id == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "RST_STREAM frame on stream 0"
        )
    if len(payload) != 4:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR, "RST_STREAM frame length must be 4"
        )
    return H2ErrorCode(_read_u32_be(payload, 0))


def parse_settings_frame(
    flags: UInt8,
    stream_id: UInt32,
    payload: Span[UInt8, _],
    mut out_settings: List[H2Setting],
) raises HttpError -> Bool:
    """Parses a `SETTINGS` frame; returns `True` if `ACK`, else populates `out_settings`.
    """
    out_settings.clear()
    if stream_id != 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "SETTINGS frame with non-zero stream_id"
        )
    var n = len(payload)
    if (flags & H2Flags.ACK) != 0:
        if n != 0:
            raise HttpError.from_h2_error(
                H2ErrorCode.FRAME_SIZE_ERROR,
                "SETTINGS ACK frame must have length 0",
            )
        return True
    if n % 6 != 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR,
            "SETTINGS frame length must be a multiple of 6",
        )
    var cnt = n // 6
    for i in range(cnt):
        var off = i * 6
        var id = _read_u16_be(payload, off)
        var val = _read_u32_be(payload, off + 2)
        if id == H2SettingId.ENABLE_PUSH:
            if val != 0 and val != 1:
                raise HttpError.from_h2_error(
                    H2ErrorCode.PROTOCOL_ERROR,
                    "SETTINGS_ENABLE_PUSH must be 0 or 1",
                )
        elif id == H2SettingId.INITIAL_WINDOW_SIZE:
            if val > H2_MAX_WINDOW_SIZE:
                raise HttpError.from_h2_error(
                    H2ErrorCode.FLOW_CONTROL_ERROR,
                    "SETTINGS_INITIAL_WINDOW_SIZE exceeds 2^31 - 1",
                )
        elif id == H2SettingId.MAX_FRAME_SIZE:
            if val < UInt32(H2_DEFAULT_MAX_FRAME_SIZE) or val > UInt32(
                H2_MAX_FRAME_SIZE_CEILING
            ):
                raise HttpError.from_h2_error(
                    H2ErrorCode.PROTOCOL_ERROR,
                    "SETTINGS_MAX_FRAME_SIZE out of range [16384, 16777215]",
                )
        elif id == H2SettingId.ENABLE_CONNECT_PROTOCOL:
            if val != 0 and val != 1:
                raise HttpError.from_h2_error(
                    H2ErrorCode.PROTOCOL_ERROR,
                    "SETTINGS_ENABLE_CONNECT_PROTOCOL must be 0 or 1",
                )
        out_settings.append(H2Setting(id=id, value=val))
    return False


def parse_ping_payload(
    flags: UInt8, stream_id: UInt32, payload: Span[UInt8, _]
) raises HttpError -> Tuple[UInt64, Bool]:
    if stream_id != 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "PING frame with non-zero stream_id"
        )
    if len(payload) != 8:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR, "PING frame length must be 8"
        )
    return (_read_u64_be(payload, 0), (flags & H2Flags.ACK) != 0)


def parse_goaway_payload(
    stream_id: UInt32, var payload: Bytes
) raises HttpError -> H2GoawayPayload:
    if stream_id != 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "GOAWAY frame with non-zero stream_id"
        )
    var n = len(payload)
    if n < 8:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR, "GOAWAY frame length < 8"
        )
    var sp = payload.as_span()
    var last_sid = _read_u32_be(sp, 0) & UInt32(0x7FFF_FFFF)
    var err_code = H2ErrorCode(_read_u32_be(sp, 4))
    var dbg = payload.slice(8, n) if n > 8 else Bytes()
    return H2GoawayPayload(last_sid, err_code, dbg^)


def parse_window_update_payload(
    stream_id: UInt32, payload: Span[UInt8, _]
) raises HttpError -> UInt32:
    _ = stream_id
    if len(payload) != 4:
        raise HttpError.from_h2_error(
            H2ErrorCode.FRAME_SIZE_ERROR, "WINDOW_UPDATE frame length must be 4"
        )
    var inc = _read_u32_be(payload, 0) & UInt32(0x7FFF_FFFF)
    if inc == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR,
            "WINDOW_UPDATE increment must be non-zero",
        )
    return inc


def parse_continuation_payload(
    flags: UInt8, stream_id: UInt32, var payload: Bytes
) raises HttpError -> Bytes:
    _ = flags
    if stream_id == 0:
        raise HttpError.from_h2_error(
            H2ErrorCode.PROTOCOL_ERROR, "CONTINUATION frame on stream 0"
        )
    return payload^


# ===-----------------------------------------------------------------------===#
# Zero-Alloc Frame Encoders into BytesMut
# ===-----------------------------------------------------------------------===#


@inline(.always)
def encode_frame_header(
    mut dst: BytesMut,
    length: Int,
    frame_type: UInt8,
    flags: UInt8,
    stream_id: UInt32,
):
    dst.reserve(H2_FRAME_HEADER_LEN)
    var l = UInt32(length)
    dst.push(UInt8((l >> 16) & 0xFF))
    dst.push(UInt8((l >> 8) & 0xFF))
    dst.push(UInt8(l & 0xFF))
    dst.push(frame_type)
    dst.push(flags)
    var sid = stream_id & UInt32(0x7FFF_FFFF)
    dst.push(UInt8((sid >> 24) & 0xFF))
    dst.push(UInt8((sid >> 16) & 0xFF))
    dst.push(UInt8((sid >> 8) & 0xFF))
    dst.push(UInt8(sid & 0xFF))


def encode_settings_frame(mut dst: BytesMut, settings: Span[H2Setting, _]):
    var payload_len = len(settings) * 6
    dst.reserve(H2_FRAME_HEADER_LEN + payload_len)
    encode_frame_header(
        dst, payload_len, H2FrameType.SETTINGS.code, H2Flags.NONE, UInt32(0)
    )
    for i in range(len(settings)):
        dst.put_u16_be(settings[i].id)
        dst.put_u32_be(settings[i].value)


@inline(.always)
def encode_settings_ack(mut dst: BytesMut):
    encode_frame_header(
        dst, 0, H2FrameType.SETTINGS.code, H2Flags.ACK, UInt32(0)
    )


@inline(.always)
def encode_ping(mut dst: BytesMut, opaque: UInt64, ack: Bool = False):
    dst.reserve(H2_FRAME_HEADER_LEN + 8)
    encode_frame_header(
        dst,
        8,
        H2FrameType.PING.code,
        H2Flags.ACK if ack else H2Flags.NONE,
        UInt32(0),
    )
    dst.put_u32_be(UInt32(opaque >> 32))
    dst.put_u32_be(UInt32(opaque & UInt64(0xFFFF_FFFF)))


@inline(.always)
def encode_window_update(
    mut dst: BytesMut, stream_id: UInt32, increment: UInt32
):
    dst.reserve(H2_FRAME_HEADER_LEN + 4)
    encode_frame_header(
        dst, 4, H2FrameType.WINDOW_UPDATE.code, H2Flags.NONE, stream_id
    )
    dst.put_u32_be(increment & UInt32(0x7FFF_FFFF))


@inline(.always)
def encode_rst_stream(
    mut dst: BytesMut, stream_id: UInt32, error_code: H2ErrorCode
):
    dst.reserve(H2_FRAME_HEADER_LEN + 4)
    encode_frame_header(
        dst, 4, H2FrameType.RST_STREAM.code, H2Flags.NONE, stream_id
    )
    dst.put_u32_be(error_code.code)


def encode_goaway(
    mut dst: BytesMut,
    last_stream_id: UInt32,
    error_code: H2ErrorCode,
    debug_data: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
):
    var payload_len = 8 + len(debug_data)
    dst.reserve(H2_FRAME_HEADER_LEN + payload_len)
    encode_frame_header(
        dst, payload_len, H2FrameType.GOAWAY.code, H2Flags.NONE, UInt32(0)
    )
    dst.put_u32_be(last_stream_id & UInt32(0x7FFF_FFFF))
    dst.put_u32_be(error_code.code)
    if len(debug_data) > 0:
        dst.extend(debug_data)


def encode_headers_and_continuations(
    mut dst: BytesMut,
    stream_id: UInt32,
    header_block: Span[UInt8, _],
    end_stream: Bool,
    max_frame_size: Int = H2_DEFAULT_MAX_FRAME_SIZE,
):
    var mfs = (
        max_frame_size if max_frame_size
        >= H2_DEFAULT_MAX_FRAME_SIZE else H2_DEFAULT_MAX_FRAME_SIZE
    )
    var total = len(header_block)
    var first_len = total if total <= mfs else mfs
    var flags = H2Flags.END_STREAM if end_stream else H2Flags.NONE
    if total <= mfs:
        flags |= H2Flags.END_HEADERS
    dst.reserve(H2_FRAME_HEADER_LEN + first_len)
    encode_frame_header(
        dst, first_len, H2FrameType.HEADERS.code, flags, stream_id
    )
    if first_len > 0:
        dst.extend(header_block.unsafe_subspan(offset=0, length=first_len))

    var off = first_len
    while off < total:
        var rem = total - off
        var chunk_len = rem if rem <= mfs else mfs
        var cflags = (
            H2Flags.END_HEADERS if off + chunk_len == total else H2Flags.NONE
        )
        dst.reserve(H2_FRAME_HEADER_LEN + chunk_len)
        encode_frame_header(
            dst, chunk_len, H2FrameType.CONTINUATION.code, cflags, stream_id
        )
        dst.extend(header_block.unsafe_subspan(offset=off, length=chunk_len))
        off += chunk_len


@inline(.always)
def encode_data_frame_header(
    mut dst: BytesMut,
    stream_id: UInt32,
    payload_len: Int,
    end_stream: Bool,
):
    encode_frame_header(
        dst,
        payload_len,
        H2FrameType.DATA.code,
        H2Flags.END_STREAM if end_stream else H2Flags.NONE,
        stream_id,
    )
