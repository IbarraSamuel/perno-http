"""Sans-I/O RFC 9113 HTTP/2 connection & stream state machine (`perno_http.spi.h2_codec`).

Implements:
  - Client & server roles with `SETTINGS_ENABLE_PUSH=0` enforcement
  - Deprecated `PRIORITY` frame validation/ignore
  - Connection & per-stream send/recv flow control + auto `WINDOW_UPDATE`
  - Pseudo-header, connection-header, trailer, `CONNECT` (RFC 9113 §8.5), and
    `Content-Length` sum validation
  - Two-phase graceful `GOAWAY` state tracking
  - CVE-2024-27316 (`CONTINUATION` frame count & header-block byte caps)
  - CVE-2023-44487 (`RST_STREAM`, `PING`, `SETTINGS`, zero-len `DATA` flood guards)
"""

from std.collections import Array, List, Span

from perno.bytes import Bytes, BytesMut
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.spi.h2_frame import (
    H2_DEFAULT_INITIAL_WINDOW_SIZE,
    H2_DEFAULT_MAX_FRAME_SIZE,
    H2_FRAME_HEADER_LEN,
    H2_MAX_FRAME_SIZE_CEILING,
    H2_MAX_WINDOW_SIZE,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2GoawayPayload,
    H2Setting,
    H2SettingId,
    encode_goaway,
    encode_ping,
    encode_rst_stream,
    encode_settings_ack,
    encode_settings_frame,
    encode_window_update,
    parse_continuation_payload,
    parse_data_payload,
    parse_goaway_payload,
    parse_headers_payload,
    parse_ping_payload,
    parse_rst_stream_payload,
    parse_settings_frame,
    parse_window_update_payload,
    validate_priority_frame,
)
from perno_http.spi.hpack import (
    HpackDecoder,
    HpackDynamicTable,
    HpackEncoder,
    HpackPseudoHeaders,
)
from perno_http.spi.simd_scan import (
    H2_CLIENT_PREFACE,
    PrefaceMatch,
    ascii_eq_ignore_case_simd,
    is_h2_preface_prefix,
)
from perno_http.status import StatusCode


# ===-----------------------------------------------------------------------===#
# Role, Config, Stream State & Events
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct H2Role(Equatable, TrivialRegisterPassable, Writable):
    var code: UInt8

    comptime SERVER = Self(0)
    comptime CLIENT = Self(1)

    def write_to(self, mut writer: Some[Writer]):
        writer.write("SERVER" if self.code == 0 else "CLIENT")


@fieldwise_init
struct H2Config(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    """RFC 9113 HTTP/2 connection limits and DoS/CVE hardening configuration."""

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
    var auto_window_update_on_recv: Bool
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
        self.auto_window_update_on_recv = True
        self.enable_connect_protocol = False


@fieldwise_init
struct H2StreamState(Equatable, TrivialRegisterPassable, Writable):
    var code: UInt8

    comptime IDLE = Self(0)
    comptime OPEN = Self(1)
    comptime HALF_CLOSED_LOCAL = Self(2)
    comptime HALF_CLOSED_REMOTE = Self(3)
    comptime CLOSED = Self(4)

    def write_to(self, mut writer: Some[Writer]):
        match self.code:
            case 0:
                writer.write("IDLE")
            case 1:
                writer.write("OPEN")
            case 2:
                writer.write("HALF_CLOSED_LOCAL")
            case 3:
                writer.write("HALF_CLOSED_REMOTE")
            case _:
                writer.write("CLOSED")


@fieldwise_init
struct _H2StreamEntry(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var stream_id: UInt32
    var state: H2StreamState
    var send_window: Int64
    var recv_window: Int64
    var recv_consumed_unacked: UInt32
    var has_expected_cl: Bool
    var expected_cl: Int64
    var received_data_bytes: Int64
    var headers_received: Bool
    var is_head: Bool
    var is_connect: Bool

    def __init__(out self):
        self.stream_id = 0
        self.state = H2StreamState.IDLE
        self.send_window = Int64(H2_DEFAULT_INITIAL_WINDOW_SIZE)
        self.recv_window = Int64(H2_DEFAULT_INITIAL_WINDOW_SIZE)
        self.recv_consumed_unacked = 0
        self.has_expected_cl = False
        self.expected_cl = 0
        self.received_data_bytes = 0
        self.headers_received = False
        self.is_head = False
        self.is_connect = False


@fieldwise_init
struct H2StepEventKind(Equatable, TrivialRegisterPassable, Writable):
    var code: UInt8

    comptime NONE = Self(0)
    comptime SETTINGS_RECEIVED = Self(1)
    comptime SETTINGS_ACK = Self(2)
    comptime HEADERS = Self(3)
    comptime DATA = Self(4)
    comptime RST_STREAM = Self(5)
    comptime PING_ACK = Self(6)
    comptime GOAWAY_RECEIVED = Self(7)
    comptime STREAM_ERROR = Self(8)
    comptime CONNECTION_ERROR = Self(9)

    def write_to(self, mut writer: Some[Writer]):
        match self.code:
            case 0:
                writer.write("NONE")
            case 1:
                writer.write("SETTINGS_RECEIVED")
            case 2:
                writer.write("SETTINGS_ACK")
            case 3:
                writer.write("HEADERS")
            case 4:
                writer.write("DATA")
            case 5:
                writer.write("RST_STREAM")
            case 6:
                writer.write("PING_ACK")
            case 7:
                writer.write("GOAWAY_RECEIVED")
            case 8:
                writer.write("STREAM_ERROR")
            case _:
                writer.write("CONNECTION_ERROR")


struct H2StepEvent(Defaultable, Deinitable, Movable):
    """Single Sans-I/O event produced by `H2Codec.step(...)`."""

    var kind: H2StepEventKind
    var stream_id: UInt32
    var end_stream: Bool
    var is_trailers: Bool
    var is_connect: Bool
    var is_extended_connect: Bool
    var is_informational: Bool
    var error_code: H2ErrorCode
    var ping_opaque: UInt64
    var goaway_last_stream_id: UInt32
    var data: Bytes

    def __init__(out self):
        self.kind = H2StepEventKind.NONE
        self.stream_id = 0
        self.end_stream = False
        self.is_trailers = False
        self.is_connect = False
        self.is_extended_connect = False
        self.is_informational = False
        self.error_code = H2ErrorCode.NO_ERROR
        self.ping_opaque = 0
        self.goaway_last_stream_id = 0
        self.data = Bytes()

    def clear(mut self):
        self.kind = H2StepEventKind.NONE
        self.stream_id = 0
        self.end_stream = False
        self.is_trailers = False
        self.is_connect = False
        self.is_extended_connect = False
        self.is_informational = False
        self.error_code = H2ErrorCode.NO_ERROR
        self.ping_opaque = 0
        self.goaway_last_stream_id = 0
        self.data = Bytes()


# ===-----------------------------------------------------------------------===#
# Validation Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_digit(b: UInt8) -> Bool:
    return b >= UInt8(ord("0")) and b <= UInt8(ord("9"))


@inline(.always)
def _is_tchar(b: UInt8) -> Bool:
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return True
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return True
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return True
    return (
        b == UInt8(ord("!"))
        or b == UInt8(ord("#"))
        or b == UInt8(ord("$"))
        or b == UInt8(ord("%"))
        or b == UInt8(ord("&"))
        or b == UInt8(ord("'"))
        or b == UInt8(ord("*"))
        or b == UInt8(ord("+"))
        or b == UInt8(ord("-"))
        or b == UInt8(ord("."))
        or b == UInt8(ord("^"))
        or b == UInt8(ord("_"))
        or b == UInt8(ord("`"))
        or b == UInt8(ord("|"))
        or b == UInt8(ord("~"))
    )


def _parse_h2_cl(headers: HeaderMap) raises HttpError -> Optional[Int64]:
    var found = False
    var val: Int64 = 0
    for i in range(len(headers)):
        ref e = headers[i]
        if e.id == HeaderId.CONTENT_LENGTH:
            var sp = e.value_span()
            if len(sp) == 0:
                raise HttpError.from_h2_error(
                    H2ErrorCode.PROTOCOL_ERROR, "empty H2 Content-Length"
                )
            var cur: Int64 = 0
            for k in range(len(sp)):
                var b = sp[k]
                if not _is_digit(b):
                    raise HttpError.from_h2_error(
                        H2ErrorCode.PROTOCOL_ERROR,
                        "non-digit H2 Content-Length",
                    )
                var d = Int64(b - UInt8(ord("0")))
                if cur > (Int64.max - d) // Int64(10):
                    raise HttpError.from_h2_error(
                        H2ErrorCode.PROTOCOL_ERROR, "H2 Content-Length overflow"
                    )
                cur = cur * Int64(10) + d
            if found and cur != val:
                raise HttpError.from_h2_error(
                    H2ErrorCode.PROTOCOL_ERROR,
                    "conflicting H2 Content-Length headers",
                )
            found = True
            val = cur
    if found:
        return Optional(val)
    return None


def _is_forbidden_h2_trailer_id(id: HeaderId) -> Bool:
    return (
        id == HeaderId.TRANSFER_ENCODING
        or id == HeaderId.CONTENT_LENGTH
        or id == HeaderId.HOST
        or id == HeaderId.TRAILER
        or id == HeaderId.AUTHORIZATION
        or id == HeaderId.TE
    )


# ===-----------------------------------------------------------------------===#
# O(1) Zero-Alloc Stream Index Map (Backward-Shift Open Addressing)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _h2_stream_hash(stream_id: UInt32, mask: Int) -> Int:
    var k = stream_id >> UInt32(1)
    var mixed = k ^ ((stream_id >> UInt32(9)) * UInt32(0x9E37_79B1))
    return Int(mixed) & mask


struct H2StreamIndexMap(Deinitable, Movable):
    """Zero-tombstone O(1) `stream_id -> dense_idx` map with zero steady-state allocs.

    Initializes to 256 buckets (`<= 128` concurrent streams with zero rehashes)
    and uses Knuth Algorithm R backward-shift deletion so tombstones never
    accumulate across millions of sequential streams on long-lived connections.
    """

    var _keys: List[UInt32]
    var _vals: List[Int32]
    var _len: Int

    def __init__(out self, initial_buckets: Int = 256):
        var cap = 16
        while cap < initial_buckets:
            cap <<= 1
        self._keys = List[UInt32](capacity=cap)
        self._vals = List[Int32](capacity=cap)
        self._keys.resize(cap, UInt32(0))
        self._vals.resize(cap, Int32(-1))
        self._len = 0

    def _grow(mut self):
        var new_cap = len(self._keys) << 1
        var new_keys = List[UInt32](capacity=new_cap)
        var new_vals = List[Int32](capacity=new_cap)
        new_keys.resize(new_cap, UInt32(0))
        new_vals.resize(new_cap, Int32(-1))
        var mask = new_cap - 1
        for i in range(len(self._keys)):
            var k = self._keys[i]
            if k != 0:
                var slot = _h2_stream_hash(k, mask)
                while new_keys[slot] != 0:
                    slot = (slot + 1) & mask
                new_keys[slot] = k
                new_vals[slot] = self._vals[i]
        self._keys = new_keys^
        self._vals = new_vals^

    @inline(.always)
    def get(self, stream_id: UInt32) -> Int:
        if stream_id == 0 or self._len == 0:
            return -1
        var mask = len(self._keys) - 1
        var slot = _h2_stream_hash(stream_id, mask)
        while True:
            var k = self._keys[slot]
            if k == stream_id:
                return Int(self._vals[slot])
            if k == 0:
                return -1
            slot = (slot + 1) & mask

    @inline(.always)
    def put(mut self, stream_id: UInt32, idx: Int):
        if (self._len + 1) * 2 > len(self._keys):
            self._grow()
        var mask = len(self._keys) - 1
        var slot = _h2_stream_hash(stream_id, mask)
        while True:
            var k = self._keys[slot]
            if k == 0:
                self._keys[slot] = stream_id
                self._vals[slot] = Int32(idx)
                self._len += 1
                return
            if k == stream_id:
                self._vals[slot] = Int32(idx)
                return
            slot = (slot + 1) & mask

    @inline(.always)
    def update(mut self, stream_id: UInt32, new_idx: Int):
        var mask = len(self._keys) - 1
        var slot = _h2_stream_hash(stream_id, mask)
        while True:
            var k = self._keys[slot]
            if k == stream_id:
                self._vals[slot] = Int32(new_idx)
                return
            if k == 0:
                return
            slot = (slot + 1) & mask

    def remove(mut self, stream_id: UInt32):
        if stream_id == 0 or self._len == 0:
            return
        var mask = len(self._keys) - 1
        var slot = _h2_stream_hash(stream_id, mask)
        while True:
            var k = self._keys[slot]
            if k == stream_id:
                break
            if k == 0:
                return
            slot = (slot + 1) & mask

        self._len -= 1
        var hole = slot
        var cur = (hole + 1) & mask
        while self._keys[cur] != 0:
            var ideal = _h2_stream_hash(self._keys[cur], mask)
            if ((cur - ideal) & mask) >= ((cur - hole) & mask):
                self._keys[hole] = self._keys[cur]
                self._vals[hole] = self._vals[cur]
                hole = cur
            cur = (cur + 1) & mask
        self._keys[hole] = 0
        self._vals[hole] = Int32(-1)

    def clear(mut self):
        if self._len == 0:
            return
        for i in range(len(self._keys)):
            self._keys[i] = 0
            self._vals[i] = Int32(-1)
        self._len = 0


# ===-----------------------------------------------------------------------===#
# H2Codec (Sans-I/O HTTP/2 Connection State Machine)
# ===-----------------------------------------------------------------------===#

comptime _CONN_WAIT_PREFACE: UInt8 = 0
comptime _CONN_WAIT_INITIAL_SETTINGS: UInt8 = 1
comptime _CONN_OPEN: UInt8 = 2
comptime _CONN_CLOSED: UInt8 = 3

comptime _MIN_RECENT_RESET_CAP: Int = 256
comptime _MAX_RECENT_RESET_CAP: Int = 4096
comptime _HEADER_BLOCK_BASELINE_CAP: Int = 4096
comptime _HEADER_BLOCK_MAX_RETAINED_CAP: Int = 16384


struct H2Codec(Deinitable, Movable):
    """Sans-I/O HTTP/2 connection & stream state machine (`SERVER` or `CLIENT`).
    """

    var role: H2Role
    var config: H2Config
    var _conn_state: UInt8

    var hpack_decoder: HpackDecoder
    var hpack_encoder: HpackEncoder

    # Peer & local settings
    var peer_max_frame_size: Int
    var peer_initial_window_size: Int64
    var peer_max_concurrent_streams: UInt32
    var peer_max_header_list_size: UInt32
    var peer_enable_connect_protocol: Bool
    var peer_settings_received: Bool

    # Connection-level flow control
    var conn_send_window: Int64
    var conn_recv_window: Int64
    var conn_recv_consumed_unacked: UInt32

    # Stream tracking (dense list + O(1) backward-shift index)
    var _streams: List[_H2StreamEntry]
    var _stream_index: H2StreamIndexMap
    var last_peer_stream_id: UInt32
    var next_local_stream_id: UInt32
    var _recent_resets: List[UInt32]
    var _recent_reset_pos: Int

    # Header block / CONTINUATION assembly (CVE-2024-27316)
    var _in_header_block: Bool
    var _header_stream_id: UInt32
    var _header_end_stream: Bool
    var _header_ignore_reset: Bool
    var _continuation_count: Int
    var _header_block_buf: BytesMut

    # Sliding-window flood counters (CVE-2023-44487)
    var _flood_window_start_ns: UInt64
    var _rst_count: Int
    var _ping_count: Int
    var _settings_count: Int
    var _empty_data_count: Int

    # Two-phase GOAWAY shutdown state
    var shutdown_phase: UInt8
    var shutdown_ping_opaque: UInt64
    var shutdown_started_ns: UInt64
    var sent_goaway_last_id: UInt32
    var peer_goaway_received: Bool
    var peer_goaway_last_id: UInt32

    # Reusable temporary list for SETTINGS parsing
    var _tmp_settings: List[H2Setting]

    def __init__(
        out self,
        role: H2Role = H2Role.SERVER,
        config: H2Config = H2Config(),
    ):
        self.role = role
        self.config = config
        self._conn_state = (
            _CONN_WAIT_PREFACE if role
            == H2Role.SERVER else _CONN_WAIT_INITIAL_SETTINGS
        )
        self.hpack_decoder = HpackDecoder(
            max_table_size=Int(config.header_table_size),
            max_header_list_size=Int(config.max_header_list_size),
        )
        self.hpack_encoder = HpackEncoder(
            max_table_size=Int(config.header_table_size),
            use_huffman=True,
            use_dynamic_table=True,
        )
        self.peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE
        self.peer_initial_window_size = Int64(H2_DEFAULT_INITIAL_WINDOW_SIZE)
        self.peer_max_concurrent_streams = 100
        self.peer_max_header_list_size = UInt32(0x7FFF_FFFF)
        self.peer_enable_connect_protocol = False
        self.peer_settings_received = False

        self.conn_send_window = Int64(H2_DEFAULT_INITIAL_WINDOW_SIZE)
        self.conn_recv_window = Int64(config.connection_window_size)
        self.conn_recv_consumed_unacked = 0

        self._streams = List[_H2StreamEntry](capacity=32)
        self._stream_index = H2StreamIndexMap(initial_buckets=256)
        self.last_peer_stream_id = 0
        self.next_local_stream_id = 1 if role == H2Role.CLIENT else 2
        var reset_cap = Int(config.max_concurrent_streams) * 2
        if reset_cap < _MIN_RECENT_RESET_CAP:
            reset_cap = _MIN_RECENT_RESET_CAP
        if reset_cap > _MAX_RECENT_RESET_CAP:
            reset_cap = _MAX_RECENT_RESET_CAP
        self._recent_resets = List[UInt32](capacity=reset_cap)
        self._recent_resets.resize(reset_cap, UInt32(0))
        self._recent_reset_pos = 0

        self._in_header_block = False
        self._header_stream_id = 0
        self._header_end_stream = False
        self._header_ignore_reset = False
        self._continuation_count = 0
        self._header_block_buf = BytesMut(capacity=_HEADER_BLOCK_BASELINE_CAP)

        self._flood_window_start_ns = 0
        self._rst_count = 0
        self._ping_count = 0
        self._settings_count = 0
        self._empty_data_count = 0

        self.shutdown_phase = 0
        self.shutdown_ping_opaque = UInt64(0x5045_524E_4F5F_474F)
        self.shutdown_started_ns = 0
        self.sent_goaway_last_id = 0x7FFF_FFFF
        self.peer_goaway_received = False
        self.peer_goaway_last_id = 0x7FFF_FFFF

        self._tmp_settings = List[H2Setting](capacity=8)

    @inline(.always)
    def active_stream_count(self) -> Int:
        return len(self._streams)

    @inline(.always)
    def is_connection_closed(self) -> Bool:
        return self._conn_state == _CONN_CLOSED

    @inline(.always)
    def is_preface_verified(self) -> Bool:
        return self._conn_state != _CONN_WAIT_PREFACE

    def _is_idle_stream(self, stream_id: UInt32) -> Bool:
        if stream_id == 0:
            return False
        if (stream_id & UInt32(1)) == UInt32(1):
            if self.role == H2Role.SERVER:
                return stream_id > self.last_peer_stream_id
            return stream_id >= self.next_local_stream_id
        if self.role == H2Role.SERVER:
            return stream_id >= self.next_local_stream_id
        return stream_id > self.last_peer_stream_id

    @inline(.always)
    def _find_stream_idx(self, stream_id: UInt32) -> Int:
        return self._stream_index.get(stream_id)

    @inline(.always)
    def _append_stream(mut self, entry: _H2StreamEntry):
        var idx = len(self._streams)
        self._streams.append(entry)
        self._stream_index.put(entry.stream_id, idx)

    def get_stream_state(self, stream_id: UInt32) -> H2StreamState:
        var idx = self._find_stream_idx(stream_id)
        if idx < 0:
            return (
                H2StreamState.CLOSED if stream_id
                <= self.last_peer_stream_id else H2StreamState.IDLE
            )
        return self._streams[idx].state

    def get_stream_send_window(self, stream_id: UInt32) -> Optional[Int64]:
        var idx = self._find_stream_idx(stream_id)
        if idx < 0:
            return None
        return Optional(self._streams[idx].send_window)

    def _record_local_reset(mut self, stream_id: UInt32):
        var cap = len(self._recent_resets)
        if cap == 0:
            return
        self._recent_resets[self._recent_reset_pos] = stream_id
        self._recent_reset_pos += 1
        if self._recent_reset_pos >= cap:
            self._recent_reset_pos = 0

    def _was_recently_reset(self, stream_id: UInt32) -> Bool:
        if stream_id == 0:
            return False
        for i in range(len(self._recent_resets)):
            if self._recent_resets[i] == stream_id:
                return True
        return False

    def _reset_header_block_buf(mut self):
        self._header_block_buf.clear()
        if (
            self._header_block_buf.reclaim_if_unique()
            and self._header_block_buf.capacity()
            > _HEADER_BLOCK_MAX_RETAINED_CAP
        ):
            self._header_block_buf = BytesMut(
                capacity=_HEADER_BLOCK_BASELINE_CAP
            )

    def shrink_header_block_if_oversized(mut self) -> Bool:
        """Shrinks `_header_block_buf` back to baseline when idle and above high-water mark.
        """
        if self._in_header_block or len(self._header_block_buf) > 0:
            return False
        if (
            self._header_block_buf.reclaim_if_unique()
            and self._header_block_buf.capacity()
            > _HEADER_BLOCK_MAX_RETAINED_CAP
        ):
            self._header_block_buf = BytesMut(
                capacity=_HEADER_BLOCK_BASELINE_CAP
            )
            return True
        return False

    def _remove_stream_at(mut self, idx: Int):
        var removed_sid = self._streams[idx].stream_id
        var last = len(self._streams) - 1
        if idx != last:
            var moved = self._streams[last]
            self._streams[idx] = moved
            self._stream_index.update(moved.stream_id, idx)
        _ = self._streams.pop()
        self._stream_index.remove(removed_sid)

    def encode_local_initial_settings(
        self, mut dst: BytesMut, include_client_preface: Bool = False
    ):
        """Encodes local `SETTINGS` (with `ENABLE_PUSH=0`) and optional client preface.
        """
        if include_client_preface or self.role == H2Role.CLIENT:
            dst.extend(H2_CLIENT_PREFACE)
        if self.config.enable_connect_protocol:
            var settings_ext: Array[H2Setting, 7] = [
                H2Setting(
                    H2SettingId.HEADER_TABLE_SIZE, self.config.header_table_size
                ),
                H2Setting(H2SettingId.ENABLE_PUSH, UInt32(0)),
                H2Setting(
                    H2SettingId.MAX_CONCURRENT_STREAMS,
                    self.config.max_concurrent_streams,
                ),
                H2Setting(
                    H2SettingId.INITIAL_WINDOW_SIZE,
                    self.config.initial_window_size,
                ),
                H2Setting(
                    H2SettingId.MAX_FRAME_SIZE, self.config.max_frame_size
                ),
                H2Setting(
                    H2SettingId.MAX_HEADER_LIST_SIZE,
                    self.config.max_header_list_size,
                ),
                H2Setting(
                    H2SettingId.ENABLE_CONNECT_PROTOCOL,
                    UInt32(1),
                ),
            ]
            encode_settings_frame(dst, Span(settings_ext))
        else:
            var settings: Array[H2Setting, 6] = [
                H2Setting(
                    H2SettingId.HEADER_TABLE_SIZE, self.config.header_table_size
                ),
                H2Setting(H2SettingId.ENABLE_PUSH, UInt32(0)),
                H2Setting(
                    H2SettingId.MAX_CONCURRENT_STREAMS,
                    self.config.max_concurrent_streams,
                ),
                H2Setting(
                    H2SettingId.INITIAL_WINDOW_SIZE,
                    self.config.initial_window_size,
                ),
                H2Setting(
                    H2SettingId.MAX_FRAME_SIZE, self.config.max_frame_size
                ),
                H2Setting(
                    H2SettingId.MAX_HEADER_LIST_SIZE,
                    self.config.max_header_list_size,
                ),
            ]
            encode_settings_frame(dst, Span(settings))
        if self.config.connection_window_size > UInt32(
            H2_DEFAULT_INITIAL_WINDOW_SIZE
        ):
            var inc = self.config.connection_window_size - UInt32(
                H2_DEFAULT_INITIAL_WINDOW_SIZE
            )
            encode_window_update(dst, UInt32(0), inc)

    # ===-------------------------------------------------------------------===#
    # Local Send State Transitions (Used by Server/Client Drivers)
    # ===-------------------------------------------------------------------===#

    def open_client_stream(
        mut self,
        end_stream: Bool,
        is_head: Bool = False,
        is_connect: Bool = False,
    ) raises HttpError -> UInt32:
        if self.role != H2Role.CLIENT:
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "open_client_stream called on SERVER codec",
            )
        if self.peer_goaway_received:
            raise HttpError.simple(
                HttpErrorCode.REFUSED_STREAM,
                "cannot open new H2 stream after peer GOAWAY",
            )
        if self.next_local_stream_id > UInt32(0x7FFF_FFFF):
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR,
                "HTTP/2 client stream ID space exhausted (0x7FFFFFFF)",
            )
        var sid = self.next_local_stream_id
        self.next_local_stream_id += 2
        var entry = _H2StreamEntry()
        entry.stream_id = sid
        entry.state = (
            H2StreamState.HALF_CLOSED_LOCAL if end_stream else H2StreamState.OPEN
        )
        entry.send_window = self.peer_initial_window_size
        entry.recv_window = Int64(self.config.initial_window_size)
        entry.is_head = is_head
        entry.is_connect = is_connect
        self._append_stream(entry)
        return sid

    def mark_local_end_stream(mut self, stream_id: UInt32):
        var idx = self._find_stream_idx(stream_id)
        if idx < 0:
            return
        if self._streams[idx].state == H2StreamState.OPEN:
            self._streams[idx].state = H2StreamState.HALF_CLOSED_LOCAL
        elif self._streams[idx].state == H2StreamState.HALF_CLOSED_REMOTE:
            self._remove_stream_at(idx)

    def mark_local_rst_stream(
        mut self,
        stream_id: UInt32,
        error_code: H2ErrorCode,
        mut out_ctrl: BytesMut,
    ):
        encode_rst_stream(out_ctrl, stream_id, error_code)
        self._record_local_reset(stream_id)
        var idx = self._find_stream_idx(stream_id)
        if idx >= 0:
            self._remove_stream_at(idx)

    def consume_send_window(
        mut self, stream_id: UInt32, bytes_len: Int
    ) -> Bool:
        """Attempts to reserve `bytes_len` from connection & stream send windows.
        """
        var idx = self._find_stream_idx(stream_id)
        if idx < 0:
            return False
        var need = Int64(bytes_len)
        if (
            self.conn_send_window < need
            or self._streams[idx].send_window < need
        ):
            return False
        self.conn_send_window -= need
        self._streams[idx].send_window -= need
        return True

    def release_recv_window(
        mut self,
        stream_id: UInt32,
        consumed: Int,
        mut out_ctrl: BytesMut,
    ):
        """Manually returns `consumed` bytes to connection & stream recv windows.
        """
        if consumed <= 0:
            return
        var inc = UInt32(consumed)
        self.conn_recv_consumed_unacked += inc
        var conn_thresh = self.config.connection_window_size // UInt32(2)
        if conn_thresh == 0:
            conn_thresh = 1
        if self.conn_recv_consumed_unacked >= conn_thresh:
            encode_window_update(
                out_ctrl, UInt32(0), self.conn_recv_consumed_unacked
            )
            self.conn_recv_window += Int64(self.conn_recv_consumed_unacked)
            self.conn_recv_consumed_unacked = 0

        var idx = self._find_stream_idx(stream_id)
        if idx >= 0 and (
            self._streams[idx].state == H2StreamState.OPEN
            or self._streams[idx].state == H2StreamState.HALF_CLOSED_LOCAL
        ):
            self._streams[idx].recv_consumed_unacked += inc
            var s_thresh = self.config.initial_window_size // UInt32(2)
            if s_thresh == 0:
                s_thresh = 1
            if self._streams[idx].recv_consumed_unacked >= s_thresh:
                var s_inc = self._streams[idx].recv_consumed_unacked
                encode_window_update(out_ctrl, stream_id, s_inc)
                self._streams[idx].recv_window += Int64(s_inc)
                self._streams[idx].recv_consumed_unacked = 0

    # ===-------------------------------------------------------------------===#
    # Two-Phase Graceful GOAWAY
    # ===-------------------------------------------------------------------===#

    def initiate_graceful_shutdown(
        mut self,
        now_ns: UInt64,
        mut out_ctrl: BytesMut,
        ping_opaque: UInt64 = UInt64(0x5045_524E_4F5F_474F),
    ):
        """Phase 1: sends `GOAWAY(0x7FFFFFFF, NO_ERROR)` + `PING(opaque)`."""
        if self.shutdown_phase != 0 or self._conn_state == _CONN_CLOSED:
            return
        self.shutdown_phase = 1
        self.shutdown_ping_opaque = ping_opaque
        self.shutdown_started_ns = now_ns
        encode_goaway(out_ctrl, UInt32(0x7FFF_FFFF), H2ErrorCode.NO_ERROR)
        encode_ping(out_ctrl, ping_opaque, ack=False)

    def complete_graceful_shutdown(mut self, mut out_ctrl: BytesMut):
        """Phase 2: locks `last_stream_id` and emits final `GOAWAY(NO_ERROR)`.
        """
        if self.shutdown_phase >= 2 or self._conn_state == _CONN_CLOSED:
            return
        self.shutdown_phase = 2
        self.sent_goaway_last_id = self.last_peer_stream_id
        encode_goaway(out_ctrl, self.sent_goaway_last_id, H2ErrorCode.NO_ERROR)

    def check_shutdown_timer(mut self, now_ns: UInt64, mut out_ctrl: BytesMut):
        if self.shutdown_phase == 1:
            if (
                now_ns >= self.shutdown_started_ns
                and (now_ns - self.shutdown_started_ns)
                >= self.config.goaway_grace_ns
            ):
                self.complete_graceful_shutdown(out_ctrl)

    # ===-------------------------------------------------------------------===#
    # Internal Flood & Connection-Error Emitters
    # ===-------------------------------------------------------------------===#

    def _rotate_flood_window(mut self, now_ns: UInt64):
        if self._flood_window_start_ns == 0:
            self._flood_window_start_ns = now_ns
            return
        if (
            now_ns >= self._flood_window_start_ns
            and (now_ns - self._flood_window_start_ns)
            >= self.config.flood_window_ns
        ):
            self._flood_window_start_ns = now_ns
            self._rst_count = 0
            self._ping_count = 0
            self._settings_count = 0
            self._empty_data_count = 0

    def _emit_conn_error(
        mut self,
        code: H2ErrorCode,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        if self._conn_state != _CONN_CLOSED:
            self._conn_state = _CONN_CLOSED
            encode_goaway(out_ctrl, self.last_peer_stream_id, code)
        out_event.kind = H2StepEventKind.CONNECTION_ERROR
        out_event.error_code = code
        return True

    def _emit_stream_error(
        mut self,
        stream_id: UInt32,
        code: H2ErrorCode,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        encode_rst_stream(out_ctrl, stream_id, code)
        self._record_local_reset(stream_id)
        var idx = self._find_stream_idx(stream_id)
        if idx >= 0:
            self._remove_stream_at(idx)
        out_event.kind = H2StepEventKind.STREAM_ERROR
        out_event.stream_id = stream_id
        out_event.error_code = code
        return True

    # ===-------------------------------------------------------------------===#
    # Decoded Header Block Semantic Validation (RFC 9113 §8.2-8.5)
    # ===-------------------------------------------------------------------===#

    def _validate_and_apply_headers(
        mut self,
        stream_id: UInt32,
        end_stream: Bool,
        is_trailers: Bool,
        is_new_stream: Bool,
        ref pseudo: HpackPseudoHeaders,
        ref headers: HeaderMap,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        if is_trailers:
            if pseudo.has_any():
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            if not end_stream:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            for i in range(len(headers)):
                if _is_forbidden_h2_trailer_id(headers[i].id):
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
            var idx = self._find_stream_idx(stream_id)
            if idx >= 0:
                if (
                    self._streams[idx].has_expected_cl
                    and self._streams[idx].received_data_bytes
                    != self._streams[idx].expected_cl
                ):
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
                if self._streams[idx].state == H2StreamState.OPEN:
                    self._streams[idx].state = H2StreamState.HALF_CLOSED_REMOTE
                elif (
                    self._streams[idx].state == H2StreamState.HALF_CLOSED_LOCAL
                ):
                    self._remove_stream_at(idx)
            out_event.kind = H2StepEventKind.HEADERS
            out_event.stream_id = stream_id
            out_event.end_stream = True
            out_event.is_trailers = True
            return True

        var is_connect = False
        var is_extended_connect = False
        var is_informational = False

        if self.role == H2Role.SERVER:
            # Server expects Request pseudo-headers
            if Bool(pseudo.status):
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            guard case .some(ref m_bytes) = pseudo.method else:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            var m_sp = m_bytes.as_span()
            if len(m_sp) == 0:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            for k in range(len(m_sp)):
                if not _is_tchar(m_sp[k]):
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
            is_connect = (
                len(m_sp) == 7
                and m_sp[0] == UInt8(ord("C"))
                and m_sp[1] == UInt8(ord("O"))
                and m_sp[2] == UInt8(ord("N"))
                and m_sp[3] == UInt8(ord("N"))
                and m_sp[4] == UInt8(ord("E"))
                and m_sp[5] == UInt8(ord("C"))
                and m_sp[6] == UInt8(ord("T"))
            )
            if is_connect:
                if case .some(ref proto_b) = pseudo.protocol:
                    # RFC 8441 Extended CONNECT: requires SETTINGS_ENABLE_CONNECT_PROTOCOL=1,
                    # valid 1*tchar :protocol, plus non-empty :scheme, :path, and :authority.
                    if not self.config.enable_connect_protocol:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    var pr_sp = proto_b.as_span()
                    if len(pr_sp) == 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    for k in range(len(pr_sp)):
                        if not _is_tchar(pr_sp[k]):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                    guard case .some(ref sch_b) = pseudo.scheme else:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    if len(sch_b) == 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    guard case .some(ref path_b) = pseudo.path else:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    var p_sp = path_b.as_span()
                    if len(p_sp) == 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    if ascii_eq_ignore_case_simd(
                        sch_b.as_span(), StringSpan("http").as_bytes()
                    ) or ascii_eq_ignore_case_simd(
                        sch_b.as_span(), StringSpan("https").as_bytes()
                    ):
                        if p_sp[0] != UInt8(ord("/")):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                    guard case .some(ref auth_b) = pseudo.authority else:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    var a_sp = auth_b.as_span()
                    if len(a_sp) == 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    for k in range(len(a_sp)):
                        var ab = a_sp[k]
                        if (
                            ab == UInt8(ord("@"))
                            or ab <= 0x20
                            or ab >= 0x7F
                            or ab == UInt8(ord("/"))
                            or ab == UInt8(ord("?"))
                            or ab == UInt8(ord("#"))
                        ):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                    var host_count = 0
                    var host_idx = -1
                    for hi in range(len(headers)):
                        if headers[hi].id == HeaderId.HOST:
                            host_count += 1
                            host_idx = hi
                            if host_count > 1:
                                return self._emit_stream_error(
                                    stream_id,
                                    H2ErrorCode.PROTOCOL_ERROR,
                                    out_event,
                                    out_ctrl,
                                )
                    if host_idx >= 0:
                        var h_sp = headers[host_idx].value.as_span()
                        if not ascii_eq_ignore_case_simd(a_sp, h_sp):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                    is_extended_connect = True
                else:
                    # RFC 9113 §8.5: Classic CONNECT requires :authority and forbids :scheme/:path
                    if Bool(pseudo.scheme) or Bool(pseudo.path):
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    guard case .some(ref auth_b) = pseudo.authority else:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    if len(auth_b) == 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
            else:
                if Bool(pseudo.protocol):
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
                guard case .some(ref sch_b) = pseudo.scheme else:
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
                if len(sch_b) == 0:
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
                guard case .some(ref path_b) = pseudo.path else:
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
                var p_sp = path_b.as_span()
                if len(p_sp) == 0:
                    return self._emit_stream_error(
                        stream_id,
                        H2ErrorCode.PROTOCOL_ERROR,
                        out_event,
                        out_ctrl,
                    )
                # RFC 9113 §8.3.1: For http/https non-CONNECT, :path MUST start
                # with '/' or be '*' exclusively for OPTIONS.
                if ascii_eq_ignore_case_simd(
                    sch_b.as_span(), StringSpan("http").as_bytes()
                ) or ascii_eq_ignore_case_simd(
                    sch_b.as_span(), StringSpan("https").as_bytes()
                ):
                    if p_sp[0] != UInt8(ord("/")):
                        var is_options_star = (
                            len(p_sp) == 1
                            and p_sp[0] == UInt8(ord("*"))
                            and len(m_sp) == 7
                            and m_sp[0] == UInt8(ord("O"))
                            and m_sp[1] == UInt8(ord("P"))
                            and m_sp[2] == UInt8(ord("T"))
                            and m_sp[3] == UInt8(ord("I"))
                            and m_sp[4] == UInt8(ord("O"))
                            and m_sp[5] == UInt8(ord("N"))
                            and m_sp[6] == UInt8(ord("S"))
                        )
                        if not is_options_star:
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                # RFC 9113 §8.3.1 / RFC 9110 §7.2: reject duplicate Host headers,
                # reject illegal chars / userinfo ('@') in :authority or Host, and
                # require :authority == Host (case-insensitive) when both are present.
                var host_count = 0
                var host_idx = -1
                for hi in range(len(headers)):
                    if headers[hi].id == HeaderId.HOST:
                        host_count += 1
                        host_idx = hi
                        if host_count > 1:
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                if host_idx >= 0:
                    var h_sp = headers[host_idx].value.as_span()
                    if len(h_sp) == 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    for k in range(len(h_sp)):
                        var hb = h_sp[k]
                        if (
                            hb == UInt8(ord("@"))
                            or hb <= 0x20
                            or hb >= 0x7F
                            or hb == UInt8(ord("/"))
                            or hb == UInt8(ord("?"))
                            or hb == UInt8(ord("#"))
                        ):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                if case .some(ref auth_b) = pseudo.authority:
                    var a_sp = auth_b.as_span()
                    for k in range(len(a_sp)):
                        var ab = a_sp[k]
                        if (
                            ab == UInt8(ord("@"))
                            or ab <= 0x20
                            or ab >= 0x7F
                            or ab == UInt8(ord("/"))
                            or ab == UInt8(ord("?"))
                            or ab == UInt8(ord("#"))
                        ):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
                    if host_idx >= 0:
                        var host_sp = headers[host_idx].value.as_span()
                        if not ascii_eq_ignore_case_simd(a_sp, host_sp):
                            return self._emit_stream_error(
                                stream_id,
                                H2ErrorCode.PROTOCOL_ERROR,
                                out_event,
                                out_ctrl,
                            )
        else:
            # Client expects Response pseudo-headers
            if (
                Bool(pseudo.method)
                or Bool(pseudo.scheme)
                or Bool(pseudo.authority)
                or Bool(pseudo.path)
                or Bool(pseudo.protocol)
            ):
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            guard case .some(ref st_b) = pseudo.status else:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            var st_sp = st_b.as_span()
            if len(st_sp) != 3 or not (
                _is_digit(st_sp[0])
                and _is_digit(st_sp[1])
                and _is_digit(st_sp[2])
            ):
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            var code = (
                UInt16(st_sp[0] - UInt8(ord("0"))) * 100
                + UInt16(st_sp[1] - UInt8(ord("0"))) * 10
                + UInt16(st_sp[2] - UInt8(ord("0")))
            )
            if code < 100 or code > 599:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            is_informational = code < 200
            if is_informational and end_stream:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )

        var expected_cl: Optional[Int64]
        try:
            expected_cl = _parse_h2_cl(headers)
        except:
            return self._emit_stream_error(
                stream_id, H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
            )

        var idx = self._find_stream_idx(stream_id)
        if is_new_stream and idx < 0:
            if not end_stream:
                var entry = _H2StreamEntry()
                entry.stream_id = stream_id
                entry.state = H2StreamState.OPEN
                entry.send_window = self.peer_initial_window_size
                entry.recv_window = Int64(self.config.initial_window_size)
                entry.headers_received = True
                entry.is_connect = is_connect
                if case .some(ecl) = expected_cl:
                    entry.has_expected_cl = True
                    entry.expected_cl = ecl
                self._append_stream(entry)
            else:
                # Stream opened and immediately half-closed(remote)
                if case .some(ecl) = expected_cl:
                    if ecl != 0:
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                var entry = _H2StreamEntry()
                entry.stream_id = stream_id
                entry.state = H2StreamState.HALF_CLOSED_REMOTE
                entry.send_window = self.peer_initial_window_size
                entry.recv_window = Int64(self.config.initial_window_size)
                entry.headers_received = True
                entry.is_connect = is_connect
                if case .some(ecl) = expected_cl:
                    entry.has_expected_cl = True
                    entry.expected_cl = ecl
                self._append_stream(entry)
        elif idx >= 0:
            if not is_informational:
                self._streams[idx].headers_received = True
                if case .some(ecl) = expected_cl:
                    self._streams[idx].has_expected_cl = True
                    self._streams[idx].expected_cl = ecl
                    if (
                        end_stream
                        and ecl != 0
                        and not self._streams[idx].is_head
                    ):
                        return self._emit_stream_error(
                            stream_id,
                            H2ErrorCode.PROTOCOL_ERROR,
                            out_event,
                            out_ctrl,
                        )
            if end_stream:
                if self._streams[idx].state == H2StreamState.OPEN:
                    self._streams[idx].state = H2StreamState.HALF_CLOSED_REMOTE
                elif (
                    self._streams[idx].state == H2StreamState.HALF_CLOSED_LOCAL
                ):
                    self._remove_stream_at(idx)

        out_event.kind = H2StepEventKind.HEADERS
        out_event.stream_id = stream_id
        out_event.end_stream = end_stream
        out_event.is_trailers = False
        out_event.is_connect = is_connect
        out_event.is_extended_connect = is_extended_connect
        out_event.is_informational = is_informational
        return True

    # ===-------------------------------------------------------------------===#
    # Main Sans-I/O Stepper
    # ===-------------------------------------------------------------------===#

    def step(
        mut self,
        mut buf: BytesMut,
        now_ns: UInt64,
        mut out_pseudo: HpackPseudoHeaders,
        mut out_headers: HeaderMap,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        """Processes at most one HTTP/2 frame (or connection preface) from `buf`.

        Returns `True` if `out_event` (and/or `out_ctrl`) was produced, or
        `False` when `buf` needs more bytes. Steady-state processing performs
        zero heap allocations for control frames and indexed/scratch headers.
        """
        out_event.clear()
        self._rotate_flood_window(now_ns)

        if self._conn_state == _CONN_CLOSED:
            return False

        # 1. Server Preface
        if self._conn_state == _CONN_WAIT_PREFACE:
            var pm = is_h2_preface_prefix(buf.as_span())
            if pm == PrefaceMatch.NEED_MORE:
                return False
            if pm == PrefaceMatch.MISMATCH:
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            buf.advance(H2_CLIENT_PREFACE.byte_length())
            self._conn_state = _CONN_WAIT_INITIAL_SETTINGS

        # 2. Need 9-byte frame header
        if len(buf) < H2_FRAME_HEADER_LEN:
            return False

        var hdr: H2FrameHeader
        try:
            hdr = H2FrameHeader.decode(buf.as_span())
        except:
            return self._emit_conn_error(
                H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
            )

        if Int(hdr.length) > Int(self.config.max_frame_size):
            return self._emit_conn_error(
                H2ErrorCode.FRAME_SIZE_ERROR, out_event, out_ctrl
            )

        var total_frame_bytes = H2_FRAME_HEADER_LEN + Int(hdr.length)
        if len(buf) < total_frame_bytes:
            return False

        # Consume header + payload atomically
        buf.advance(H2_FRAME_HEADER_LEN)
        var payload = buf.split_to(Int(hdr.length)).freeze()

        # 3. Initial SETTINGS requirement (RFC 9113 §3.4)
        if self._conn_state == _CONN_WAIT_INITIAL_SETTINGS:
            if (
                hdr.frame_type != H2FrameType.SETTINGS.code
                or (hdr.flags & H2Flags.ACK) != 0
            ):
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            self._conn_state = _CONN_OPEN
            return self._handle_settings(
                hdr, payload.as_span(), now_ns, True, out_event, out_ctrl
            )

        # 4. Header-block CONTINUATION sequencing (RFC 9113 §4.3 & CVE-2024-27316)
        if self._in_header_block:
            if (
                hdr.frame_type != H2FrameType.CONTINUATION.code
                or hdr.stream_id != self._header_stream_id
            ):
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            return self._handle_continuation(
                hdr, payload^, out_pseudo, out_headers, out_event, out_ctrl
            )

        # 5. Dispatch frame by type
        if hdr.frame_type == H2FrameType.DATA.code:
            return self._handle_data(hdr, payload^, now_ns, out_event, out_ctrl)
        if hdr.frame_type == H2FrameType.HEADERS.code:
            return self._handle_headers(
                hdr, payload^, out_pseudo, out_headers, out_event, out_ctrl
            )
        if hdr.frame_type == H2FrameType.PRIORITY.code:
            try:
                validate_priority_frame(hdr.stream_id, payload.as_span())
            except err:
                return self._emit_conn_error(
                    err.to_h2_error(), out_event, out_ctrl
                )
            return True
        if hdr.frame_type == H2FrameType.RST_STREAM.code:
            return self._handle_rst_stream(
                hdr, payload.as_span(), now_ns, out_event, out_ctrl
            )
        if hdr.frame_type == H2FrameType.SETTINGS.code:
            return self._handle_settings(
                hdr, payload.as_span(), now_ns, False, out_event, out_ctrl
            )
        if hdr.frame_type == H2FrameType.PUSH_PROMISE.code:
            # SETTINGS_ENABLE_PUSH=0: PUSH_PROMISE is always PROTOCOL_ERROR
            return self._emit_conn_error(
                H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
            )
        if hdr.frame_type == H2FrameType.PING.code:
            return self._handle_ping(
                hdr, payload.as_span(), now_ns, out_event, out_ctrl
            )
        if hdr.frame_type == H2FrameType.GOAWAY.code:
            return self._handle_goaway(hdr, payload^, out_event, out_ctrl)
        if hdr.frame_type == H2FrameType.WINDOW_UPDATE.code:
            return self._handle_window_update(
                hdr, payload.as_span(), out_event, out_ctrl
            )
        if hdr.frame_type == H2FrameType.CONTINUATION.code:
            # Unexpected CONTINUATION outside header block
            return self._emit_conn_error(
                H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
            )

        # Unknown extension frame: ignore per RFC 9113 §4.1
        return True

    def _handle_settings(
        mut self,
        hdr: H2FrameHeader,
        payload: Span[UInt8, _],
        now_ns: UInt64,
        is_initial: Bool,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        _ = now_ns
        var is_ack: Bool
        try:
            is_ack = parse_settings_frame(
                hdr.flags, hdr.stream_id, payload, self._tmp_settings
            )
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)

        if is_ack:
            out_event.kind = H2StepEventKind.SETTINGS_ACK
            return True

        self.peer_settings_received = True

        if not is_initial:
            self._settings_count += 1
            if self._settings_count > self.config.max_settings_per_window:
                return self._emit_conn_error(
                    H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
                )

        for i in range(len(self._tmp_settings)):
            var s = self._tmp_settings[i]
            if s.id == H2SettingId.HEADER_TABLE_SIZE:
                var cap = Int(s.value)
                if cap > HpackDynamicTable.HARD_MAX_SIZE_CEILING:
                    cap = HpackDynamicTable.HARD_MAX_SIZE_CEILING
                self.hpack_encoder.dyn_table.set_protocol_max_size(cap)
                try:
                    self.hpack_encoder.set_max_table_size(cap)
                except:
                    pass
            elif s.id == H2SettingId.ENABLE_PUSH:
                if self.role == H2Role.CLIENT and s.value != UInt32(0):
                    return self._emit_conn_error(
                        H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                    )
            elif s.id == H2SettingId.MAX_CONCURRENT_STREAMS:
                self.peer_max_concurrent_streams = s.value
            elif s.id == H2SettingId.INITIAL_WINDOW_SIZE:
                var new_win = Int64(s.value)
                var delta = new_win - self.peer_initial_window_size
                self.peer_initial_window_size = new_win
                for k in range(len(self._streams)):
                    var updated = self._streams[k].send_window + delta
                    if updated > Int64(H2_MAX_WINDOW_SIZE):
                        return self._emit_conn_error(
                            H2ErrorCode.FLOW_CONTROL_ERROR,
                            out_event,
                            out_ctrl,
                        )
                    self._streams[k].send_window = updated
            elif s.id == H2SettingId.MAX_FRAME_SIZE:
                self.peer_max_frame_size = Int(s.value)
            elif s.id == H2SettingId.MAX_HEADER_LIST_SIZE:
                self.peer_max_header_list_size = s.value
            elif s.id == H2SettingId.ENABLE_CONNECT_PROTOCOL:
                if s.value != UInt32(0) and s.value != UInt32(1):
                    return self._emit_conn_error(
                        H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                    )
                if s.value == UInt32(0) and self.peer_enable_connect_protocol:
                    return self._emit_conn_error(
                        H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                    )
                if s.value == UInt32(1):
                    self.peer_enable_connect_protocol = True

        encode_settings_ack(out_ctrl)
        out_event.kind = H2StepEventKind.SETTINGS_RECEIVED
        return True

    def _handle_ping(
        mut self,
        hdr: H2FrameHeader,
        payload: Span[UInt8, _],
        now_ns: UInt64,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        _ = now_ns
        var tup: Tuple[UInt64, Bool]
        try:
            tup = parse_ping_payload(hdr.flags, hdr.stream_id, payload)
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)
        var opaque = tup[0]
        var is_ack = tup[1]
        if is_ack:
            if self.shutdown_phase == 1 and opaque == self.shutdown_ping_opaque:
                self.complete_graceful_shutdown(out_ctrl)
            out_event.kind = H2StepEventKind.PING_ACK
            out_event.ping_opaque = opaque
            return True

        self._ping_count += 1
        if self._ping_count > self.config.max_pings_per_window:
            return self._emit_conn_error(
                H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
            )
        encode_ping(out_ctrl, opaque, ack=True)
        return True

    def _handle_goaway(
        mut self,
        hdr: H2FrameHeader,
        var payload: Bytes,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        var ga: H2GoawayPayload
        try:
            ga = parse_goaway_payload(hdr.stream_id, payload^)
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)
        self.peer_goaway_received = True
        if ga.last_stream_id < self.peer_goaway_last_id:
            self.peer_goaway_last_id = ga.last_stream_id
        out_event.kind = H2StepEventKind.GOAWAY_RECEIVED
        out_event.goaway_last_stream_id = ga.last_stream_id
        out_event.error_code = ga.error_code
        out_event.data = ga.debug_data.copy()
        return True

    def _handle_window_update(
        mut self,
        hdr: H2FrameHeader,
        payload: Span[UInt8, _],
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        var inc: UInt32
        try:
            inc = parse_window_update_payload(hdr.stream_id, payload)
        except err:
            var h2e = err.to_h2_error()
            if hdr.stream_id == 0 or h2e == H2ErrorCode.FRAME_SIZE_ERROR:
                return self._emit_conn_error(h2e, out_event, out_ctrl)
            return self._emit_stream_error(
                hdr.stream_id, h2e, out_event, out_ctrl
            )

        if hdr.stream_id == 0:
            var new_w = self.conn_send_window + Int64(inc)
            if new_w > Int64(H2_MAX_WINDOW_SIZE):
                return self._emit_conn_error(
                    H2ErrorCode.FLOW_CONTROL_ERROR, out_event, out_ctrl
                )
            self.conn_send_window = new_w
            return True

        var idx = self._find_stream_idx(hdr.stream_id)
        if idx < 0:
            if self._was_recently_reset(hdr.stream_id):
                return True
            if self._is_idle_stream(hdr.stream_id):
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            # Closed stream: ignore per RFC 9113 §5.1
            return True

        var new_sw = self._streams[idx].send_window + Int64(inc)
        if new_sw > Int64(H2_MAX_WINDOW_SIZE):
            return self._emit_stream_error(
                hdr.stream_id,
                H2ErrorCode.FLOW_CONTROL_ERROR,
                out_event,
                out_ctrl,
            )
        self._streams[idx].send_window = new_sw
        return True

    def _handle_rst_stream(
        mut self,
        hdr: H2FrameHeader,
        payload: Span[UInt8, _],
        now_ns: UInt64,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        _ = now_ns
        var err_code: H2ErrorCode
        try:
            err_code = parse_rst_stream_payload(hdr.stream_id, payload)
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)

        var idx = self._find_stream_idx(hdr.stream_id)
        if idx < 0:
            if not self._was_recently_reset(hdr.stream_id):
                if self._is_idle_stream(hdr.stream_id):
                    return self._emit_conn_error(
                        H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                    )
        else:
            self._remove_stream_at(idx)

        # CVE-2023-44487 rapid reset rate guard
        self._rst_count += 1
        if self._rst_count > self.config.max_rst_streams_per_window:
            return self._emit_conn_error(
                H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
            )

        out_event.kind = H2StepEventKind.RST_STREAM
        out_event.stream_id = hdr.stream_id
        out_event.error_code = err_code
        return True

    def _refund_conn_recv_window(
        mut self, frame_len: Int, mut out_ctrl: BytesMut
    ):
        """Refunds connection-level flow control for dropped/reset DATA frames.
        """
        if frame_len <= 0:
            return
        self.conn_recv_consumed_unacked += UInt32(frame_len)
        var cthresh = self.config.connection_window_size // UInt32(2)
        if cthresh == 0:
            cthresh = 1
        if self.conn_recv_consumed_unacked >= cthresh:
            encode_window_update(
                out_ctrl, UInt32(0), self.conn_recv_consumed_unacked
            )
            self.conn_recv_window += Int64(self.conn_recv_consumed_unacked)
            self.conn_recv_consumed_unacked = 0

    def _handle_data(
        mut self,
        hdr: H2FrameHeader,
        var payload: Bytes,
        now_ns: UInt64,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        _ = now_ns
        var frame_len = Int(hdr.length)
        var data: Bytes
        try:
            data = parse_data_payload(hdr.flags, hdr.stream_id, payload^)
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)

        var end_stream = (hdr.flags & H2Flags.END_STREAM) != 0

        # Connection-level flow control applies even if stream was recently reset
        self.conn_recv_window -= Int64(frame_len)
        if self.conn_recv_window < 0:
            return self._emit_conn_error(
                H2ErrorCode.FLOW_CONTROL_ERROR, out_event, out_ctrl
            )

        var idx = self._find_stream_idx(hdr.stream_id)
        if idx < 0:
            if self._was_recently_reset(hdr.stream_id):
                self._refund_conn_recv_window(frame_len, out_ctrl)
                return True
            if self._is_idle_stream(hdr.stream_id):
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            return self._emit_conn_error(
                H2ErrorCode.STREAM_CLOSED, out_event, out_ctrl
            )

        if (
            self._streams[idx].state == H2StreamState.HALF_CLOSED_REMOTE
            or self._streams[idx].state == H2StreamState.CLOSED
        ):
            self._refund_conn_recv_window(frame_len, out_ctrl)
            return self._emit_stream_error(
                hdr.stream_id,
                H2ErrorCode.STREAM_CLOSED,
                out_event,
                out_ctrl,
            )

        self._streams[idx].recv_window -= Int64(frame_len)
        if self._streams[idx].recv_window < 0:
            self._refund_conn_recv_window(frame_len, out_ctrl)
            return self._emit_stream_error(
                hdr.stream_id,
                H2ErrorCode.FLOW_CONTROL_ERROR,
                out_event,
                out_ctrl,
            )

        if len(data) == 0 and not end_stream:
            self._empty_data_count += 1
            if (
                self._empty_data_count
                > self.config.max_empty_data_frames_per_window
            ):
                return self._emit_conn_error(
                    H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
                )

        self._streams[idx].received_data_bytes += Int64(len(data))
        if self._streams[idx].has_expected_cl:
            if (
                self._streams[idx].received_data_bytes
                > self._streams[idx].expected_cl
            ):
                self._refund_conn_recv_window(frame_len, out_ctrl)
                return self._emit_stream_error(
                    hdr.stream_id,
                    H2ErrorCode.PROTOCOL_ERROR,
                    out_event,
                    out_ctrl,
                )
            if (
                end_stream
                and self._streams[idx].received_data_bytes
                != self._streams[idx].expected_cl
            ):
                self._refund_conn_recv_window(frame_len, out_ctrl)
                return self._emit_stream_error(
                    hdr.stream_id,
                    H2ErrorCode.PROTOCOL_ERROR,
                    out_event,
                    out_ctrl,
                )

        if self.config.auto_window_update_on_recv and frame_len > 0:
            self.conn_recv_consumed_unacked += UInt32(frame_len)
            var conn_thresh = self.config.connection_window_size // UInt32(2)
            if conn_thresh == 0:
                conn_thresh = 1
            if self.conn_recv_consumed_unacked >= conn_thresh:
                encode_window_update(
                    out_ctrl, UInt32(0), self.conn_recv_consumed_unacked
                )
                self.conn_recv_window += Int64(self.conn_recv_consumed_unacked)
                self.conn_recv_consumed_unacked = 0
            if not end_stream:
                self._streams[idx].recv_consumed_unacked += UInt32(frame_len)
                var s_thresh = self.config.initial_window_size // UInt32(2)
                if s_thresh == 0:
                    s_thresh = 1
                if self._streams[idx].recv_consumed_unacked >= s_thresh:
                    var s_inc = self._streams[idx].recv_consumed_unacked
                    encode_window_update(out_ctrl, hdr.stream_id, s_inc)
                    self._streams[idx].recv_window += Int64(s_inc)
                    self._streams[idx].recv_consumed_unacked = 0

        if end_stream:
            if self._streams[idx].state == H2StreamState.OPEN:
                self._streams[idx].state = H2StreamState.HALF_CLOSED_REMOTE
            elif self._streams[idx].state == H2StreamState.HALF_CLOSED_LOCAL:
                self._remove_stream_at(idx)

        out_event.kind = H2StepEventKind.DATA
        out_event.stream_id = hdr.stream_id
        out_event.end_stream = end_stream
        out_event.data = data^
        return True

    def _handle_headers(
        mut self,
        hdr: H2FrameHeader,
        var payload: Bytes,
        mut out_pseudo: HpackPseudoHeaders,
        mut out_headers: HeaderMap,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        var frag: Bytes
        try:
            frag = parse_headers_payload(hdr.flags, hdr.stream_id, payload^)
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)

        var end_stream = (hdr.flags & H2Flags.END_STREAM) != 0
        var end_headers = (hdr.flags & H2Flags.END_HEADERS) != 0

        # Validate stream state before/around HPACK
        var ignore_reset = False
        var idx = self._find_stream_idx(hdr.stream_id)
        if idx < 0:
            if self._was_recently_reset(hdr.stream_id):
                # RFC 9113 §5.1 / §6.4: Keep HPACK dynamic table synchronized
                # for in-flight HEADERS on a locally-reset stream, then ignore.
                ignore_reset = True
            elif self.role == H2Role.CLIENT:
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
            elif (
                hdr.stream_id & 1
            ) == 0 or hdr.stream_id <= self.last_peer_stream_id:
                return self._emit_conn_error(
                    H2ErrorCode.PROTOCOL_ERROR, out_event, out_ctrl
                )
        else:
            if (
                self._streams[idx].state == H2StreamState.HALF_CLOSED_REMOTE
                or self._streams[idx].state == H2StreamState.CLOSED
            ):
                return self._emit_conn_error(
                    H2ErrorCode.STREAM_CLOSED, out_event, out_ctrl
                )

        if not end_headers:
            if len(frag) > self.config.max_header_block_bytes:
                return self._emit_conn_error(
                    H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
                )
            self._in_header_block = True
            self._header_stream_id = hdr.stream_id
            self._header_end_stream = end_stream
            self._header_ignore_reset = ignore_reset
            self._continuation_count = 0
            self._reset_header_block_buf()
            self._header_block_buf.extend(frag.as_span())
            return True

        return self._finish_header_block(
            hdr.stream_id,
            end_stream,
            frag.as_span(),
            out_pseudo,
            out_headers,
            out_event,
            out_ctrl,
            ignore_reset=ignore_reset,
        )

    def _handle_continuation(
        mut self,
        hdr: H2FrameHeader,
        var payload: Bytes,
        mut out_pseudo: HpackPseudoHeaders,
        mut out_headers: HeaderMap,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
    ) -> Bool:
        var frag: Bytes
        try:
            frag = parse_continuation_payload(
                hdr.flags, hdr.stream_id, payload^
            )
        except err:
            return self._emit_conn_error(err.to_h2_error(), out_event, out_ctrl)

        self._continuation_count += 1
        if self._continuation_count > self.config.max_continuation_frames:
            self._reset_header_block_buf()
            return self._emit_conn_error(
                H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
            )
        if (
            len(self._header_block_buf) + len(frag)
            > self.config.max_header_block_bytes
        ):
            self._reset_header_block_buf()
            return self._emit_conn_error(
                H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
            )

        self._header_block_buf.extend(frag.as_span())
        if (hdr.flags & H2Flags.END_HEADERS) == 0:
            return True

        self._in_header_block = False
        var sid = self._header_stream_id
        var end_stream = self._header_end_stream
        var ignore_reset = self._header_ignore_reset
        self._header_ignore_reset = False
        var block_bytes = self._header_block_buf.split().freeze()
        var ok = self._finish_header_block(
            sid,
            end_stream,
            block_bytes.as_span(),
            out_pseudo,
            out_headers,
            out_event,
            out_ctrl,
            ignore_reset=ignore_reset,
        )
        _ = block_bytes^
        self._reset_header_block_buf()
        return ok

    def _finish_header_block(
        mut self,
        stream_id: UInt32,
        end_stream: Bool,
        block: Span[UInt8, _],
        mut out_pseudo: HpackPseudoHeaders,
        mut out_headers: HeaderMap,
        mut out_event: H2StepEvent,
        mut out_ctrl: BytesMut,
        ignore_reset: Bool = False,
    ) -> Bool:
        if ignore_reset:
            try:
                self.hpack_decoder.decode_into(
                    block, out_pseudo, out_headers, validate_h2_rules=False
                )
            except err:
                var h2e = err.to_h2_error()
                out_pseudo.clear()
                out_headers.clear()
                if h2e == H2ErrorCode.COMPRESSION_ERROR:
                    return self._emit_conn_error(
                        H2ErrorCode.COMPRESSION_ERROR, out_event, out_ctrl
                    )
            out_pseudo.clear()
            out_headers.clear()
            out_event.kind = H2StepEventKind.NONE
            return True

        var idx = self._find_stream_idx(stream_id)
        var is_new_stream = idx < 0

        if is_new_stream:
            self.last_peer_stream_id = stream_id

        # Decode HPACK BEFORE stream refusal so dynamic table stays synced
        try:
            self.hpack_decoder.decode_into(
                block, out_pseudo, out_headers, validate_h2_rules=True
            )
        except err:
            var h2e = err.to_h2_error()
            if err.code == HttpErrorCode.HEADER_TOO_LARGE:
                return self._emit_conn_error(
                    H2ErrorCode.ENHANCE_YOUR_CALM, out_event, out_ctrl
                )
            if h2e == H2ErrorCode.COMPRESSION_ERROR:
                return self._emit_conn_error(
                    H2ErrorCode.COMPRESSION_ERROR, out_event, out_ctrl
                )
            if is_new_stream:
                return self._emit_stream_error(
                    stream_id, h2e, out_event, out_ctrl
                )
            return self._emit_conn_error(h2e, out_event, out_ctrl)

        if is_new_stream:
            if (
                self.shutdown_phase >= 2
                and stream_id > self.sent_goaway_last_id
            ):
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.REFUSED_STREAM, out_event, out_ctrl
                )
            if UInt32(len(self._streams)) >= self.config.max_concurrent_streams:
                return self._emit_stream_error(
                    stream_id, H2ErrorCode.REFUSED_STREAM, out_event, out_ctrl
                )

        var is_trailers = False
        if not is_new_stream and self._streams[idx].headers_received:
            is_trailers = True

        return self._validate_and_apply_headers(
            stream_id,
            end_stream,
            is_trailers,
            is_new_stream,
            out_pseudo,
            out_headers,
            out_event,
            out_ctrl,
        )
