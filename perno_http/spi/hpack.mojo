"""Zero-alloc steady-state RFC 7541 HPACK encoder & decoder (`perno_http.spi.hpack`).

Features:
  - Dynamic table ring buffer with RFC 7541 §4.4 eviction and cap enforcement
  - Recyclable `BytesMut` decode scratch buffer (`alloc_spy == 0` in steady state)
  - RFC 7541 §5.2 Huffman EOS / >7-bit / non-1s padding rejection (`COMPRESSION_ERROR`)
  - Dynamic table size update ordering & ceiling enforcement (`COMPRESSION_ERROR`)
  - RFC 9113 `SETTINGS_MAX_HEADER_LIST_SIZE` `32 + name + val` accounting
"""

from std.collections import Array, List, Span
from std.memory import Pointer

from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap, validate_header_value
from perno_http.request import Request
from perno_http.response import Response
from perno_http.spi.hpack_tables import (
    HPACK_STATIC_TABLE_LEN,
    hpack_huffman_decode,
    hpack_huffman_encode,
    hpack_huffman_encoded_len,
    hpack_static_find,
    hpack_static_header_id,
    hpack_static_name,
    hpack_static_value,
)
from perno_http.spi.simd_scan import (
    ascii_eq_ignore_case_simd,
    ascii_tolower_simd,
    validate_header_value_simd,
)


# ===-----------------------------------------------------------------------===#
# Dynamic Table Ring Buffer
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _DynEntry(Copyable, Defaultable, Deinitable, Movable):
    var id: HeaderId
    var name: Bytes
    var value: Bytes
    var size: Int

    def __init__(out self):
        self.id = HeaderId.CUSTOM
        self.name = Bytes()
        self.value = Bytes()
        self.size = 0


struct HpackDynamicTable(Defaultable, Deinitable, Movable, Sized):
    """RFC 7541 HPACK dynamic table implemented as a zero-shift ring buffer."""

    comptime DEFAULT_MAX_SIZE: Int = 4096
    comptime HARD_MAX_SIZE_CEILING: Int = 65536

    var _ring: List[_DynEntry]
    var _head: Int
    var _count: Int
    var _current_size: Int
    var max_size: Int
    var protocol_max_size: Int

    def __init__(out self):
        self = Self(
            max_size=Self.DEFAULT_MAX_SIZE,
            protocol_max_size=Self.DEFAULT_MAX_SIZE,
        )

    def __init__(
        out self,
        *,
        max_size: Int,
        protocol_max_size: Int = Self.DEFAULT_MAX_SIZE,
    ):
        var pmax = (
            protocol_max_size if protocol_max_size
            >= 0 else Self.DEFAULT_MAX_SIZE
        )
        if pmax > Self.HARD_MAX_SIZE_CEILING:
            pmax = Self.HARD_MAX_SIZE_CEILING
        var mmax = max_size if max_size >= 0 else 0
        if mmax > pmax:
            mmax = pmax
        self._ring = List[_DynEntry]()
        self._head = 0
        self._count = 0
        self._current_size = 0
        self.max_size = mmax
        self.protocol_max_size = pmax

    @inline(.always)
    def __len__(self) -> Int:
        return self._count

    @inline(.always)
    def current_size(self) -> Int:
        return self._current_size

    def clear(mut self):
        var cap = len(self._ring)
        for i in range(cap):
            self._ring[i] = _DynEntry()
        self._head = 0
        self._count = 0
        self._current_size = 0

    def _evict_oldest_one(mut self):
        if self._count == 0:
            return
        var cap = len(self._ring)
        var tail = (self._head + self._count - 1) % cap
        self._current_size -= self._ring[tail].size
        self._ring[tail] = _DynEntry()
        self._count -= 1

    def _evict_until_fits(mut self, target_max: Int):
        while self._count > 0 and self._current_size > target_max:
            self._evict_oldest_one()

    def set_protocol_max_size(mut self, new_protocol_max: Int):
        var pmax = new_protocol_max if new_protocol_max >= 0 else 0
        if pmax > Self.HARD_MAX_SIZE_CEILING:
            pmax = Self.HARD_MAX_SIZE_CEILING
        self.protocol_max_size = pmax
        if self.max_size > pmax:
            self.max_size = pmax
            self._evict_until_fits(pmax)

    def set_max_size(mut self, new_max: Int) raises HttpError:
        """Applies an HPACK dynamic table size update (`001xxxxx`)."""
        if new_max < 0 or new_max > self.protocol_max_size:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK dynamic table size update exceeds protocol maximum",
            )
        self.max_size = new_max
        self._evict_until_fits(new_max)

    def _ensure_ring_slot(mut self):
        var cap = len(self._ring)
        if self._count < cap:
            return
        var new_cap = cap * 2 if cap > 0 else 64
        var new_ring = List[_DynEntry](capacity=new_cap)
        for _ in range(new_cap):
            new_ring.append(_DynEntry())
        for i in range(self._count):
            var old_idx = (self._head + i) % cap
            new_ring[i] = self._ring[old_idx].copy()
        self._ring = new_ring^
        self._head = 0

    def insert(mut self, id: HeaderId, var name: Bytes, var value: Bytes):
        """Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
        """
        var name_len = id.as_static_string().byte_length() if (
            id != HeaderId.CUSTOM and len(name) == 0
        ) else len(name)
        var entry_size = 32 + name_len + len(value)
        if entry_size > self.max_size:
            # RFC 7541 §4.4: inserting an entry larger than max_size empties table
            self.clear()
            return
        while (
            self._count > 0 and self._current_size + entry_size > self.max_size
        ):
            self._evict_oldest_one()
        self._ensure_ring_slot()
        var cap = len(self._ring)
        self._head = (self._head - 1 + cap) % cap
        var stored_name = Bytes() if id != HeaderId.CUSTOM else name^
        self._ring[self._head] = _DynEntry(
            id=id, name=stored_name^, value=value^, size=entry_size
        )
        self._count += 1
        self._current_size += entry_size

    def entry_at_dyn_offset(
        ref self, dyn_idx_0based: Int
    ) raises HttpError -> ref[self] _DynEntry:
        if dyn_idx_0based < 0 or dyn_idx_0based >= self._count:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK dynamic table index out of bounds",
            )
        var cap = len(self._ring)
        var slot = (self._head + dyn_idx_0based) % cap
        return Pointer(to=self._ring[slot]).unsafe_origin_cast[
            origin_of(self)
        ]()[]

    def find(
        self, id: HeaderId, name: Span[UInt8, _], value: Span[UInt8, _]
    ) -> Tuple[Int, Bool]:
        """Searches dynamic table for `(1-based HPACK index, exact_match)`.

        Returns `(0, False)` if not found.
        """
        if self._count == 0:
            return (0, False)
        var cap = len(self._ring)
        var name_match_idx = 0
        for i in range(self._count):
            var slot = (self._head + i) % cap
            ref e = self._ring[slot]
            var matched_name = False
            if id != HeaderId.CUSTOM:
                matched_name = e.id == id
            elif e.id == HeaderId.CUSTOM:
                var en = e.name.as_span()
                if len(en) == len(name):
                    matched_name = True
                    for k in range(len(name)):
                        if en[k] != name[k]:
                            matched_name = False
                            break
            if matched_name:
                var hpack_idx = HPACK_STATIC_TABLE_LEN + 1 + i
                if name_match_idx == 0:
                    name_match_idx = hpack_idx
                var ev = e.value.as_span()
                if len(ev) == len(value):
                    var veq = True
                    for k in range(len(value)):
                        if ev[k] != value[k]:
                            veq = False
                            break
                    if veq:
                        return (hpack_idx, True)
        return (name_match_idx, False)


# ===-----------------------------------------------------------------------===#
# Pseudo-Headers Container
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct H2ExtendedConnectProtocol(
    Copyable, Defaultable, Deinitable, Equatable, Movable, Send, Writable
):
    """RFC 8441 HTTP/2 Extended CONNECT `:protocol` token carried in `req.extensions`.
    """

    var value: Bytes

    @inline(.always)
    def __init__(out self):
        self.value = Bytes()

    @staticmethod
    @inline(.always)
    def from_static(s: StaticString) -> Self:
        return Self(Bytes.from_static(s))

    @inline(.always)
    def as_span(self) -> Span[UInt8, origin_of(self)]:
        return self.value.as_span().unsafe_origin_cast[origin_of(self)]()

    def write_to(self, mut writer: Some[Writer]):
        writer.write(StringSpan(unsafe_from_utf8=self.value.as_span()))


struct HpackPseudoHeaders(Defaultable, Deinitable, Movable):
    """Decoded HTTP/2 pseudo-headers (`:method`, `:scheme`, `:authority`, `:path`, `:status`, `:protocol`).
    """

    var method: Optional[Bytes]
    var scheme: Optional[Bytes]
    var authority: Optional[Bytes]
    var path: Optional[Bytes]
    var status: Optional[Bytes]
    var protocol: Optional[Bytes]

    def __init__(out self):
        self.method = None
        self.scheme = None
        self.authority = None
        self.path = None
        self.status = None
        self.protocol = None

    def clear(mut self):
        self.method = None
        self.scheme = None
        self.authority = None
        self.path = None
        self.status = None
        self.protocol = None

    @inline(.always)
    def has_any(self) -> Bool:
        return (
            Bool(self.method)
            or Bool(self.scheme)
            or Bool(self.authority)
            or Bool(self.path)
            or Bool(self.status)
            or Bool(self.protocol)
        )


# ===-----------------------------------------------------------------------===#
# Integer & H2 Name Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _decode_int(
    src: Span[UInt8, _], mut pos: Int, prefix_bits: Int
) raises HttpError -> Int:
    var n = len(src)
    if pos >= n:
        raise HttpError.simple(
            HttpErrorCode.COMPRESSION_ERROR, "truncated HPACK integer"
        )
    var prefix_max = (1 << prefix_bits) - 1
    var val = Int(src[pos]) & prefix_max
    pos += 1
    if val < prefix_max:
        return val
    var shift = 0
    while True:
        if pos >= n:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "truncated multi-byte HPACK integer",
            )
        var b = Int(src[pos])
        pos += 1
        if shift > 28:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR, "HPACK integer overflow"
            )
        var addend = UInt64(b & 0x7F) << UInt64(shift)
        if UInt64(val) + addend > UInt64(0x7FFF_FFFF):
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR, "HPACK integer exceeds 31 bits"
            )
        val += Int(addend)
        shift += 7
        if (b & 0x80) == 0:
            break
    return val


def _encode_int(
    mut dst: BytesMut, prefix_bits: Int, prefix_mask: UInt8, val: Int
):
    var prefix_max = (1 << prefix_bits) - 1
    if val < prefix_max:
        dst.push(prefix_mask | UInt8(val))
        return
    dst.push(prefix_mask | UInt8(prefix_max))
    var rem = val - prefix_max
    while rem >= 128:
        dst.push(UInt8((rem & 0x7F) | 0x80))
        rem >>= 7
    dst.push(UInt8(rem))


@inline(.always)
def _is_valid_h2_regular_name(name: Span[UInt8, _]) -> Bool:
    """RFC 9113 §8.2: header field names MUST be lowercase tchar (no `A-Z` or `:`).
    """
    var n = len(name)
    if n == 0:
        return False
    for i in range(n):
        var b = name[i]
        if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
            return False
        if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
            continue
        if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
            continue
        if (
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
        ):
            continue
        return False
    return True


@inline(.always)
def _is_valid_h2_tchar_token(tok: Span[UInt8, _]) -> Bool:
    """RFC 9110 §5.6.2 `1*tchar` token validator (used for RFC 8441 `:protocol`).
    """
    var n = len(tok)
    if n == 0:
        return False
    for i in range(n):
        var b = tok[i]
        if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
            continue
        if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
            continue
        if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
            continue
        if (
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
        ):
            continue
        return False
    return True


@inline(.always)
def _bytes_eq_static(span: Span[UInt8, _], s: StaticString) -> Bool:
    var sb = s.as_bytes()
    if len(span) != len(sb):
        return False
    for i in range(len(span)):
        if span[i] != sb[i]:
            return False
    return True


@inline(.always)
def _is_forbidden_h2_connection_header(id: HeaderId) -> Bool:
    return (
        id == HeaderId.CONNECTION
        or id == HeaderId.KEEP_ALIVE
        or id == HeaderId.PROXY_CONNECTION
        or id == HeaderId.TRANSFER_ENCODING
        or id == HeaderId.UPGRADE
    )


# ===-----------------------------------------------------------------------===#
# HpackDecoder
# ===-----------------------------------------------------------------------===#


struct HpackDecoder(Defaultable, Deinitable, Movable):
    """RFC 7541 HPACK decoder with recyclable `BytesMut` scratch buffer."""

    comptime DEFAULT_SCRATCH_CAP: Int = 16384
    comptime DEFAULT_MAX_HEADER_LIST_SIZE: Int = 65536

    var dyn_table: HpackDynamicTable
    var scratch: BytesMut
    var max_header_list_size: Int

    def __init__(out self):
        self.dyn_table = HpackDynamicTable()
        self.scratch = BytesMut(capacity=Self.DEFAULT_SCRATCH_CAP)
        self.max_header_list_size = Self.DEFAULT_MAX_HEADER_LIST_SIZE

    def __init__(
        out self,
        *,
        max_table_size: Int,
        max_header_list_size: Int = Self.DEFAULT_MAX_HEADER_LIST_SIZE,
        scratch_capacity: Int = Self.DEFAULT_SCRATCH_CAP,
    ):
        self.dyn_table = HpackDynamicTable(
            max_size=max_table_size, protocol_max_size=max_table_size
        )
        self.scratch = BytesMut(
            capacity=scratch_capacity if scratch_capacity
            > 0 else Self.DEFAULT_SCRATCH_CAP
        )
        self.max_header_list_size = (
            max_header_list_size if max_header_list_size
            > 0 else Self.DEFAULT_MAX_HEADER_LIST_SIZE
        )

    def reset(mut self):
        self.dyn_table.clear()
        self.scratch.clear()

    def _decode_string(
        mut self, src: Span[UInt8, _], mut pos: Int
    ) raises HttpError -> Bytes:
        var n = len(src)
        if pos >= n:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "truncated HPACK string header",
            )
        var is_huff = (src[pos] & UInt8(0x80)) != 0
        var slen = _decode_int(src, pos, 7)
        if pos + slen > n:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK string length exceeds header block",
            )
        var raw = src.unsafe_subspan(offset=pos, length=slen)
        pos += slen
        if slen == 0:
            return Bytes()
        if is_huff:
            self.scratch.clear()
            hpack_huffman_decode(
                raw, self.scratch, max_decoded_len=self.max_header_list_size
            )
            return self.scratch.split().freeze()
        if slen > self.max_header_list_size:
            raise HttpError(
                code=HttpErrorCode.HEADER_TOO_LARGE,
                h2_error=Optional(H2ErrorCode.ENHANCE_YOUR_CALM),
                message="HPACK literal string exceeds max_header_list_size",
            )
        self.scratch.clear()
        self.scratch.reserve(slen)
        self.scratch.extend(raw)
        return self.scratch.split().freeze()

    def _lookup_indexed(
        self, idx: Int
    ) raises HttpError -> Tuple[HeaderId, Bytes, Bytes]:
        if idx <= 0:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK index 0 is invalid",
            )
        if idx <= HPACK_STATIC_TABLE_LEN:
            var id = hpack_static_header_id(idx)
            var name = Bytes.from_static(hpack_static_name(idx))
            var val = Bytes.from_static(hpack_static_value(idx))
            return (id, name^, val^)
        var dyn_off = idx - HPACK_STATIC_TABLE_LEN - 1
        ref e = self.dyn_table.entry_at_dyn_offset(dyn_off)
        var name = (
            e.id.as_static_bytes() if e.id != HeaderId.CUSTOM else e.name.copy()
        )
        return (e.id, name^, e.value.copy())

    def _lookup_name_only(
        self, idx: Int
    ) raises HttpError -> Tuple[HeaderId, Bytes]:
        if idx <= 0:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK name index 0 is invalid",
            )
        if idx <= HPACK_STATIC_TABLE_LEN:
            var id = hpack_static_header_id(idx)
            var name = Bytes() if id != HeaderId.CUSTOM else Bytes.from_static(
                hpack_static_name(idx)
            )
            return (id, name^)
        var dyn_off = idx - HPACK_STATIC_TABLE_LEN - 1
        ref e = self.dyn_table.entry_at_dyn_offset(dyn_off)
        var name = Bytes() if e.id != HeaderId.CUSTOM else e.name.copy()
        return (e.id, name^)

    def _emit_decoded_field(
        self,
        id: HeaderId,
        var name: Bytes,
        var val: Bytes,
        mut out_pseudo: HpackPseudoHeaders,
        mut out_headers: HeaderMap,
        mut saw_regular: Bool,
        validate_h2_rules: Bool,
    ) raises HttpError:
        var n_sp = (
            name.as_span() if id
            == HeaderId.CUSTOM else id.as_static_string().as_bytes()
        )
        var v_sp = val.as_span()

        if validate_h2_rules:
            if not validate_header_value_simd(v_sp):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "invalid control character in HTTP/2 header value",
                )
            var vn = len(v_sp)
            if vn > 0:
                var first_b = v_sp[0]
                var last_b = v_sp[vn - 1]
                if (
                    first_b == 0x20
                    or first_b == 0x09
                    or last_b == 0x20
                    or last_b == 0x09
                ):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        (
                            "HTTP/2 header value must not have leading or"
                            " trailing SP/HTAB"
                        ),
                    )

        if (
            id == HeaderId.CUSTOM
            and len(n_sp) > 0
            and n_sp[0] == UInt8(ord(":"))
        ):
            if validate_h2_rules and saw_regular:
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "pseudo-header received after regular header",
                )
            if _bytes_eq_static(n_sp, ":method"):
                if Bool(out_pseudo.method):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR, "duplicate :method"
                    )
                out_pseudo.method = Optional(val^)
                return
            if _bytes_eq_static(n_sp, ":scheme"):
                if Bool(out_pseudo.scheme):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR, "duplicate :scheme"
                    )
                out_pseudo.scheme = Optional(val^)
                return
            if _bytes_eq_static(n_sp, ":authority"):
                if Bool(out_pseudo.authority):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR, "duplicate :authority"
                    )
                out_pseudo.authority = Optional(val^)
                return
            if _bytes_eq_static(n_sp, ":path"):
                if Bool(out_pseudo.path):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR, "duplicate :path"
                    )
                out_pseudo.path = Optional(val^)
                return
            if _bytes_eq_static(n_sp, ":status"):
                if Bool(out_pseudo.status):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR, "duplicate :status"
                    )
                out_pseudo.status = Optional(val^)
                return
            if _bytes_eq_static(n_sp, ":protocol"):
                if Bool(out_pseudo.protocol):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR, "duplicate :protocol"
                    )
                if validate_h2_rules and not _is_valid_h2_tchar_token(v_sp):
                    raise HttpError.simple(
                        HttpErrorCode.PROTOCOL_ERROR,
                        "invalid :protocol pseudo-header token",
                    )
                out_pseudo.protocol = Optional(val^)
                return
            raise HttpError.simple(
                HttpErrorCode.PROTOCOL_ERROR, "unknown HTTP/2 pseudo-header"
            )

        saw_regular = True
        if validate_h2_rules:
            if id == HeaderId.CUSTOM and not _is_valid_h2_regular_name(n_sp):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "invalid or uppercase HTTP/2 header name",
                )
            if _is_forbidden_h2_connection_header(id):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "connection-specific header forbidden in HTTP/2",
                )
            if id == HeaderId.TE and not _bytes_eq_static(v_sp, "trailers"):
                raise HttpError.simple(
                    HttpErrorCode.PROTOCOL_ERROR,
                    "HTTP/2 TE header may only have value 'trailers'",
                )

        if id != HeaderId.CUSTOM:
            out_headers.append_validated(id, Bytes(), val^)
        else:
            out_headers.append_validated(HeaderId.CUSTOM, name^, val^)

    def decode_into(
        mut self,
        block: Span[UInt8, _],
        mut out_pseudo: HpackPseudoHeaders,
        mut out_headers: HeaderMap,
        validate_h2_rules: Bool = True,
    ) raises HttpError:
        """Decodes an HPACK header block into `out_pseudo` + `out_headers` (steady-state 0 allocs).
        """
        out_pseudo.clear()
        out_headers.clear()
        self.scratch.clear()

        var pos = 0
        var n = len(block)
        var saw_first_header = False
        var saw_regular = False
        var list_size = 0

        while pos < n:
            var b = block[pos]
            if (b & UInt8(0x80)) != 0:
                # Indexed Header Field (1xxxxxxx)
                saw_first_header = True
                var idx = _decode_int(block, pos, 7)
                var tup = self._lookup_indexed(idx)
                var id = tup[0]
                var name = tup[1].copy()
                var val = tup[2].copy()
                var name_len = (
                    len(name) if id
                    == HeaderId.CUSTOM else id.as_static_string().byte_length()
                )
                list_size += 32 + name_len + len(val)
                if list_size > self.max_header_list_size:
                    raise HttpError(
                        code=HttpErrorCode.HEADER_TOO_LARGE,
                        h2_error=Optional(H2ErrorCode.ENHANCE_YOUR_CALM),
                        message=(
                            "decoded header list exceeds"
                            " SETTINGS_MAX_HEADER_LIST_SIZE"
                        ),
                    )
                self._emit_decoded_field(
                    id,
                    name^,
                    val^,
                    out_pseudo,
                    out_headers,
                    saw_regular,
                    validate_h2_rules,
                )
            elif (b & UInt8(0xE0)) == UInt8(0x20):
                # Dynamic Table Size Update (001xxxxx)
                if saw_first_header:
                    raise HttpError.simple(
                        HttpErrorCode.COMPRESSION_ERROR,
                        "HPACK dynamic table size update after header field",
                    )
                var new_max = _decode_int(block, pos, 5)
                self.dyn_table.set_max_size(new_max)
            else:
                # Literal Header Field
                saw_first_header = True
                var add_to_dyn: Bool
                var prefix_bits: Int
                if (b & UInt8(0xC0)) == UInt8(0x40):
                    add_to_dyn = True
                    prefix_bits = 6
                else:
                    add_to_dyn = False
                    prefix_bits = 4
                var name_idx = _decode_int(block, pos, prefix_bits)
                var id: HeaderId
                var name: Bytes
                if name_idx > 0:
                    var nt = self._lookup_name_only(name_idx)
                    id = nt[0]
                    name = nt[1].copy()
                else:
                    name = self._decode_string(block, pos)
                    if validate_h2_rules:
                        var n_sp = name.as_span()
                        if len(n_sp) == 0:
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "empty HPACK header name",
                            )
                        if n_sp[0] != UInt8(
                            ord(":")
                        ) and not _is_valid_h2_regular_name(n_sp):
                            raise HttpError.simple(
                                HttpErrorCode.PROTOCOL_ERROR,
                                "invalid or uppercase HPACK header name",
                            )
                    id = HeaderId.from_span(name.as_span())
                    if id != HeaderId.CUSTOM:
                        name = Bytes()
                var val = self._decode_string(block, pos)
                var name_len = (
                    len(name) if id
                    == HeaderId.CUSTOM else id.as_static_string().byte_length()
                )
                list_size += 32 + name_len + len(val)
                if list_size > self.max_header_list_size:
                    raise HttpError(
                        code=HttpErrorCode.HEADER_TOO_LARGE,
                        h2_error=Optional(H2ErrorCode.ENHANCE_YOUR_CALM),
                        message=(
                            "decoded header list exceeds"
                            " SETTINGS_MAX_HEADER_LIST_SIZE"
                        ),
                    )
                if add_to_dyn:
                    self.dyn_table.insert(id, name.copy(), val.copy())
                self._emit_decoded_field(
                    id,
                    name^,
                    val^,
                    out_pseudo,
                    out_headers,
                    saw_regular,
                    validate_h2_rules,
                )

    def decode_raw_list(
        mut self, block: Span[UInt8, _]
    ) raises HttpError -> List[Tuple[Bytes, Bytes]]:
        """Decodes an HPACK block into an ordered list of `(name, value)` pairs.
        """
        self.scratch.clear()
        var out = List[Tuple[Bytes, Bytes]]()
        var pos = 0
        var n = len(block)
        var saw_first_header = False
        var list_size = 0

        while pos < n:
            var b = block[pos]
            if (b & UInt8(0x80)) != 0:
                saw_first_header = True
                var idx = _decode_int(block, pos, 7)
                var tup = self._lookup_indexed(idx)
                var id = tup[0]
                var name = tup[1].copy()
                var val = tup[2].copy()
                if id != HeaderId.CUSTOM:
                    name = id.as_static_bytes()
                list_size += 32 + len(name) + len(val)
                if list_size > self.max_header_list_size:
                    raise HttpError(
                        code=HttpErrorCode.HEADER_TOO_LARGE,
                        h2_error=Optional(H2ErrorCode.ENHANCE_YOUR_CALM),
                        message=(
                            "decoded header list exceeds"
                            " SETTINGS_MAX_HEADER_LIST_SIZE"
                        ),
                    )
                out.append((name^, val^))
            elif (b & UInt8(0xE0)) == UInt8(0x20):
                if saw_first_header:
                    raise HttpError.simple(
                        HttpErrorCode.COMPRESSION_ERROR,
                        "HPACK dynamic table size update after header field",
                    )
                var new_max = _decode_int(block, pos, 5)
                self.dyn_table.set_max_size(new_max)
            else:
                saw_first_header = True
                var add_to_dyn: Bool
                var prefix_bits: Int
                if (b & UInt8(0xC0)) == UInt8(0x40):
                    add_to_dyn = True
                    prefix_bits = 6
                else:
                    add_to_dyn = False
                    prefix_bits = 4
                var name_idx = _decode_int(block, pos, prefix_bits)
                var id: HeaderId
                var name: Bytes
                if name_idx > 0:
                    var nt = self._lookup_name_only(name_idx)
                    id = nt[0]
                    name = (
                        id.as_static_bytes() if id
                        != HeaderId.CUSTOM else nt[1].copy()
                    )
                else:
                    name = self._decode_string(block, pos)
                    id = HeaderId.from_span(name.as_span())
                var val = self._decode_string(block, pos)
                list_size += 32 + len(name) + len(val)
                if list_size > self.max_header_list_size:
                    raise HttpError(
                        code=HttpErrorCode.HEADER_TOO_LARGE,
                        h2_error=Optional(H2ErrorCode.ENHANCE_YOUR_CALM),
                        message=(
                            "decoded header list exceeds"
                            " SETTINGS_MAX_HEADER_LIST_SIZE"
                        ),
                    )
                if add_to_dyn:
                    self.dyn_table.insert(id, name.copy(), val.copy())
                out.append((name^, val^))
        return out^


# ===-----------------------------------------------------------------------===#
# HpackEncoder
# ===-----------------------------------------------------------------------===#


struct HpackEncoder(Defaultable, Deinitable, Movable):
    """RFC 7541 HPACK encoder writing directly into caller-supplied `BytesMut`.
    """

    var dyn_table: HpackDynamicTable
    var use_huffman: Bool
    var use_dynamic_table: Bool
    var pending_min_size_update: Optional[Int]
    var pending_size_update: Optional[Int]
    var _date_slab: BytesMut

    def __init__(out self):
        self.dyn_table = HpackDynamicTable()
        self.use_huffman = True
        self.use_dynamic_table = True
        self.pending_min_size_update = None
        self.pending_size_update = None
        self._date_slab = BytesMut(capacity=512)

    def __init__(
        out self,
        *,
        max_table_size: Int,
        use_huffman: Bool = True,
        use_dynamic_table: Bool = True,
    ):
        self.dyn_table = HpackDynamicTable(
            max_size=max_table_size, protocol_max_size=max_table_size
        )
        self.use_huffman = use_huffman
        self.use_dynamic_table = use_dynamic_table
        self.pending_min_size_update = None
        self.pending_size_update = None
        self._date_slab = BytesMut(capacity=512)

    def reset(mut self):
        self.dyn_table.clear()
        self.pending_min_size_update = None
        self.pending_size_update = None

    def set_max_table_size(mut self, new_max: Int) raises HttpError:
        self.dyn_table.set_max_size(new_max)
        var sz = self.dyn_table.max_size
        if case .some(prev_min) = self.pending_min_size_update:
            if sz < prev_min:
                self.pending_min_size_update = Optional(sz)
        else:
            self.pending_min_size_update = Optional(sz)
        self.pending_size_update = Optional(sz)

    def _flush_pending_size_update(mut self, mut dst: BytesMut):
        if case .some(final_sz) = self.pending_size_update:
            if case .some(min_sz) = self.pending_min_size_update:
                if min_sz < final_sz:
                    _encode_int(dst, 5, UInt8(0x20), min_sz)
            _encode_int(dst, 5, UInt8(0x20), final_sz)
            self.pending_min_size_update = None
            self.pending_size_update = None

    def _encode_str(
        self,
        mut dst: BytesMut,
        data: Span[UInt8, _],
        lowercase: Bool = False,
    ):
        var n = len(data)
        if n == 0:
            dst.push(UInt8(0))
            return
        if self.use_huffman and not lowercase:
            var hlen = hpack_huffman_encoded_len(data)
            if hlen < n:
                _encode_int(dst, 7, UInt8(0x80), hlen)
                hpack_huffman_encode(data, dst)
                return
        _encode_int(dst, 7, UInt8(0x00), n)
        if lowercase:
            dst.reserve(n)
            var start = len(dst)
            dst.set_len(start + n)
            var out_sp = dst.as_mut_span().unsafe_subspan(
                offset=start, length=n
            )
            ascii_tolower_simd(out_sp, data)
        else:
            dst.extend(data)

    def _find_best_match(
        self, id: HeaderId, name: Span[UInt8, _], value: Span[UInt8, _]
    ) -> Tuple[Int, Bool]:
        var st = hpack_static_find(id, name, value)
        if st[1]:
            return st
        var dt = self.dyn_table.find(id, name, value)
        if dt[1]:
            return dt
        if st[0] != 0:
            return st
        return dt

    @staticmethod
    def _is_sensitive(id: HeaderId, val_len: Int) -> Bool:
        return (
            id == HeaderId.AUTHORIZATION
            or id == HeaderId.PROXY_AUTHORIZATION
            or id == HeaderId.SET_COOKIE
            or (id == HeaderId.COOKIE and val_len < 20)
        )

    def encode_field_bytes(
        mut self,
        id: HeaderId,
        var name: Bytes,
        var value: Bytes,
        mut dst: BytesMut,
        lowercase_name: Bool = False,
    ):
        """Encodes one header field into `dst` (0 allocs for static/exact/already-owned `Bytes`).
        """
        self._flush_pending_size_update(dst)
        var eff_name = name^
        if lowercase_name and id == HeaderId.CUSTOM:
            var raw_sp = eff_name.as_span()
            var has_upper = False
            for k in range(len(raw_sp)):
                if raw_sp[k] >= UInt8(ord("A")) and raw_sp[k] <= UInt8(
                    ord("Z")
                ):
                    has_upper = True
                    break
            if has_upper:
                var bm = BytesMut(capacity=len(raw_sp))
                bm.set_len(len(raw_sp))
                ascii_tolower_simd(bm.as_mut_span(), raw_sp)
                eff_name = bm^.freeze()
        var n_sp = (
            eff_name.as_span() if id
            == HeaderId.CUSTOM else id.as_static_string().as_bytes()
        )
        var v_sp = value.as_span()

        var m = self._find_best_match(id, n_sp, v_sp)
        var idx = m[0]
        var exact = m[1]
        if exact and idx > 0:
            _encode_int(dst, 7, UInt8(0x80), idx)
            return

        var never_idx = Self._is_sensitive(id, len(v_sp))
        var should_index = (
            self.use_dynamic_table
            and not never_idx
            and (32 + len(n_sp) + len(v_sp) <= self.dyn_table.max_size)
        )

        if should_index:
            _encode_int(dst, 6, UInt8(0x40), idx)
        elif never_idx:
            _encode_int(dst, 4, UInt8(0x10), idx)
        else:
            _encode_int(dst, 4, UInt8(0x00), idx)

        if idx == 0:
            self._encode_str(dst, n_sp, lowercase=False)
        self._encode_str(dst, v_sp, lowercase=False)

        if should_index:
            self.dyn_table.insert(id, eff_name^, value^)

    def encode_field_static(
        mut self,
        name: StaticString,
        value: Span[UInt8, _],
        mut dst: BytesMut,
    ):
        var n_sp = name.as_bytes()
        var id = HeaderId.from_span(n_sp)
        self._flush_pending_size_update(dst)
        var m = self._find_best_match(id, n_sp, value)
        var idx = m[0]
        var exact = m[1]
        if exact and idx > 0:
            _encode_int(dst, 7, UInt8(0x80), idx)
            return
        var never_idx = Self._is_sensitive(id, len(value))
        var should_index = (
            self.use_dynamic_table
            and not never_idx
            and (32 + len(n_sp) + len(value) <= self.dyn_table.max_size)
        )
        if should_index:
            _encode_int(dst, 6, UInt8(0x40), idx)
        elif never_idx:
            _encode_int(dst, 4, UInt8(0x10), idx)
        else:
            _encode_int(dst, 4, UInt8(0x00), idx)
        if idx == 0:
            self._encode_str(dst, n_sp, lowercase=True)
        self._encode_str(dst, value, lowercase=False)
        if should_index:
            self.dyn_table.insert(
                id,
                Bytes() if id != HeaderId.CUSTOM else Bytes.from_static(name),
                Bytes.copy_from(value),
            )

    def encode_pseudo_span(
        mut self,
        name: StaticString,
        value: Span[UInt8, _],
        mut dst: BytesMut,
    ):
        """Encodes a pseudo-header without allocating when static/no-dyn-insert.
        """
        self._flush_pending_size_update(dst)
        var n_sp = name.as_bytes()
        var m = self._find_best_match(HeaderId.CUSTOM, n_sp, value)
        var idx = m[0]
        var exact = m[1]
        if exact and idx > 0:
            _encode_int(dst, 7, UInt8(0x80), idx)
            return
        # Without indexing for dynamic pseudo values (zero alloc)
        _encode_int(dst, 4, UInt8(0x00), idx)
        if idx == 0:
            self._encode_str(dst, n_sp, lowercase=False)
        self._encode_str(dst, value, lowercase=False)

    def encode_headers_map(mut self, headers: HeaderMap, mut dst: BytesMut):
        var n = len(headers)
        for i in range(n):
            ref e = headers[i]
            if _is_forbidden_h2_connection_header(e.id):
                continue
            self.encode_field_bytes(
                e.id,
                e.name.copy(),
                e.value.copy(),
                dst,
                lowercase_name=(e.id == HeaderId.CUSTOM),
            )

    def encode_request(
        mut self,
        req: Request,
        is_https: Bool,
        mut dst: BytesMut,
        auto_content_length: Bool = True,
    ):
        """Encodes an HTTP/2 `Request` (pseudo-headers + regular headers) into `dst`.
        """
        dst.reserve(256)
        self.encode_pseudo_span(":method", req.method.as_span(), dst)
        if req.method.is_connect():
            if case .some(proto_ptr) = req.extensions.get[
                H2ExtendedConnectProtocol
            ]():
                # RFC 8441 Extended CONNECT: :method, :protocol, :scheme, :path, :authority
                self.encode_pseudo_span(":protocol", proto_ptr[].as_span(), dst)
                var scheme_sp = req.uri.scheme_span()
                if len(scheme_sp) > 0:
                    self.encode_pseudo_span(":scheme", scheme_sp, dst)
                elif is_https:
                    self.encode_pseudo_span(
                        ":scheme", StringSpan("https").as_bytes(), dst
                    )
                else:
                    self.encode_pseudo_span(
                        ":scheme", StringSpan("http").as_bytes(), dst
                    )
                var pq = req.uri.path_and_query()
                self.encode_pseudo_span(":path", pq.as_span(), dst)
                var auth = req.uri.authority()
                if len(auth) > 0:
                    self.encode_pseudo_span(":authority", auth.as_span(), dst)
                elif case .some(host_sp) = req.headers.get_span(HeaderId.HOST):
                    self.encode_pseudo_span(":authority", host_sp, dst)
            else:
                var auth = req.uri.authority()
                if len(auth) > 0:
                    self.encode_pseudo_span(":authority", auth.as_span(), dst)
                else:
                    self.encode_pseudo_span(
                        ":authority", req.uri.raw_span(), dst
                    )
        else:
            var scheme_sp = req.uri.scheme_span()
            if len(scheme_sp) > 0:
                self.encode_pseudo_span(":scheme", scheme_sp, dst)
            elif is_https:
                self.encode_pseudo_span(
                    ":scheme", StringSpan("https").as_bytes(), dst
                )
            else:
                self.encode_pseudo_span(
                    ":scheme", StringSpan("http").as_bytes(), dst
                )
            var pq = req.uri.path_and_query()
            self.encode_pseudo_span(":path", pq.as_span(), dst)
            var auth = req.uri.authority()
            if len(auth) > 0:
                self.encode_pseudo_span(":authority", auth.as_span(), dst)
            elif case .some(host_sp) = req.headers.get_span(HeaderId.HOST):
                self.encode_pseudo_span(":authority", host_sp, dst)

        for i in range(len(req.headers)):
            ref e = req.headers[i]
            if (
                _is_forbidden_h2_connection_header(e.id)
                or e.id == HeaderId.HOST
            ):
                continue
            self.encode_field_bytes(
                e.id,
                e.name.copy(),
                e.value.copy(),
                dst,
                lowercase_name=(e.id == HeaderId.CUSTOM),
            )

        if (
            auto_content_length
            and not req.method.is_connect()
            and not req.headers.contains(HeaderId.CONTENT_LENGTH)
        ):
            if case .some(known) = req.body.known_len():
                if known > 0 or req.method.may_have_body():
                    self._encode_uint_header(
                        HeaderId.CONTENT_LENGTH, known, dst
                    )

    @inline(.always)
    def encode_response(
        mut self,
        resp: Response,
        mut dst: BytesMut,
        is_head_request: Bool = False,
        auto_content_length: Bool = True,
    ):
        self._encode_response_impl(
            resp,
            dst,
            is_head_request,
            Span[UInt8, ImmStaticOrigin](),
            auto_content_length,
        )

    @inline(.always)
    def encode_response(
        mut self,
        resp: Response,
        mut dst: BytesMut,
        *,
        date_value: Optional[Span[UInt8, _]],
        is_head_request: Bool = False,
        auto_content_length: Bool = True,
    ):
        if case .some(dv) = date_value:
            self._encode_response_impl(
                resp, dst, is_head_request, dv, auto_content_length
            )
        else:
            self._encode_response_impl(
                resp,
                dst,
                is_head_request,
                Span[UInt8, ImmStaticOrigin](),
                auto_content_length,
            )

    def _encode_response_impl(
        mut self,
        resp: Response,
        mut dst: BytesMut,
        is_head_request: Bool,
        date_value: Span[UInt8, _],
        auto_content_length: Bool,
    ):
        """Encodes an HTTP/2 `Response` (`:status` + headers + optional `Date` + `Content-Length`).
        """
        dst.reserve(256)
        var code = resp.status.as_u16()
        var sbuf = Array[UInt8, 3](fill=UInt8(0))
        sbuf[0] = UInt8(ord("0")) + UInt8(code // 100)
        sbuf[1] = UInt8(ord("0")) + UInt8((code // 10) % 10)
        sbuf[2] = UInt8(ord("0")) + UInt8(code % 10)
        self.encode_pseudo_span(":status", Span(sbuf), dst)

        self.encode_headers_map(resp.headers, dst)

        if len(date_value) > 0:
            if not resp.headers.contains(HeaderId.DATE):
                self._flush_pending_size_update(dst)
                var dt = self.dyn_table.find(
                    HeaderId.DATE, "date".as_bytes(), date_value
                )
                if dt[1]:
                    # Dynamic table exact hit: 1-byte indexed header!
                    _encode_int(dst, 7, UInt8(0x80), dt[0])
                elif (
                    self.use_dynamic_table
                    and self.dyn_table.max_size >= 36 + len(date_value)
                ):
                    # Static index 33 = date; incrementally index using pre-allocated slab
                    _encode_int(dst, 6, UInt8(0x40), 33)
                    self._encode_str(dst, date_value, lowercase=False)
                    self._date_slab.reserve(len(date_value))
                    self._date_slab.extend(date_value)
                    var cached_val = self._date_slab.split().freeze()
                    self.dyn_table.insert(HeaderId.DATE, Bytes(), cached_val^)
                else:
                    # Static index 33 = date, literal without indexing
                    _encode_int(dst, 4, UInt8(0x00), 33)
                    self._encode_str(dst, date_value, lowercase=False)

        if (
            auto_content_length
            and not resp.status.must_omit_body()
            and not resp.headers.contains(HeaderId.CONTENT_LENGTH)
        ):
            if case .some(known) = resp.body.known_len():
                if known > 0 or not is_head_request:
                    self._encode_uint_header(
                        HeaderId.CONTENT_LENGTH, known, dst
                    )

    def _encode_uint_header(self, id: HeaderId, val: Int, mut dst: BytesMut):
        var buf = Array[UInt8, 24](fill=UInt8(0))
        var idx: Int
        if val == 0:
            buf[0] = UInt8(ord("0"))
            idx = 1
        else:
            var rev = Array[UInt8, 24](fill=UInt8(0))
            var v = val
            var rlen = 0
            while v > 0:
                rev[rlen] = UInt8(ord("0")) + UInt8(v % 10)
                v //= 10
                rlen += 1
            for i in range(rlen):
                buf[i] = rev[rlen - 1 - i]
            idx = rlen
        var sp = Span(buf).unsafe_subspan(offset=0, length=idx)
        var st = hpack_static_find(id, id.as_static_string().as_bytes(), sp)
        _encode_int(dst, 4, UInt8(0x00), st[0])
        self._encode_str(dst, sp, lowercase=False)
