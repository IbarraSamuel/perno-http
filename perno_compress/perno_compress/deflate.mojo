"""Pure-Mojo RFC 1951 DEFLATE, RFC 1952 gzip, RFC 1950 zlib, RFC 7692 sync-flush, and CRC-32/Adler-32.

Zero `dlopen` / zero native C library dependencies:
  - Slicing-by-8 IEEE CRC-32 (`crc32`, `crc32_update`, `Crc32`)
  - Deferred-modulo RFC 1950 Adler-32 (`adler32`, `adler32_update`, `Adler32`)
  - Reusable shard-local `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`,
    `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder` (`alloc_spy == 0` steady state,
    incremental `DecompressionLimits` on every output byte/chunk)
  - RFC 7692 `permessage-deflate` streaming codecs `RawDeflateStreamEncoder` and
    `RawDeflateStreamDecoder` with `Z_SYNC_FLUSH` (`00 00 FF FF` strip/append)
    and optional 32 KiB sliding-window context takeover (`alloc_spy == 0`).
"""

from std.builtin.globals import global_constant
from std.collections import Array, List, Span
from std.memory import unsafe_memcpy, unsafe_memmove

from perno.bytes import Bytes, BytesMut
from perno.spi import Send, Sync
from perno_compress.error import (
    CompressError,
    DecompressionLimits,
    check_decompression_limits,
)


comptime DEFLATE_DEFAULT_LEVEL: Int = 6


# ===-----------------------------------------------------------------------===#
# Checksums: Slicing-by-8 IEEE CRC-32 & Adler-32
# ===-----------------------------------------------------------------------===#


def _build_crc32_tables() -> Array[UInt32, 2048]:
    var tables = Array[UInt32, 2048](fill=UInt32(0))
    for i in range(256):
        var c = UInt32(i)
        for _ in range(8):
            if (c & UInt32(1)) != 0:
                c = UInt32(0xEDB88320) ^ (c >> UInt32(1))
            else:
                c = c >> UInt32(1)
        tables[i] = c
    for t in range(1, 8):
        var prev_base = (t - 1) * 256
        var cur_base = t * 256
        for i in range(256):
            var c = tables[prev_base + i]
            tables[cur_base + i] = tables[Int(c & UInt32(0xFF))] ^ (
                c >> UInt32(8)
            )
    return tables^


comptime _CRC32_TABLES: Array[UInt32, 2048] = _build_crc32_tables()


@inline(.always)
def crc32_update(seed: UInt32, data: Span[UInt8, _]) -> UInt32:
    """Updates an IEEE CRC-32 state using slicing-by-8."""
    ref tbl = global_constant[_CRC32_TABLES]()
    var crc = ~seed
    var n = len(data)
    var i = 0
    while i + 8 <= n:
        var lo = (
            UInt32(data[i])
            | (UInt32(data[i + 1]) << UInt32(8))
            | (UInt32(data[i + 2]) << UInt32(16))
            | (UInt32(data[i + 3]) << UInt32(24))
        ) ^ crc
        var hi = (
            UInt32(data[i + 4])
            | (UInt32(data[i + 5]) << UInt32(8))
            | (UInt32(data[i + 6]) << UInt32(16))
            | (UInt32(data[i + 7]) << UInt32(24))
        )
        crc = (
            tbl[7 * 256 + Int(lo & UInt32(0xFF))]
            ^ tbl[6 * 256 + Int((lo >> UInt32(8)) & UInt32(0xFF))]
            ^ tbl[5 * 256 + Int((lo >> UInt32(16)) & UInt32(0xFF))]
            ^ tbl[4 * 256 + Int((lo >> UInt32(24)) & UInt32(0xFF))]
            ^ tbl[3 * 256 + Int(hi & UInt32(0xFF))]
            ^ tbl[2 * 256 + Int((hi >> UInt32(8)) & UInt32(0xFF))]
            ^ tbl[1 * 256 + Int((hi >> UInt32(16)) & UInt32(0xFF))]
            ^ tbl[Int((hi >> UInt32(24)) & UInt32(0xFF))]
        )
        i += 8
    while i < n:
        crc = tbl[Int((crc ^ UInt32(data[i])) & UInt32(0xFF))] ^ (
            crc >> UInt32(8)
        )
        i += 1
    return ~crc


@inline(.always)
def crc32(data: Span[UInt8, _]) -> UInt32:
    """Computes IEEE CRC-32 over `data`."""
    return crc32_update(UInt32(0), data)


struct Crc32(
    Copyable, Defaultable, Movable, Send, Sync, TrivialRegisterPassable
):
    """Incremental IEEE CRC-32 accumulator."""

    var _state: UInt32

    @inline(.always)
    def __init__(out self):
        self._state = UInt32(0)

    @inline(.always)
    def update(mut self, data: Span[UInt8, _]):
        self._state = crc32_update(self._state, data)

    @inline(.always)
    def update_byte(mut self, b: UInt8):
        ref tbl = global_constant[_CRC32_TABLES]()
        var crc = ~self._state
        crc = tbl[Int((crc ^ UInt32(b)) & UInt32(0xFF))] ^ (crc >> UInt32(8))
        self._state = ~crc

    @inline(.always)
    def finalize(self) -> UInt32:
        return self._state

    @inline(.always)
    def reset(mut self):
        self._state = UInt32(0)


@inline(.always)
def adler32_update(seed: UInt32, data: Span[UInt8, _]) -> UInt32:
    """Updates an RFC 1950 Adler-32 checksum with deferred modulo batching."""
    comptime BASE: UInt32 = 65521
    comptime NMAX: Int = 5552
    var s1 = seed & UInt32(0xFFFF)
    var s2 = (seed >> UInt32(16)) & UInt32(0xFFFF)
    var n = len(data)
    var i = 0
    while i < n:
        var end = i + NMAX
        if end > n:
            end = n
        while i < end:
            s1 += UInt32(data[i])
            s2 += s1
            i += 1
        s1 %= BASE
        s2 %= BASE
    return (s2 << UInt32(16)) | s1


@inline(.always)
def adler32(data: Span[UInt8, _]) -> UInt32:
    """Computes RFC 1950 Adler-32 over `data`."""
    return adler32_update(UInt32(1), data)


struct Adler32(
    Copyable, Defaultable, Movable, Send, Sync, TrivialRegisterPassable
):
    """Incremental RFC 1950 Adler-32 accumulator."""

    var _state: UInt32

    @inline(.always)
    def __init__(out self):
        self._state = UInt32(1)

    @inline(.always)
    def update(mut self, data: Span[UInt8, _]):
        self._state = adler32_update(self._state, data)

    @inline(.always)
    def finalize(self) -> UInt32:
        return self._state

    @inline(.always)
    def reset(mut self):
        self._state = UInt32(1)


# ===-----------------------------------------------------------------------===#
# RFC 1951 Tables & Bit Helpers
# ===-----------------------------------------------------------------------===#


comptime _CL_ORDER = [
    16,
    17,
    18,
    0,
    8,
    7,
    9,
    6,
    10,
    5,
    11,
    4,
    12,
    3,
    13,
    2,
    14,
    1,
    15,
]

comptime _LEN_BASE = [
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    13,
    15,
    17,
    19,
    23,
    27,
    31,
    35,
    43,
    51,
    59,
    67,
    83,
    99,
    115,
    131,
    163,
    195,
    227,
    258,
]

comptime _LEN_EXTRA = [
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    1,
    1,
    1,
    1,
    2,
    2,
    2,
    2,
    3,
    3,
    3,
    3,
    4,
    4,
    4,
    4,
    5,
    5,
    5,
    5,
    0,
]

comptime _DIST_BASE = [
    1,
    2,
    3,
    4,
    5,
    7,
    9,
    13,
    17,
    25,
    33,
    49,
    65,
    97,
    129,
    193,
    257,
    385,
    513,
    769,
    1025,
    1537,
    2049,
    3073,
    4097,
    6145,
    8193,
    12289,
    16385,
    24577,
]

comptime _DIST_EXTRA = [
    0,
    0,
    0,
    0,
    1,
    1,
    2,
    2,
    3,
    3,
    4,
    4,
    5,
    5,
    6,
    6,
    7,
    7,
    8,
    8,
    9,
    9,
    10,
    10,
    11,
    11,
    12,
    12,
    13,
    13,
]


@inline(.always)
def _bit_reverse(code: UInt32, bits: Int) -> UInt32:
    var res: UInt32 = 0
    var c = code
    for _ in range(bits):
        res = (res << UInt32(1)) | (c & UInt32(1))
        c >>= UInt32(1)
    return res


@inline(.always)
def _write_u16_le(mut out: BytesMut, v: UInt16):
    out.push(UInt8(v & UInt16(0xFF)))
    out.push(UInt8((v >> UInt16(8)) & UInt16(0xFF)))


@inline(.always)
def _write_u32_le(mut out: BytesMut, v: UInt32):
    out.push(UInt8(v & UInt32(0xFF)))
    out.push(UInt8((v >> UInt32(8)) & UInt32(0xFF)))
    out.push(UInt8((v >> UInt32(16)) & UInt32(0xFF)))
    out.push(UInt8((v >> UInt32(24)) & UInt32(0xFF)))


@inline(.always)
def _write_u32_be(mut out: BytesMut, v: UInt32):
    out.push(UInt8((v >> UInt32(24)) & UInt32(0xFF)))
    out.push(UInt8((v >> UInt32(16)) & UInt32(0xFF)))
    out.push(UInt8((v >> UInt32(8)) & UInt32(0xFF)))
    out.push(UInt8(v & UInt32(0xFF)))


struct _BitSink(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    """Zero-allocation bit accumulator writing directly into a caller `BytesMut`.
    """

    var bitbuf: UInt64
    var bitcnt: Int

    @inline(.always)
    def __init__(out self):
        self.bitbuf = 0
        self.bitcnt = 0

    @inline(.always)
    def reset(mut self):
        self.bitbuf = 0
        self.bitcnt = 0

    @inline(.always)
    def _flush_bytes(mut self, mut out: BytesMut):
        while self.bitcnt >= 8:
            out.push(UInt8(self.bitbuf & UInt64(0xFF)))
            self.bitbuf >>= UInt64(8)
            self.bitcnt -= 8

    @inline(.always)
    def write_bits(mut self, val: UInt32, n: Int, mut out: BytesMut):
        if n <= 0:
            return
        self.bitbuf |= UInt64(val) << UInt64(self.bitcnt)
        self.bitcnt += n
        self._flush_bytes(out)

    @inline(.always)
    def align_byte(mut self, mut out: BytesMut):
        if self.bitcnt > 0:
            out.push(UInt8(self.bitbuf & UInt64(0xFF)))
            self.bitbuf = 0
            self.bitcnt = 0


# ===-----------------------------------------------------------------------===#
# Canonical Huffman Decode Table (9-bit LUT + Peek-Before-Consume Streaming)
# ===-----------------------------------------------------------------------===#


comptime _HUFF_MAX_BITS: Int = 15
comptime _HUFF_LUT_BITS: Int = 9
comptime _HUFF_LUT_SIZE: Int = 1 << _HUFF_LUT_BITS
comptime _HUFF_MAX_SYMS: Int = 288


struct _HuffDecodeTable(Copyable, Defaultable, Deinitable, Movable):
    var lut: Array[UInt32, _HUFF_LUT_SIZE]
    var counts: Array[Int32, 16]
    var first_code: Array[Int32, 16]
    var first_sym: Array[Int32, 16]
    var syms: Array[UInt16, _HUFF_MAX_SYMS]
    var num_active: Int
    var max_bits: Int

    def __init__(out self):
        self.lut = Array[UInt32, _HUFF_LUT_SIZE](fill=UInt32(0))
        self.counts = Array[Int32, 16](fill=Int32(0))
        self.first_code = Array[Int32, 16](fill=Int32(0))
        self.first_sym = Array[Int32, 16](fill=Int32(0))
        self.syms = Array[UInt16, _HUFF_MAX_SYMS](fill=UInt16(0))
        self.num_active = 0
        self.max_bits = 0

    def build(
        mut self, lengths: Span[UInt8, _], num_syms: Int
    ) raises CompressError:
        for i in range(16):
            self.counts[i] = 0
            self.first_code[i] = 0
            self.first_sym[i] = 0
        for i in range(_HUFF_LUT_SIZE):
            self.lut[i] = 0

        var active = 0
        var max_b = 0
        for s in range(num_syms):
            var l = Int(lengths[s])
            if l > _HUFF_MAX_BITS:
                raise CompressError.corrupt("huffman code length > 15")
            if l > 0:
                self.counts[l] += 1
                active += 1
                if l > max_b:
                    max_b = l
        self.num_active = active
        self.max_bits = max_b

        if active == 0:
            return

        # Validate Kraft inequality (allow incomplete single-symbol trees in RFC 1951).
        var left: Int32 = 1
        for bits in range(1, _HUFF_MAX_BITS + 1):
            left <<= 1
            left -= self.counts[bits]
            if left < 0:
                raise CompressError.corrupt("oversubscribed huffman tree")
        if left > 0 and active > 1:
            if num_syms != 19 and num_syms != 32 and num_syms != 30:
                raise CompressError.corrupt("incomplete huffman tree")

        var code: Int32 = 0
        var sym_idx: Int32 = 0
        var next_code = Array[Int32, 16](fill=Int32(0))
        var offsets = Array[Int32, 16](fill=Int32(0))
        for bits in range(1, _HUFF_MAX_BITS + 1):
            self.first_code[bits] = code
            self.first_sym[bits] = sym_idx
            next_code[bits] = code
            offsets[bits] = sym_idx
            code = (code + self.counts[bits]) << 1
            sym_idx += self.counts[bits]

        for s in range(num_syms):
            var l = Int(lengths[s])
            if l > 0:
                var pos = Int(offsets[l])
                self.syms[pos] = UInt16(s)
                offsets[l] = Int32(pos + 1)

                var c = UInt32(next_code[l])
                next_code[l] += 1
                if l <= _HUFF_LUT_BITS:
                    var rev = Int(_bit_reverse(c, l))
                    var entry = (UInt32(l) << UInt32(16)) | UInt32(s)
                    var step = 1 << l
                    var idx = rev
                    while idx < _HUFF_LUT_SIZE:
                        self.lut[idx] = entry
                        idx += step

    @inline(.always)
    def try_decode(
        self, mut bitbuf: UInt64, mut bitcnt: Int, is_eof: Bool
    ) raises CompressError -> Int:
        """Peek-before-consume decode; returns `-1` if more bits are needed."""
        if self.num_active == 0:
            raise CompressError.corrupt("empty huffman table")
        if bitcnt >= _HUFF_LUT_BITS:
            var entry = self.lut[Int(bitbuf & UInt64(_HUFF_LUT_SIZE - 1))]
            var l = Int(entry >> UInt32(16))
            if l > 0:
                bitbuf >>= UInt64(l)
                bitcnt -= l
                return Int(entry & UInt32(0xFFFF))

        var code: Int32 = 0
        var tmp = bitbuf
        var limit = self.max_bits if self.max_bits < bitcnt else bitcnt
        for bits in range(1, limit + 1):
            code = (code << 1) | Int32(tmp & UInt64(1))
            tmp >>= UInt64(1)
            var cnt = self.counts[bits]
            var fc = self.first_code[bits]
            if code >= fc and (code - fc) < cnt:
                bitbuf >>= UInt64(bits)
                bitcnt -= bits
                var idx = Int(self.first_sym[bits] + (code - fc))
                return Int(self.syms[idx])
        if bitcnt >= self.max_bits or is_eof:
            raise CompressError.corrupt("invalid huffman code")
        return -1


def _assign_canonical_codes[
    N: Int
](lengths: Span[UInt8, _], num_syms: Int, mut out_codes: Array[UInt32, N]):
    var bl_count = Array[UInt32, 16](fill=UInt32(0))
    for i in range(num_syms):
        out_codes[i] = 0
        var l = Int(lengths[i])
        if l > 0:
            bl_count[l] += 1

    var next_code = Array[UInt32, 16](fill=UInt32(0))
    var code: UInt32 = 0
    for bits in range(1, 16):
        code = (code + bl_count[bits - 1]) << UInt32(1)
        next_code[bits] = code

    for i in range(num_syms):
        var l = Int(lengths[i])
        if l > 0:
            out_codes[i] = _bit_reverse(next_code[l], l)
            next_code[l] += 1


def _build_fixed_lit_table() -> _HuffDecodeTable:
    var lit_lens = Array[UInt8, 288](fill=UInt8(0))
    for i in range(0, 144):
        lit_lens[i] = 8
    for i in range(144, 256):
        lit_lens[i] = 9
    for i in range(256, 280):
        lit_lens[i] = 7
    for i in range(280, 288):
        lit_lens[i] = 8
    var lt = _HuffDecodeTable()
    try:
        lt.build(Span(lit_lens), 288)
    except:
        pass
    return lt^


def _build_fixed_dist_table() -> _HuffDecodeTable:
    var dist_lens = Array[UInt8, 32](fill=UInt8(5))
    var dt = _HuffDecodeTable()
    try:
        dt.build(Span(dist_lens), 32)
    except:
        pass
    return dt^


comptime _FIXED_LIT_TABLE: _HuffDecodeTable = _build_fixed_lit_table()
comptime _FIXED_DIST_TABLE: _HuffDecodeTable = _build_fixed_dist_table()


def _build_fixed_enc_lens() -> Array[UInt8, 288]:
    var fix_lens = Array[UInt8, 288](fill=UInt8(0))
    for i in range(0, 144):
        fix_lens[i] = 8
    for i in range(144, 256):
        fix_lens[i] = 9
    for i in range(256, 280):
        fix_lens[i] = 7
    for i in range(280, 288):
        fix_lens[i] = 8
    return fix_lens^


def _build_fixed_enc_codes() -> Array[UInt32, 288]:
    var fix_lens = _build_fixed_enc_lens()
    var fix_codes = Array[UInt32, 288](fill=UInt32(0))
    _assign_canonical_codes(Span(fix_lens), 288, fix_codes)
    return fix_codes^


comptime _FIXED_ENC_LENS: Array[UInt8, 288] = _build_fixed_enc_lens()
comptime _FIXED_ENC_CODES: Array[UInt32, 288] = _build_fixed_enc_codes()


# ===-----------------------------------------------------------------------===#
# Streaming RFC 1951 Inflater Core (`_InflateCore`, 32 KiB Sliding Window)
# ===-----------------------------------------------------------------------===#


comptime _LZ_WINDOW: Int = 32768
comptime _LZ_WINDOW_MASK: Int = _LZ_WINDOW - 1

comptime _INF_BLOCK_HDR: UInt8 = 0
comptime _INF_STORED_LEN: UInt8 = 1
comptime _INF_STORED_DATA: UInt8 = 2
comptime _INF_DYN_HDR: UInt8 = 3
comptime _INF_DYN_CL_LENS: UInt8 = 4
comptime _INF_DYN_CODE_LENS: UInt8 = 5
comptime _INF_DYN_REP_BITS: UInt8 = 6
comptime _INF_HUFF_LIT: UInt8 = 7
comptime _INF_HUFF_LEN_EXTRA: UInt8 = 8
comptime _INF_HUFF_DIST: UInt8 = 9
comptime _INF_HUFF_DIST_EXTRA: UInt8 = 10
comptime _INF_DONE: UInt8 = 11


struct _InflateCore(Deinitable, Movable):
    """Incremental RFC 1951 DEFLATE inflater with persistent 32 KiB sliding window.

    Zero heap allocations across `feed()` / `reset_*()` calls.
    """

    var window: List[UInt8]
    var win_pos: Int
    var win_avail: Int

    var bitbuf: UInt64
    var bitcnt: Int
    var state: UInt8
    var bfinal: Int
    var use_dyn: Bool
    var stored_rem: Int

    var hlit: Int
    var hdist: Int
    var hclen: Int
    var cl_idx: Int
    var cl_lens: Array[UInt8, 19]
    var all_lens: Array[UInt8, 320]
    var code_idx: Int
    var total_codes: Int
    var rep_sym: Int

    var match_base: Int
    var match_extra_bits: Int
    var match_len: Int
    var dist_base: Int
    var dist_extra_bits: Int

    var dyn_lt: _HuffDecodeTable
    var dyn_dt: _HuffDecodeTable
    var cl_tbl: _HuffDecodeTable

    var total_in: Int
    var total_out: Int

    def __init__(out self):
        self.window = List[UInt8]()
        self.window.resize(_LZ_WINDOW, UInt8(0))
        self.win_pos = 0
        self.win_avail = 0
        self.bitbuf = 0
        self.bitcnt = 0
        self.state = _INF_BLOCK_HDR
        self.bfinal = 0
        self.use_dyn = False
        self.stored_rem = 0
        self.hlit = 0
        self.hdist = 0
        self.hclen = 0
        self.cl_idx = 0
        self.cl_lens = Array[UInt8, 19](fill=UInt8(0))
        self.all_lens = Array[UInt8, 320](fill=UInt8(0))
        self.code_idx = 0
        self.total_codes = 0
        self.rep_sym = 0
        self.match_base = 0
        self.match_extra_bits = 0
        self.match_len = 0
        self.dist_base = 0
        self.dist_extra_bits = 0
        self.dyn_lt = _HuffDecodeTable()
        self.dyn_dt = _HuffDecodeTable()
        self.cl_tbl = _HuffDecodeTable()
        self.total_in = 0
        self.total_out = 0

    @inline(.always)
    def reset_for_next_sync_message(mut self):
        """Resets bit/block/counter state while preserving the 32 KiB LZ77 history window.
        """
        self.bitbuf = 0
        self.bitcnt = 0
        self.state = _INF_BLOCK_HDR
        self.bfinal = 0
        self.use_dyn = False
        self.stored_rem = 0
        self.hlit = 0
        self.hdist = 0
        self.hclen = 0
        self.cl_idx = 0
        self.code_idx = 0
        self.total_codes = 0
        self.rep_sym = 0
        self.total_in = 0
        self.total_out = 0

    @inline(.always)
    def reset_all(mut self):
        """Resets all stream state including the 32 KiB sliding history window.
        """
        self.win_pos = 0
        self.win_avail = 0
        self.reset_for_next_sync_message()

    @inline(.always)
    def is_done(self) -> Bool:
        return self.state == _INF_DONE

    @inline(.always)
    def _refill(mut self, data: Span[UInt8, _], mut pos: Int):
        var n = len(data)
        while self.bitcnt <= 56 and pos < n:
            self.bitbuf |= UInt64(data[pos]) << UInt64(self.bitcnt)
            pos += 1
            self.bitcnt += 8

    @inline(.always)
    def _align_byte(mut self):
        var discard = self.bitcnt & 7
        self.bitbuf >>= UInt64(discard)
        self.bitcnt -= discard

    @inline(.always)
    def _push_win_byte(mut self, b: UInt8):
        self.window[self.win_pos] = b
        self.win_pos = (self.win_pos + 1) & _LZ_WINDOW_MASK
        if self.win_avail < _LZ_WINDOW:
            self.win_avail += 1

    def feed(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits,
        is_eof: Bool = False,
        compressed_basis: Int = -1,
        count_input: Bool = True,
    ) raises CompressError -> Int:
        """Feeds `data` incrementally into the inflater; returns bytes consumed from `data`.
        """
        var n = len(data)
        if count_input and n > 0:
            self.total_in += n
            if (
                limits.max_compressed_bytes >= 0
                and self.total_in > limits.max_compressed_bytes
            ):
                raise CompressError.input_too_large(
                    "compressed input exceeds max_compressed_bytes"
                )
        var basis = compressed_basis if compressed_basis >= 0 else self.total_in

        ref fixed_lt = global_constant[_FIXED_LIT_TABLE]()
        ref fixed_dt = global_constant[_FIXED_DIST_TABLE]()
        var cl_ord = materialize[_CL_ORDER]()
        var len_base = materialize[_LEN_BASE]()
        var len_extra = materialize[_LEN_EXTRA]()
        var dist_base_tbl = materialize[_DIST_BASE]()
        var dist_extra_tbl = materialize[_DIST_EXTRA]()

        var pos = 0
        while self.state != _INF_DONE:
            if self.state == _INF_BLOCK_HDR:
                self._refill(data, pos)
                if self.bitcnt < 3:
                    if is_eof:
                        break
                    break
                self.bfinal = Int(self.bitbuf & UInt64(1))
                var btype = Int((self.bitbuf >> UInt64(1)) & UInt64(3))
                self.bitbuf >>= UInt64(3)
                self.bitcnt -= 3
                if btype == 3:
                    raise CompressError.corrupt("reserved deflate block type 3")
                elif btype == 0:
                    self._align_byte()
                    self.state = _INF_STORED_LEN
                elif btype == 1:
                    self.use_dyn = False
                    self.state = _INF_HUFF_LIT
                else:
                    self.use_dyn = True
                    self.state = _INF_DYN_HDR

            elif self.state == _INF_STORED_LEN:
                self._refill(data, pos)
                if self.bitcnt < 32:
                    if is_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in stored block header"
                        )
                    break
                var block_len = Int(self.bitbuf & UInt64(0xFFFF))
                var nlen = Int((self.bitbuf >> UInt64(16)) & UInt64(0xFFFF))
                self.bitbuf >>= UInt64(32)
                self.bitcnt -= 32
                if (block_len ^ 0xFFFF) != nlen:
                    raise CompressError.corrupt("stored block length mismatch")
                self.stored_rem = block_len
                self.state = _INF_STORED_DATA

            elif self.state == _INF_STORED_DATA:
                if self.stored_rem == 0:
                    if self.bfinal != 0:
                        self._align_byte()
                        var left_b = self.bitcnt // 8
                        if left_b > pos:
                            raise CompressError.internal(
                                "deflate bit buffer overread"
                            )
                        pos -= left_b
                        self.bitbuf = 0
                        self.bitcnt = 0
                        self.state = _INF_DONE
                    else:
                        self.state = _INF_BLOCK_HDR
                    continue

                # Drain any aligned bytes buffered in bitbuf first.
                while self.bitcnt >= 8 and self.stored_rem > 0:
                    check_decompression_limits(
                        self.total_out + 1, basis, limits
                    )
                    var b = UInt8(self.bitbuf & UInt64(0xFF))
                    self.bitbuf >>= UInt64(8)
                    self.bitcnt -= 8
                    out.push(b)
                    self._push_win_byte(b)
                    self.total_out += 1
                    self.stored_rem -= 1

                if self.stored_rem > 0:
                    var avail = n - pos
                    if avail == 0:
                        if is_eof:
                            raise CompressError.corrupt(
                                "unexpected EOF in stored block data"
                            )
                        break
                    var take = (
                        self.stored_rem if self.stored_rem < avail else avail
                    )
                    check_decompression_limits(
                        self.total_out + take, basis, limits
                    )
                    var slice = data.unsafe_subspan(offset=pos, length=take)
                    out.extend(slice)
                    # Update 32 KiB sliding window with the tail of slice.
                    if take >= _LZ_WINDOW:
                        var tail_off = take - _LZ_WINDOW
                        unsafe_memcpy(
                            dest=self.window.unsafe_ptr(),
                            src=slice.unsafe_ptr().unsafe_offset(tail_off),
                            count=_LZ_WINDOW,
                        )
                        self.win_pos = 0
                        self.win_avail = _LZ_WINDOW
                    else:
                        var first = _LZ_WINDOW - self.win_pos
                        if take <= first:
                            unsafe_memcpy(
                                dest=self.window.unsafe_ptr().unsafe_offset(
                                    self.win_pos
                                ),
                                src=slice.unsafe_ptr(),
                                count=take,
                            )
                            self.win_pos = (
                                self.win_pos + take
                            ) & _LZ_WINDOW_MASK
                        else:
                            unsafe_memcpy(
                                dest=self.window.unsafe_ptr().unsafe_offset(
                                    self.win_pos
                                ),
                                src=slice.unsafe_ptr(),
                                count=first,
                            )
                            var rem = take - first
                            unsafe_memcpy(
                                dest=self.window.unsafe_ptr(),
                                src=slice.unsafe_ptr().unsafe_offset(first),
                                count=rem,
                            )
                            self.win_pos = rem
                        self.win_avail += take
                        if self.win_avail > _LZ_WINDOW:
                            self.win_avail = _LZ_WINDOW
                    pos += take
                    self.total_out += take
                    self.stored_rem -= take

            elif self.state == _INF_DYN_HDR:
                self._refill(data, pos)
                if self.bitcnt < 14:
                    if is_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in dynamic huffman header"
                        )
                    break
                self.hlit = Int(self.bitbuf & UInt64(0x1F)) + 257
                self.hdist = Int((self.bitbuf >> UInt64(5)) & UInt64(0x1F)) + 1
                self.hclen = Int((self.bitbuf >> UInt64(10)) & UInt64(0x0F)) + 4
                self.bitbuf >>= UInt64(14)
                self.bitcnt -= 14
                if self.hlit > 286 or self.hdist > 32:
                    raise CompressError.corrupt(
                        "invalid dynamic huffman header"
                    )
                for i in range(19):
                    self.cl_lens[i] = 0
                self.cl_idx = 0
                self.state = _INF_DYN_CL_LENS

            elif self.state == _INF_DYN_CL_LENS:
                while self.cl_idx < self.hclen:
                    self._refill(data, pos)
                    if self.bitcnt < 3:
                        if is_eof:
                            raise CompressError.corrupt(
                                "unexpected EOF in code length table"
                            )
                        break
                    self.cl_lens[cl_ord[self.cl_idx]] = UInt8(
                        self.bitbuf & UInt64(7)
                    )
                    self.bitbuf >>= UInt64(3)
                    self.bitcnt -= 3
                    self.cl_idx += 1
                if self.cl_idx < self.hclen:
                    break
                self.cl_tbl.build(Span(self.cl_lens), 19)
                self.total_codes = self.hlit + self.hdist
                for i in range(self.total_codes):
                    self.all_lens[i] = 0
                self.code_idx = 0
                self.state = _INF_DYN_CODE_LENS

            elif self.state == _INF_DYN_CODE_LENS:
                var need_more = False
                while self.code_idx < self.total_codes:
                    self._refill(data, pos)
                    var sym = self.cl_tbl.try_decode(
                        self.bitbuf, self.bitcnt, is_eof and pos >= n
                    )
                    if sym < 0:
                        need_more = True
                        break
                    if sym < 16:
                        self.all_lens[self.code_idx] = UInt8(sym)
                        self.code_idx += 1
                    else:
                        self.rep_sym = sym
                        self.state = _INF_DYN_REP_BITS
                        break
                if self.state == _INF_DYN_REP_BITS:
                    continue
                if need_more:
                    if is_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in code lengths"
                        )
                    break
                if self.all_lens[256] == 0:
                    raise CompressError.corrupt(
                        "missing end-of-block symbol 256"
                    )
                self.dyn_lt.build(
                    Span(self.all_lens).unsafe_subspan(
                        offset=0, length=self.hlit
                    ),
                    self.hlit,
                )
                self.dyn_dt.build(
                    Span(self.all_lens).unsafe_subspan(
                        offset=self.hlit, length=self.hdist
                    ),
                    self.hdist,
                )
                self.state = _INF_HUFF_LIT

            elif self.state == _INF_DYN_REP_BITS:
                var ebits = 2 if self.rep_sym == 16 else (
                    3 if self.rep_sym == 17 else 7
                )
                self._refill(data, pos)
                if self.bitcnt < ebits:
                    if is_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in code length repeat"
                        )
                    break
                var extra = Int(
                    self.bitbuf & ((UInt64(1) << UInt64(ebits)) - UInt64(1))
                )
                self.bitbuf >>= UInt64(ebits)
                self.bitcnt -= ebits
                var rep: Int
                var val: UInt8
                if self.rep_sym == 16:
                    if self.code_idx == 0:
                        raise CompressError.corrupt(
                            "code 16 at start of code lengths"
                        )
                    rep = 3 + extra
                    val = self.all_lens[self.code_idx - 1]
                elif self.rep_sym == 17:
                    rep = 3 + extra
                    val = 0
                else:
                    rep = 11 + extra
                    val = 0
                if self.code_idx + rep > self.total_codes:
                    raise CompressError.corrupt("code length repeat overflow")
                for _ in range(rep):
                    self.all_lens[self.code_idx] = val
                    self.code_idx += 1
                self.state = _INF_DYN_CODE_LENS

            elif self.state == _INF_HUFF_LIT:
                self._refill(data, pos)
                var at_eof = is_eof and pos >= n
                var sym = self.dyn_lt.try_decode(
                    self.bitbuf, self.bitcnt, at_eof
                ) if self.use_dyn else fixed_lt.try_decode(
                    self.bitbuf, self.bitcnt, at_eof
                )
                if sym < 0:
                    if at_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in deflate stream"
                        )
                    break
                if sym < 256:
                    check_decompression_limits(
                        self.total_out + 1, basis, limits
                    )
                    var b = UInt8(sym)
                    out.push(b)
                    self._push_win_byte(b)
                    self.total_out += 1
                elif sym == 256:
                    if self.bfinal != 0:
                        self._align_byte()
                        var left_b = self.bitcnt // 8
                        if left_b > pos:
                            raise CompressError.internal(
                                "deflate bit buffer overread"
                            )
                        pos -= left_b
                        self.bitbuf = 0
                        self.bitcnt = 0
                        self.state = _INF_DONE
                    else:
                        self.state = _INF_BLOCK_HDR
                else:
                    var lidx = sym - 257
                    if lidx < 0 or lidx >= 29:
                        raise CompressError.corrupt("invalid length symbol")
                    self.match_base = len_base[lidx]
                    self.match_extra_bits = len_extra[lidx]
                    if self.match_extra_bits == 0:
                        self.match_len = self.match_base
                        self.state = _INF_HUFF_DIST
                    else:
                        self.state = _INF_HUFF_LEN_EXTRA

            elif self.state == _INF_HUFF_LEN_EXTRA:
                self._refill(data, pos)
                if self.bitcnt < self.match_extra_bits:
                    if is_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in length extra bits"
                        )
                    break
                var mask = (
                    UInt64(1) << UInt64(self.match_extra_bits)
                ) - UInt64(1)
                self.match_len = self.match_base + Int(self.bitbuf & mask)
                self.bitbuf >>= UInt64(self.match_extra_bits)
                self.bitcnt -= self.match_extra_bits
                self.state = _INF_HUFF_DIST

            elif self.state == _INF_HUFF_DIST:
                self._refill(data, pos)
                var at_eof = is_eof and pos >= n
                var dsym = self.dyn_dt.try_decode(
                    self.bitbuf, self.bitcnt, at_eof
                ) if self.use_dyn else fixed_dt.try_decode(
                    self.bitbuf, self.bitcnt, at_eof
                )
                if dsym < 0:
                    if at_eof:
                        raise CompressError.corrupt(
                            "unexpected EOF in distance symbol"
                        )
                    break
                if dsym < 0 or dsym >= 30:
                    raise CompressError.corrupt("invalid distance symbol")
                self.dist_base = dist_base_tbl[dsym]
                self.dist_extra_bits = dist_extra_tbl[dsym]
                self.state = _INF_HUFF_DIST_EXTRA

            elif self.state == _INF_HUFF_DIST_EXTRA:
                var dist = self.dist_base
                if self.dist_extra_bits > 0:
                    self._refill(data, pos)
                    if self.bitcnt < self.dist_extra_bits:
                        if is_eof:
                            raise CompressError.corrupt(
                                "unexpected EOF in distance extra bits"
                            )
                        break
                    var mask = (
                        UInt64(1) << UInt64(self.dist_extra_bits)
                    ) - UInt64(1)
                    dist += Int(self.bitbuf & mask)
                    self.bitbuf >>= UInt64(self.dist_extra_bits)
                    self.bitcnt -= self.dist_extra_bits
                if dist <= 0 or dist > self.win_avail:
                    raise CompressError.corrupt(
                        "distance exceeds sliding window"
                    )
                check_decompression_limits(
                    self.total_out + self.match_len, basis, limits
                )
                out.reserve(self.match_len)
                var wptr = self.window.unsafe_ptr()
                var wp = self.win_pos
                var mlen = self.match_len
                if dist == 1:
                    var b = wptr[unsafe_offset=(wp - 1) & _LZ_WINDOW_MASK]
                    for _ in range(mlen):
                        out.push(b)
                        wptr[unsafe_offset=wp] = b
                        wp = (wp + 1) & _LZ_WINDOW_MASK
                else:
                    for _ in range(mlen):
                        var b = wptr[
                            unsafe_offset=(wp - dist) & _LZ_WINDOW_MASK
                        ]
                        out.push(b)
                        wptr[unsafe_offset=wp] = b
                        wp = (wp + 1) & _LZ_WINDOW_MASK
                self.win_pos = wp
                self.win_avail += mlen
                if self.win_avail > _LZ_WINDOW:
                    self.win_avail = _LZ_WINDOW
                self.total_out += mlen
                self.state = _INF_HUFF_LIT

        return pos


# ===-----------------------------------------------------------------------===#
# Length-Limited Canonical Huffman Builder (Package-Merge)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _PmNode(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var weight: UInt64
    var sym: Int16
    var left: Int32
    var right: Int32

    @inline(.always)
    def __init__(out self):
        self.weight = 0
        self.sym = -1
        self.left = -1
        self.right = -1


def _build_limited_huffman_lengths[
    N: Int
](
    freqs: Span[UInt32, _],
    num_syms: Int,
    max_bits: Int,
    mut out_lens: Array[UInt8, N],
    mut st: _DeflateEncoderCore,
):
    for i in range(num_syms):
        out_lens[i] = 0

    st.pm_active.clear()
    for i in range(num_syms):
        if freqs[i] > 0:
            st.pm_active.append(i)

    var m = len(st.pm_active)
    if m == 0:
        return
    if m == 1:
        out_lens[st.pm_active[0]] = 1
        return

    for i in range(1, m):
        var key = st.pm_active[i]
        var kf = freqs[key]
        var j = i - 1
        while j >= 0 and (
            freqs[st.pm_active[j]] > kf
            or (freqs[st.pm_active[j]] == kf and st.pm_active[j] > key)
        ):
            st.pm_active[j + 1] = st.pm_active[j]
            j -= 1
        st.pm_active[j + 1] = key

    st.pm_pool.clear()
    st.pm_cur_pkgs.clear()
    st.pm_merged.clear()

    for lvl in range(max_bits):
        st.pm_singletons.clear()
        for i in range(m):
            var idx = Int32(len(st.pm_pool))
            var s = st.pm_active[i]
            st.pm_pool.append(_PmNode(UInt64(freqs[s]), Int16(s), -1, -1))
            st.pm_singletons.append(idx)

        st.pm_merged.clear()
        var si = 0
        var pi = 0
        while si < len(st.pm_singletons) and pi < len(st.pm_cur_pkgs):
            var s_idx = st.pm_singletons[si]
            var p_idx = st.pm_cur_pkgs[pi]
            if st.pm_pool[Int(s_idx)].weight <= st.pm_pool[Int(p_idx)].weight:
                st.pm_merged.append(s_idx)
                si += 1
            else:
                st.pm_merged.append(p_idx)
                pi += 1
        while si < len(st.pm_singletons):
            st.pm_merged.append(st.pm_singletons[si])
            si += 1
        while pi < len(st.pm_cur_pkgs):
            st.pm_merged.append(st.pm_cur_pkgs[pi])
            pi += 1

        if lvl == max_bits - 1:
            break

        st.pm_cur_pkgs.clear()
        var k = 0
        while k + 1 < len(st.pm_merged):
            var l_idx = st.pm_merged[k]
            var r_idx = st.pm_merged[k + 1]
            var w = (
                st.pm_pool[Int(l_idx)].weight + st.pm_pool[Int(r_idx)].weight
            )
            var p_idx = Int32(len(st.pm_pool))
            st.pm_pool.append(_PmNode(w, -1, l_idx, r_idx))
            st.pm_cur_pkgs.append(p_idx)
            k += 2

    var take = 2 * m - 2
    st.pm_stack.clear()
    for i in range(take):
        st.pm_stack.append(st.pm_merged[i])

    while len(st.pm_stack) > 0:
        var nid = Int(st.pm_stack.pop())
        var node = st.pm_pool[nid]
        if node.sym >= 0:
            out_lens[Int(node.sym)] += 1
        else:
            st.pm_stack.append(node.left)
            st.pm_stack.append(node.right)


# ===-----------------------------------------------------------------------===#
# Sliding-Window RFC 1951 DEFLATE Encoder Core (`_DeflateEncoderCore`)
# ===-----------------------------------------------------------------------===#


comptime _LZ_HASH_SIZE: Int = 32768
comptime _LZ_HASH_MASK: Int = _LZ_HASH_SIZE - 1
comptime _LZ_MIN_MATCH: Int = 3
comptime _LZ_MAX_MATCH: Int = 258
comptime _BLOCK_MAX_TOKENS: Int = 16384


@fieldwise_init
struct _LzToken(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var lit_or_len: UInt16
    var dist: UInt16
    var raw_len: UInt16

    @inline(.always)
    def __init__(out self):
        self.lit_or_len = 0
        self.dist = 0
        self.raw_len = 0


@inline(.always)
def _hash3(src: Span[UInt8, _], pos: Int) -> Int:
    var h = (
        (UInt32(src[pos]) << UInt32(10))
        ^ (UInt32(src[pos + 1]) << UInt32(5))
        ^ UInt32(src[pos + 2])
    )
    return Int(h * UInt32(2654435761) >> UInt32(17)) & _LZ_HASH_MASK


@inline(.always)
def _length_to_code(length: Int) -> Int:
    if length == 258:
        return 285
    var len_base = materialize[_LEN_BASE]()
    for i in range(28):
        if length < len_base[i + 1]:
            return 257 + i
    return 285


@inline(.always)
def _dist_to_code(dist: Int) -> Int:
    if dist <= 4:
        return dist - 1
    var dist_base = materialize[_DIST_BASE]()
    for i in range(4, 29):
        if dist < dist_base[i + 1]:
            return i
    return 29


@inline(.always)
def _level_to_max_chain(level: Int) -> Int:
    if level <= 0:
        return 0
    if level == 1:
        return 4
    if level == 2:
        return 8
    if level == 3:
        return 12
    if level == 4:
        return 16
    if level == 5:
        return 24
    if level == 6:
        return 32
    if level == 7:
        return 64
    if level == 8:
        return 128
    return 256


def _emit_stored_block(
    mut sink: _BitSink,
    mut out: BytesMut,
    src: Span[UInt8, _],
    is_final: Bool,
):
    var n = len(src)
    var off = 0
    while True:
        var chunk = n - off
        if chunk > 65535:
            chunk = 65535
        var last = is_final and (off + chunk == n)
        sink.write_bits(UInt32(1 if last else 0), 1, out)
        sink.write_bits(UInt32(0), 2, out)
        sink.align_byte(out)
        _write_u16_le(out, UInt16(chunk))
        _write_u16_le(out, UInt16(chunk ^ 0xFFFF))
        if chunk > 0:
            out.extend(src.unsafe_subspan(offset=off, length=chunk))
        off += chunk
        if off >= n:
            break


def _emit_final_empty_block(mut sink: _BitSink, mut out: BytesMut):
    sink.write_bits(UInt32(1), 1, out)
    sink.write_bits(UInt32(0), 2, out)
    sink.align_byte(out)
    _write_u16_le(out, UInt16(0))
    _write_u16_le(out, UInt16(0xFFFF))


struct _DeflateEncoderCore(Deinitable, Movable):
    """Reusable 2W (64 KiB) sliding-window LZ77 + Huffman encoder state.

    Zero heap allocations across `encode_chunk()` / `reset()` / `sync_flush_rfc7692()`.
    """

    var level: Int
    var max_chain: Int
    var win: List[UInt8]
    var win_pos: Int
    var dirty: Bool
    var sink: _BitSink
    var head: List[Int32]
    var prev: List[Int32]
    var tokens: List[_LzToken]
    var rle_syms: List[UInt8]
    var rle_extra: List[UInt8]
    var rle_ebits: List[UInt8]
    var pm_active: List[Int]
    var pm_pool: List[_PmNode]
    var pm_cur_pkgs: List[Int32]
    var pm_singletons: List[Int32]
    var pm_merged: List[Int32]
    var pm_stack: List[Int32]

    def __init__(out self, level: Int = DEFLATE_DEFAULT_LEVEL):
        var clamped = level
        if clamped < 0:
            clamped = 0
        elif clamped > 9:
            clamped = 9
        self.level = clamped
        self.max_chain = _level_to_max_chain(clamped)
        self.win = List[UInt8]()
        self.win.resize(_LZ_WINDOW * 2, UInt8(0))
        self.win_pos = 0
        self.dirty = False
        self.sink = _BitSink()
        self.head = List[Int32]()
        self.head.resize(_LZ_HASH_SIZE, Int32(-1))
        self.prev = List[Int32]()
        self.prev.resize(_LZ_WINDOW, Int32(-1))
        self.tokens = List[_LzToken](capacity=_BLOCK_MAX_TOKENS)
        self.rle_syms = List[UInt8](capacity=320)
        self.rle_extra = List[UInt8](capacity=320)
        self.rle_ebits = List[UInt8](capacity=320)
        self.pm_active = List[Int](capacity=288)
        self.pm_pool = List[_PmNode](capacity=288 * 16)
        self.pm_cur_pkgs = List[Int32](capacity=288)
        self.pm_singletons = List[Int32](capacity=288)
        self.pm_merged = List[Int32](capacity=576)
        self.pm_stack = List[Int32](capacity=576)

    @inline(.always)
    def reset(mut self):
        self.sink.reset()
        self.win_pos = 0
        self.tokens.clear()
        if self.dirty:
            var hptr = self.head.unsafe_ptr()
            for i in range(_LZ_HASH_SIZE):
                hptr.unsafe_offset(i)[] = Int32(-1)
            self.dirty = False

    def _slide_window(mut self):
        """Slides the upper 32 KiB of `win` down by exactly 32,768 bytes,
        preserving all `pos & _LZ_WINDOW_MASK` slots in `prev`.
        """
        var wptr = self.win.unsafe_ptr().unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        unsafe_memmove(
            dest=wptr,
            src=wptr.unsafe_offset(_LZ_WINDOW).as_imm(),
            count=_LZ_WINDOW,
        )
        var hptr = self.head.unsafe_ptr()
        var pptr = self.prev.unsafe_ptr()
        for i in range(_LZ_HASH_SIZE):
            var h = hptr.unsafe_offset(i)[]
            hptr.unsafe_offset(i)[] = h - Int32(_LZ_WINDOW) if h >= Int32(
                _LZ_WINDOW
            ) else Int32(-1)
            var p = pptr.unsafe_offset(i)[]
            pptr.unsafe_offset(i)[] = p - Int32(_LZ_WINDOW) if p >= Int32(
                _LZ_WINDOW
            ) else Int32(-1)
        self.win_pos = _LZ_WINDOW

    def _emit_block(
        mut self,
        mut out: BytesMut,
        block_start: Int,
        block_end: Int,
        lit_freqs: Span[UInt32, _],
        dist_freqs: Span[UInt32, _],
        is_final: Bool,
    ):
        var raw_len = block_end - block_start
        var len_base = materialize[_LEN_BASE]()
        var len_extra = materialize[_LEN_EXTRA]()
        var dist_base = materialize[_DIST_BASE]()
        var dist_extra = materialize[_DIST_EXTRA]()
        var cl_ord = materialize[_CL_ORDER]()

        # 1. Fixed Huffman bit size
        var fixed_bits = 3
        for s in range(286):
            var f = Int(lit_freqs[s])
            if f == 0:
                continue
            var b = 8
            if s >= 144 and s <= 255:
                b = 9
            elif s >= 256 and s <= 279:
                b = 7
            fixed_bits += f * b
            if s >= 257 and s <= 285:
                fixed_bits += f * len_extra[s - 257]
        for d in range(30):
            var f = Int(dist_freqs[d])
            if f > 0:
                fixed_bits += f * (5 + dist_extra[d])

        # 2. Dynamic Huffman lengths + codes
        var lit_lens = Array[UInt8, 286](fill=UInt8(0))
        var dist_lens = Array[UInt8, 30](fill=UInt8(0))
        _build_limited_huffman_lengths(lit_freqs, 286, 15, lit_lens, self)
        _build_limited_huffman_lengths(dist_freqs, 30, 15, dist_lens, self)

        var hlit = 286
        while hlit > 257 and lit_lens[hlit - 1] == 0:
            hlit -= 1
        var hdist = 30
        while hdist > 1 and dist_lens[hdist - 1] == 0:
            hdist -= 1

        var combined = Array[UInt8, 316](fill=UInt8(0))
        for i in range(hlit):
            combined[i] = lit_lens[i]
        for i in range(hdist):
            combined[hlit + i] = dist_lens[i]

        var total_l = hlit + hdist
        self.rle_syms.clear()
        self.rle_extra.clear()
        self.rle_ebits.clear()
        var cl_freqs = Array[UInt32, 19](fill=UInt32(0))

        var ci = 0
        while ci < total_l:
            var v = combined[ci]
            var run = 1
            while ci + run < total_l and combined[ci + run] == v:
                run += 1
            if v == 0:
                while run >= 11:
                    var take = run if run <= 138 else 138
                    self.rle_syms.append(18)
                    self.rle_extra.append(UInt8(take - 11))
                    self.rle_ebits.append(7)
                    cl_freqs[18] += 1
                    ci += take
                    run -= take
                if run >= 3:
                    self.rle_syms.append(17)
                    self.rle_extra.append(UInt8(run - 3))
                    self.rle_ebits.append(3)
                    cl_freqs[17] += 1
                    ci += run
                    run = 0
                while run > 0:
                    self.rle_syms.append(0)
                    self.rle_extra.append(0)
                    self.rle_ebits.append(0)
                    cl_freqs[0] += 1
                    ci += 1
                    run -= 1
            else:
                self.rle_syms.append(v)
                self.rle_extra.append(0)
                self.rle_ebits.append(0)
                cl_freqs[Int(v)] += 1
                ci += 1
                run -= 1
                while run >= 3:
                    var take = run if run <= 6 else 6
                    self.rle_syms.append(16)
                    self.rle_extra.append(UInt8(take - 3))
                    self.rle_ebits.append(2)
                    cl_freqs[16] += 1
                    ci += take
                    run -= take
                while run > 0:
                    self.rle_syms.append(v)
                    self.rle_extra.append(0)
                    self.rle_ebits.append(0)
                    cl_freqs[Int(v)] += 1
                    ci += 1
                    run -= 1

        var cl_lens = Array[UInt8, 19](fill=UInt8(0))
        _build_limited_huffman_lengths(Span(cl_freqs), 19, 7, cl_lens, self)
        var hclen = 19
        while hclen > 4 and cl_lens[cl_ord[hclen - 1]] == 0:
            hclen -= 1

        var dyn_bits = 3 + 5 + 5 + 4 + hclen * 3
        for i in range(19):
            dyn_bits += Int(cl_freqs[i]) * Int(cl_lens[i])
        for i in range(len(self.rle_syms)):
            dyn_bits += Int(self.rle_ebits[i])
        for s in range(hlit):
            var f = Int(lit_freqs[s])
            if f > 0:
                dyn_bits += f * Int(lit_lens[s])
                if s >= 257 and s <= 285:
                    dyn_bits += f * len_extra[s - 257]
        for d in range(hdist):
            var f = Int(dist_freqs[d])
            if f > 0:
                dyn_bits += f * (Int(dist_lens[d]) + dist_extra[d])

        var stored_chunks = (raw_len + 65534) // 65535
        if stored_chunks == 0:
            stored_chunks = 1
        var stored_bits = (raw_len + stored_chunks * 5) * 8 + 7

        if stored_bits <= fixed_bits and stored_bits <= dyn_bits:
            _emit_stored_block(
                self.sink,
                out,
                Span(self.win).unsafe_subspan(
                    offset=block_start, length=raw_len
                ),
                is_final,
            )
            return

        if dyn_bits < fixed_bits:
            self.sink.write_bits(UInt32(1 if is_final else 0), 1, out)
            self.sink.write_bits(UInt32(2), 2, out)
            self.sink.write_bits(UInt32(hlit - 257), 5, out)
            self.sink.write_bits(UInt32(hdist - 1), 5, out)
            self.sink.write_bits(UInt32(hclen - 4), 4, out)
            for i in range(hclen):
                self.sink.write_bits(UInt32(cl_lens[cl_ord[i]]), 3, out)

            var cl_codes = Array[UInt32, 19](fill=UInt32(0))
            _assign_canonical_codes(Span(cl_lens), 19, cl_codes)
            for i in range(len(self.rle_syms)):
                var cs = Int(self.rle_syms[i])
                self.sink.write_bits(cl_codes[cs], Int(cl_lens[cs]), out)
                if self.rle_ebits[i] > 0:
                    self.sink.write_bits(
                        UInt32(self.rle_extra[i]), Int(self.rle_ebits[i]), out
                    )

            var lit_codes = Array[UInt32, 286](fill=UInt32(0))
            var dist_codes = Array[UInt32, 30](fill=UInt32(0))
            _assign_canonical_codes(Span(lit_lens), hlit, lit_codes)
            _assign_canonical_codes(Span(dist_lens), hdist, dist_codes)

            for i in range(len(self.tokens)):
                var tok = self.tokens[i]
                if tok.dist == 0:
                    var sym = Int(tok.lit_or_len)
                    self.sink.write_bits(
                        lit_codes[sym], Int(lit_lens[sym]), out
                    )
                else:
                    var lsym = Int(tok.lit_or_len)
                    var lidx = lsym - 257
                    self.sink.write_bits(
                        lit_codes[lsym], Int(lit_lens[lsym]), out
                    )
                    if len_extra[lidx] > 0:
                        self.sink.write_bits(
                            UInt32(Int(tok.raw_len) - len_base[lidx]),
                            len_extra[lidx],
                            out,
                        )
                    var dsym = _dist_to_code(Int(tok.dist))
                    self.sink.write_bits(
                        dist_codes[dsym], Int(dist_lens[dsym]), out
                    )
                    if dist_extra[dsym] > 0:
                        self.sink.write_bits(
                            UInt32(Int(tok.dist) - dist_base[dsym]),
                            dist_extra[dsym],
                            out,
                        )
            self.sink.write_bits(lit_codes[256], Int(lit_lens[256]), out)
        else:
            self.sink.write_bits(UInt32(1 if is_final else 0), 1, out)
            self.sink.write_bits(UInt32(1), 2, out)
            ref fix_lens = global_constant[_FIXED_ENC_LENS]()
            ref fix_codes = global_constant[_FIXED_ENC_CODES]()

            for i in range(len(self.tokens)):
                var tok = self.tokens[i]
                if tok.dist == 0:
                    var sym = Int(tok.lit_or_len)
                    self.sink.write_bits(
                        fix_codes[sym], Int(fix_lens[sym]), out
                    )
                else:
                    var lsym = Int(tok.lit_or_len)
                    var lidx = lsym - 257
                    self.sink.write_bits(
                        fix_codes[lsym], Int(fix_lens[lsym]), out
                    )
                    if len_extra[lidx] > 0:
                        self.sink.write_bits(
                            UInt32(Int(tok.raw_len) - len_base[lidx]),
                            len_extra[lidx],
                            out,
                        )
                    var dsym = _dist_to_code(Int(tok.dist))
                    self.sink.write_bits(_bit_reverse(UInt32(dsym), 5), 5, out)
                    if dist_extra[dsym] > 0:
                        self.sink.write_bits(
                            UInt32(Int(tok.dist) - dist_base[dsym]),
                            dist_extra[dsym],
                            out,
                        )
            self.sink.write_bits(fix_codes[256], Int(fix_lens[256]), out)

    def encode_chunk(
        mut self,
        src: Span[UInt8, _],
        mut out: BytesMut,
        is_final: Bool = False,
    ):
        """Compresses `src` using the persistent 32 KiB sliding LZ77 window."""
        var total = len(src)
        if total == 0:
            if is_final:
                _emit_final_empty_block(self.sink, out)
            return

        if self.max_chain == 0:
            _emit_stored_block(self.sink, out, src, is_final=is_final)
            return

        var offset = 0
        while offset < total:
            if self.win_pos >= _LZ_WINDOW * 2:
                self._slide_window()
            var space = (_LZ_WINDOW * 2) - self.win_pos
            var take = total - offset
            if take > space:
                take = space
            var chunk_is_last = is_final and (offset + take == total)

            var start_pos = self.win_pos
            var end_pos = start_pos + take
            unsafe_memcpy(
                dest=self.win.unsafe_ptr().unsafe_offset(start_pos),
                src=src.unsafe_ptr().unsafe_offset(offset),
                count=take,
            )
            self.dirty = True

            # Insert up to 2 boundary 3-grams from end of previous history so
            # matches spanning message/chunk boundaries are discovered.
            if start_pos >= 2 and start_pos - 2 + _LZ_MIN_MATCH <= end_pos:
                var h_b2 = _hash3(Span(self.win), start_pos - 2)
                self.prev[(start_pos - 2) & _LZ_WINDOW_MASK] = self.head[h_b2]
                self.head[h_b2] = Int32(start_pos - 2)
            if start_pos >= 1 and start_pos - 1 + _LZ_MIN_MATCH <= end_pos:
                var h_b1 = _hash3(Span(self.win), start_pos - 1)
                self.prev[(start_pos - 1) & _LZ_WINDOW_MASK] = self.head[h_b1]
                self.head[h_b1] = Int32(start_pos - 1)

            self.tokens.clear()
            var lit_freqs = Array[UInt32, 286](fill=UInt32(0))
            var dist_freqs = Array[UInt32, 30](fill=UInt32(0))

            var block_start = start_pos
            var pos = start_pos
            var max_chain = self.max_chain

            while pos < end_pos:
                var best_len = 0
                var best_dist = 0
                if pos + _LZ_MIN_MATCH <= end_pos:
                    var h = _hash3(Span(self.win), pos)
                    var cur = Int(self.head[h])
                    self.prev[pos & _LZ_WINDOW_MASK] = Int32(cur)
                    self.head[h] = Int32(pos)

                    var max_len = end_pos - pos
                    if max_len > _LZ_MAX_MATCH:
                        max_len = _LZ_MAX_MATCH
                    var chain = 0
                    while cur >= 0 and chain < max_chain:
                        var dist = pos - cur
                        if dist <= 0 or dist > _LZ_WINDOW:
                            break
                        if (
                            best_len == 0
                            or self.win[cur + best_len]
                            == self.win[pos + best_len]
                        ):
                            if (
                                self.win[cur] == self.win[pos]
                                and self.win[cur + 1] == self.win[pos + 1]
                                and self.win[cur + 2] == self.win[pos + 2]
                            ):
                                var mlen = 3
                                while (
                                    mlen < max_len
                                    and self.win[cur + mlen]
                                    == self.win[pos + mlen]
                                ):
                                    mlen += 1
                                if mlen > best_len:
                                    best_len = mlen
                                    best_dist = dist
                                    if best_len == max_len:
                                        break
                        cur = Int(self.prev[cur & _LZ_WINDOW_MASK])
                        chain += 1

                if best_len >= _LZ_MIN_MATCH:
                    var lsym = _length_to_code(best_len)
                    var dsym = _dist_to_code(best_dist)
                    self.tokens.append(
                        _LzToken(
                            UInt16(lsym), UInt16(best_dist), UInt16(best_len)
                        )
                    )
                    lit_freqs[lsym] += 1
                    dist_freqs[dsym] += 1
                    var end_match = pos + best_len
                    pos += 1
                    while pos < end_match:
                        if pos + _LZ_MIN_MATCH <= end_pos:
                            var h2 = _hash3(Span(self.win), pos)
                            self.prev[pos & _LZ_WINDOW_MASK] = self.head[h2]
                            self.head[h2] = Int32(pos)
                        pos += 1
                else:
                    var b = self.win[pos]
                    self.tokens.append(_LzToken(UInt16(b), 0, 0))
                    lit_freqs[Int(b)] += 1
                    pos += 1

                if len(self.tokens) >= _BLOCK_MAX_TOKENS and pos < end_pos:
                    lit_freqs[256] = 1
                    self._emit_block(
                        out,
                        block_start,
                        pos,
                        Span(lit_freqs),
                        Span(dist_freqs),
                        is_final=False,
                    )
                    self.tokens.clear()
                    for i in range(286):
                        lit_freqs[i] = 0
                    for i in range(30):
                        dist_freqs[i] = 0
                    block_start = pos

            lit_freqs[256] = 1
            self._emit_block(
                out,
                block_start,
                end_pos,
                Span(lit_freqs),
                Span(dist_freqs),
                is_final=chunk_is_last,
            )
            self.tokens.clear()
            self.win_pos = end_pos
            offset += take

    @inline(.always)
    def finish_stream(mut self, mut out: BytesMut):
        _emit_final_empty_block(self.sink, out)

    @inline(.always)
    def sync_flush_rfc7692(mut self, mut out: BytesMut):
        """Emits `Z_SYNC_FLUSH` empty stored block (`BFINAL=0, BTYPE=00`) and
        strips the trailing `00 00 FF FF` per RFC 7692 §7.2.1.
        """
        self.sink.write_bits(UInt32(0), 1, out)  # BFINAL = 0
        self.sink.write_bits(UInt32(0), 2, out)  # BTYPE = 00 (stored)
        self.sink.align_byte(out)  # byte-align; omit trailing 00 00 FF FF


# ===-----------------------------------------------------------------------===#
# Public Reusable Raw DEFLATE / Gzip / Zlib Encoders & Decoders
# ===-----------------------------------------------------------------------===#


struct DeflateEncoder(Deinitable, Movable):
    """Pooled/reusable pure-Mojo RFC 1951 raw DEFLATE encoder (`alloc_spy == 0`).
    """

    var _core: _DeflateEncoderCore
    var _finished: Bool

    def __init__(out self, level: Int = DEFLATE_DEFAULT_LEVEL):
        self._core = _DeflateEncoderCore(level=level)
        self._finished = False

    def reset(mut self):
        self._core.reset()
        self._finished = False

    def write(mut self, chunk: Span[UInt8, _], mut out: BytesMut):
        if self._finished:
            self.reset()
        if len(chunk) > 0:
            self._core.encode_chunk(chunk, out, is_final=False)

    def finish(mut self, mut out: BytesMut):
        if self._finished:
            return
        self._core.finish_stream(out)
        self._finished = True

    def encode_into(mut self, src: Span[UInt8, _], mut out: BytesMut):
        self.reset()
        self._core.encode_chunk(src, out, is_final=True)
        self._core.sink.align_byte(out)
        self._finished = True

    @staticmethod
    def encode(
        src: Span[UInt8, _], level: Int = DEFLATE_DEFAULT_LEVEL
    ) -> Bytes:
        var enc = Self(level=level)
        var est = len(src) // 2 + 32
        if est < 64:
            est = 64
        var out = BytesMut(capacity=est)
        enc.encode_into(src, out)
        return out^.freeze()


struct DeflateDecoder(Deinitable, Movable):
    """Pooled/reusable pure-Mojo RFC 1951 raw DEFLATE decoder (`alloc_spy == 0`).
    """

    var _inf: _InflateCore

    def __init__(out self):
        self._inf = _InflateCore()

    def reset(mut self):
        self._inf.reset_all()

    @inline(.always)
    def is_finished(self) -> Bool:
        return self._inf.is_done()

    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError -> Int:
        return self._inf.feed(
            chunk,
            out,
            limits,
            is_eof=False,
            compressed_basis=compressed_basis,
        )

    def finish(
        mut self,
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        var empty = StaticString("").as_bytes()
        _ = self._inf.feed(
            empty,
            out,
            limits,
            is_eof=True,
            compressed_basis=compressed_basis,
            count_input=False,
        )
        if not self._inf.is_done():
            raise CompressError.corrupt("truncated raw deflate stream")

    def decode_into(
        mut self,
        compressed: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError -> Int:
        self.reset()
        var consumed = self._inf.feed(
            compressed,
            out,
            limits,
            is_eof=True,
            compressed_basis=compressed_basis,
        )
        if not self._inf.is_done():
            raise CompressError.corrupt("truncated raw deflate stream")
        return consumed

    @staticmethod
    def decode_with_consumed(
        compressed: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError -> Tuple[Bytes, Int]:
        var dec = Self()
        var init_cap = len(compressed) * 2
        if init_cap > 65536:
            init_cap = 65536
        if init_cap < 64:
            init_cap = 64
        var out = BytesMut(capacity=init_cap)
        var consumed = dec.decode_into(
            compressed, out, limits, compressed_basis=compressed_basis
        )
        return (out^.freeze(), consumed)

    @staticmethod
    def decode(
        compressed: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
    ) raises CompressError -> Bytes:
        var out, _ = Self.decode_with_consumed(compressed, limits)
        return out^


struct GzipEncoder(Deinitable, Movable):
    """Pooled/reusable pure-Mojo RFC 1952 gzip encoder (`alloc_spy == 0`)."""

    var _core: _DeflateEncoderCore
    var _crc: Crc32
    var _isize: UInt32
    var _started: Bool
    var _finished: Bool

    def __init__(out self, level: Int = DEFLATE_DEFAULT_LEVEL):
        self._core = _DeflateEncoderCore(level=level)
        self._crc = Crc32()
        self._isize = 0
        self._started = False
        self._finished = False

    def reset(mut self):
        self._core.reset()
        self._crc.reset()
        self._isize = 0
        self._started = False
        self._finished = False

    @inline(.always)
    def _write_header(mut self, mut out: BytesMut):
        if self._started:
            return
        self._started = True
        out.push(0x1F)
        out.push(0x8B)
        out.push(0x08)
        out.push(0x00)
        _write_u32_le(out, UInt32(0))
        out.push(0x00)
        out.push(0xFF)

    def write(mut self, chunk: Span[UInt8, _], mut out: BytesMut):
        if self._finished:
            self.reset()
        self._write_header(out)
        if len(chunk) > 0:
            self._crc.update(chunk)
            self._isize = UInt32(
                (UInt64(self._isize) + UInt64(len(chunk))) & UInt64(0xFFFFFFFF)
            )
            self._core.encode_chunk(chunk, out, is_final=False)

    def finish(mut self, mut out: BytesMut):
        if self._finished:
            return
        self._write_header(out)
        self._core.finish_stream(out)
        _write_u32_le(out, self._crc.finalize())
        _write_u32_le(out, self._isize)
        self._finished = True

    def encode_into(mut self, src: Span[UInt8, _], mut out: BytesMut):
        self.reset()
        self._write_header(out)
        self._core.encode_chunk(src, out, is_final=True)
        self._core.sink.align_byte(out)
        _write_u32_le(out, crc32(src))
        _write_u32_le(out, UInt32(len(src) & 0xFFFFFFFF))
        self._finished = True

    @staticmethod
    def encode(
        src: Span[UInt8, _], level: Int = DEFLATE_DEFAULT_LEVEL
    ) -> Bytes:
        var enc = Self(level=level)
        var est = len(src) // 2 + 64
        if est < 64:
            est = 64
        var out = BytesMut(capacity=est)
        enc.encode_into(src, out)
        return out^.freeze()


comptime _GZ_HDR_FIXED: UInt8 = 0
comptime _GZ_HDR_FEXTRA_LEN: UInt8 = 1
comptime _GZ_HDR_FEXTRA_DATA: UInt8 = 2
comptime _GZ_HDR_FNAME: UInt8 = 3
comptime _GZ_HDR_FCOMMENT: UInt8 = 4
comptime _GZ_HDR_FHCRC: UInt8 = 5
comptime _GZ_DEFLATE: UInt8 = 6
comptime _GZ_TRAILER: UInt8 = 7
comptime _GZ_DONE: UInt8 = 8


struct GzipDecoder(Deinitable, Movable):
    """Pooled/reusable pure-Mojo RFC 1952 gzip streaming decoder (`alloc_spy == 0`).
    """

    var _inf: _InflateCore
    var _stage: UInt8
    var _hdr_buf: Array[UInt8, 10]
    var _hdr_pos: Int
    var _flg: UInt8
    var _hdr_crc: Crc32
    var _xlen_buf: Array[UInt8, 2]
    var _xlen_pos: Int
    var _xlen_rem: Int
    var _hcrc_buf: Array[UInt8, 2]
    var _hcrc_pos: Int
    var _trailer_buf: Array[UInt8, 8]
    var _trailer_pos: Int
    var _out_crc: Crc32
    var _out_isize: UInt32
    var _total_in: Int

    def __init__(out self):
        self._inf = _InflateCore()
        self._stage = _GZ_HDR_FIXED
        self._hdr_buf = Array[UInt8, 10](fill=UInt8(0))
        self._hdr_pos = 0
        self._flg = 0
        self._hdr_crc = Crc32()
        self._xlen_buf = Array[UInt8, 2](fill=UInt8(0))
        self._xlen_pos = 0
        self._xlen_rem = 0
        self._hcrc_buf = Array[UInt8, 2](fill=UInt8(0))
        self._hcrc_pos = 0
        self._trailer_buf = Array[UInt8, 8](fill=UInt8(0))
        self._trailer_pos = 0
        self._out_crc = Crc32()
        self._out_isize = 0
        self._total_in = 0

    def reset(mut self):
        self._inf.reset_all()
        self._stage = _GZ_HDR_FIXED
        self._hdr_pos = 0
        self._flg = 0
        self._hdr_crc.reset()
        self._xlen_pos = 0
        self._xlen_rem = 0
        self._hcrc_pos = 0
        self._trailer_pos = 0
        self._out_crc.reset()
        self._out_isize = 0
        self._total_in = 0

    def _advance_header_stage(mut self, from_stage: UInt8):
        if from_stage < _GZ_HDR_FEXTRA_LEN and (self._flg & 0x04) != 0:
            self._xlen_pos = 0
            self._stage = _GZ_HDR_FEXTRA_LEN
        elif from_stage < _GZ_HDR_FNAME and (self._flg & 0x08) != 0:
            self._stage = _GZ_HDR_FNAME
        elif from_stage < _GZ_HDR_FCOMMENT and (self._flg & 0x10) != 0:
            self._stage = _GZ_HDR_FCOMMENT
        elif from_stage < _GZ_HDR_FHCRC and (self._flg & 0x02) != 0:
            self._hcrc_pos = 0
            self._stage = _GZ_HDR_FHCRC
        else:
            self._stage = _GZ_DEFLATE

    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        var n = len(chunk)
        if n == 0:
            return
        self._total_in += n
        if (
            limits.max_compressed_bytes >= 0
            and self._total_in > limits.max_compressed_bytes
        ):
            raise CompressError.input_too_large(
                "gzip compressed input exceeds max_compressed_bytes"
            )
        var basis = (
            compressed_basis if compressed_basis >= 0 else self._total_in
        )

        var pos = 0
        while pos < n:
            if self._stage == _GZ_HDR_FIXED:
                while pos < n and self._hdr_pos < 10:
                    var b = chunk[pos]
                    self._hdr_buf[self._hdr_pos] = b
                    self._hdr_crc.update_byte(b)
                    self._hdr_pos += 1
                    pos += 1
                if self._hdr_pos < 10:
                    break
                if (
                    self._hdr_buf[0] != 0x1F
                    or self._hdr_buf[1] != 0x8B
                    or self._hdr_buf[2] != 0x08
                ):
                    raise CompressError.corrupt("invalid gzip header")
                self._flg = self._hdr_buf[3]
                if (self._flg & 0xE0) != 0:
                    raise CompressError.corrupt("reserved gzip flags set")
                self._advance_header_stage(_GZ_HDR_FIXED)

            elif self._stage == _GZ_HDR_FEXTRA_LEN:
                while pos < n and self._xlen_pos < 2:
                    var b = chunk[pos]
                    self._xlen_buf[self._xlen_pos] = b
                    self._hdr_crc.update_byte(b)
                    self._xlen_pos += 1
                    pos += 1
                if self._xlen_pos < 2:
                    break
                self._xlen_rem = Int(self._xlen_buf[0]) | (
                    Int(self._xlen_buf[1]) << 8
                )
                self._stage = _GZ_HDR_FEXTRA_DATA

            elif self._stage == _GZ_HDR_FEXTRA_DATA:
                if self._xlen_rem == 0:
                    self._advance_header_stage(_GZ_HDR_FEXTRA_DATA)
                    continue
                var avail = n - pos
                var take = self._xlen_rem if self._xlen_rem < avail else avail
                self._hdr_crc.update(
                    chunk.unsafe_subspan(offset=pos, length=take)
                )
                pos += take
                self._xlen_rem -= take
                if self._xlen_rem == 0:
                    self._advance_header_stage(_GZ_HDR_FEXTRA_DATA)

            elif self._stage == _GZ_HDR_FNAME:
                var found = False
                while pos < n:
                    var b = chunk[pos]
                    self._hdr_crc.update_byte(b)
                    pos += 1
                    if b == 0:
                        found = True
                        break
                if found:
                    self._advance_header_stage(_GZ_HDR_FNAME)

            elif self._stage == _GZ_HDR_FCOMMENT:
                var found = False
                while pos < n:
                    var b = chunk[pos]
                    self._hdr_crc.update_byte(b)
                    pos += 1
                    if b == 0:
                        found = True
                        break
                if found:
                    self._advance_header_stage(_GZ_HDR_FCOMMENT)

            elif self._stage == _GZ_HDR_FHCRC:
                while pos < n and self._hcrc_pos < 2:
                    self._hcrc_buf[self._hcrc_pos] = chunk[pos]
                    self._hcrc_pos += 1
                    pos += 1
                if self._hcrc_pos < 2:
                    break
                var exp_hcrc = UInt32(self._hcrc_buf[0]) | (
                    UInt32(self._hcrc_buf[1]) << UInt32(8)
                )
                var act_hcrc = self._hdr_crc.finalize() & UInt32(0xFFFF)
                if exp_hcrc != act_hcrc:
                    raise CompressError.corrupt("gzip header CRC mismatch")
                self._stage = _GZ_DEFLATE

            elif self._stage == _GZ_DEFLATE:
                var before = len(out)
                var sub = chunk.unsafe_subspan(offset=pos, length=n - pos)
                var consumed = self._inf.feed(
                    sub,
                    out,
                    limits,
                    is_eof=False,
                    compressed_basis=basis,
                    count_input=False,
                )
                var after = len(out)
                if after > before:
                    var produced_span = out.as_span().unsafe_subspan(
                        offset=before, length=after - before
                    )
                    self._out_crc.update(produced_span)
                    self._out_isize = UInt32(
                        (UInt64(self._out_isize) + UInt64(after - before))
                        & UInt64(0xFFFFFFFF)
                    )
                pos += consumed
                if self._inf.is_done():
                    self._stage = _GZ_TRAILER
                else:
                    break

            elif self._stage == _GZ_TRAILER:
                while pos < n and self._trailer_pos < 8:
                    self._trailer_buf[self._trailer_pos] = chunk[pos]
                    self._trailer_pos += 1
                    pos += 1
                if self._trailer_pos == 8:
                    var exp_crc = (
                        UInt32(self._trailer_buf[0])
                        | (UInt32(self._trailer_buf[1]) << UInt32(8))
                        | (UInt32(self._trailer_buf[2]) << UInt32(16))
                        | (UInt32(self._trailer_buf[3]) << UInt32(24))
                    )
                    var exp_isize = (
                        UInt32(self._trailer_buf[4])
                        | (UInt32(self._trailer_buf[5]) << UInt32(8))
                        | (UInt32(self._trailer_buf[6]) << UInt32(16))
                        | (UInt32(self._trailer_buf[7]) << UInt32(24))
                    )
                    if self._out_crc.finalize() != exp_crc:
                        raise CompressError.corrupt("gzip CRC-32 mismatch")
                    if self._out_isize != exp_isize:
                        raise CompressError.corrupt("gzip ISIZE mismatch")
                    self._stage = _GZ_DONE

            else:
                raise CompressError.corrupt("trailing bytes after gzip trailer")

    def finish(
        mut self,
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        _ = out
        _ = limits
        _ = compressed_basis
        if self._stage != _GZ_DONE:
            raise CompressError.corrupt("truncated gzip stream")

    def decode_into(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        self.reset()
        var basis = compressed_basis if compressed_basis >= 0 else len(data)
        self.write(data, out, limits, compressed_basis=basis)
        self.finish(out, limits, compressed_basis=basis)

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError -> Bytes:
        var dec = Self()
        var init_cap = len(data) * 2
        if init_cap > 65536:
            init_cap = 65536
        if init_cap < 64:
            init_cap = 64
        var out = BytesMut(capacity=init_cap)
        dec.decode_into(data, out, limits, compressed_basis=compressed_basis)
        return out^.freeze()


struct ZlibEncoder(Deinitable, Movable):
    """Pooled/reusable pure-Mojo RFC 1950 zlib encoder (`alloc_spy == 0`)."""

    var _core: _DeflateEncoderCore
    var _adler: Adler32
    var _started: Bool
    var _finished: Bool

    def __init__(out self, level: Int = DEFLATE_DEFAULT_LEVEL):
        self._core = _DeflateEncoderCore(level=level)
        self._adler = Adler32()
        self._started = False
        self._finished = False

    def reset(mut self):
        self._core.reset()
        self._adler.reset()
        self._started = False
        self._finished = False

    @inline(.always)
    def _write_header(mut self, mut out: BytesMut):
        if self._started:
            return
        self._started = True
        # CMF=0x78 (CM=8, CINFO=7), FLG=0x9C -> (0x78*256 + 0x9C) % 31 == 0
        out.push(0x78)
        out.push(0x9C)

    def write(mut self, chunk: Span[UInt8, _], mut out: BytesMut):
        if self._finished:
            self.reset()
        self._write_header(out)
        if len(chunk) > 0:
            self._adler.update(chunk)
            self._core.encode_chunk(chunk, out, is_final=False)

    def finish(mut self, mut out: BytesMut):
        if self._finished:
            return
        self._write_header(out)
        self._core.finish_stream(out)
        _write_u32_be(out, self._adler.finalize())
        self._finished = True

    def encode_into(mut self, src: Span[UInt8, _], mut out: BytesMut):
        self.reset()
        self._write_header(out)
        self._core.encode_chunk(src, out, is_final=True)
        self._core.sink.align_byte(out)
        _write_u32_be(out, adler32(src))
        self._finished = True

    @staticmethod
    def encode(
        src: Span[UInt8, _], level: Int = DEFLATE_DEFAULT_LEVEL
    ) -> Bytes:
        var enc = Self(level=level)
        var est = len(src) // 2 + 48
        if est < 48:
            est = 48
        var out = BytesMut(capacity=est)
        enc.encode_into(src, out)
        return out^.freeze()


comptime _ZL_HDR: UInt8 = 0
comptime _ZL_DEFLATE: UInt8 = 1
comptime _ZL_TRAILER: UInt8 = 2
comptime _ZL_DONE: UInt8 = 3


struct ZlibDecoder(Deinitable, Movable):
    """Pooled/reusable pure-Mojo RFC 1950 zlib streaming decoder (`alloc_spy == 0`).
    """

    var _inf: _InflateCore
    var _stage: UInt8
    var _hdr_buf: Array[UInt8, 2]
    var _hdr_pos: Int
    var _trailer_buf: Array[UInt8, 4]
    var _trailer_pos: Int
    var _adler: Adler32
    var _total_in: Int

    def __init__(out self):
        self._inf = _InflateCore()
        self._stage = _ZL_HDR
        self._hdr_buf = Array[UInt8, 2](fill=UInt8(0))
        self._hdr_pos = 0
        self._trailer_buf = Array[UInt8, 4](fill=UInt8(0))
        self._trailer_pos = 0
        self._adler = Adler32()
        self._total_in = 0

    def reset(mut self):
        self._inf.reset_all()
        self._stage = _ZL_HDR
        self._hdr_pos = 0
        self._trailer_pos = 0
        self._adler.reset()
        self._total_in = 0

    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        var n = len(chunk)
        if n == 0:
            return
        self._total_in += n
        if (
            limits.max_compressed_bytes >= 0
            and self._total_in > limits.max_compressed_bytes
        ):
            raise CompressError.input_too_large(
                "zlib compressed input exceeds max_compressed_bytes"
            )
        var basis = (
            compressed_basis if compressed_basis >= 0 else self._total_in
        )

        var pos = 0
        while pos < n:
            if self._stage == _ZL_HDR:
                while pos < n and self._hdr_pos < 2:
                    self._hdr_buf[self._hdr_pos] = chunk[pos]
                    self._hdr_pos += 1
                    pos += 1
                if self._hdr_pos < 2:
                    break
                var cmf = Int(self._hdr_buf[0])
                var flg = Int(self._hdr_buf[1])
                if ((cmf << 8) | flg) % 31 != 0:
                    raise CompressError.corrupt("invalid zlib header checksum")
                if (cmf & 0x0F) != 8:
                    raise CompressError.corrupt(
                        "unsupported zlib compression method"
                    )
                if (cmf >> 4) > 7:
                    raise CompressError.corrupt("invalid zlib window size")
                if (flg & 0x20) != 0:
                    raise CompressError.corrupt(
                        "preset zlib dictionary not supported"
                    )
                self._stage = _ZL_DEFLATE

            elif self._stage == _ZL_DEFLATE:
                var before = len(out)
                var sub = chunk.unsafe_subspan(offset=pos, length=n - pos)
                var consumed = self._inf.feed(
                    sub,
                    out,
                    limits,
                    is_eof=False,
                    compressed_basis=basis,
                    count_input=False,
                )
                var after = len(out)
                if after > before:
                    self._adler.update(
                        out.as_span().unsafe_subspan(
                            offset=before, length=after - before
                        )
                    )
                pos += consumed
                if self._inf.is_done():
                    self._stage = _ZL_TRAILER
                else:
                    break

            elif self._stage == _ZL_TRAILER:
                while pos < n and self._trailer_pos < 4:
                    self._trailer_buf[self._trailer_pos] = chunk[pos]
                    self._trailer_pos += 1
                    pos += 1
                if self._trailer_pos == 4:
                    var exp_adler = (
                        (UInt32(self._trailer_buf[0]) << UInt32(24))
                        | (UInt32(self._trailer_buf[1]) << UInt32(16))
                        | (UInt32(self._trailer_buf[2]) << UInt32(8))
                        | UInt32(self._trailer_buf[3])
                    )
                    if self._adler.finalize() != exp_adler:
                        raise CompressError.corrupt("zlib Adler-32 mismatch")
                    self._stage = _ZL_DONE

            else:
                raise CompressError.corrupt("trailing bytes after zlib trailer")

    def finish(
        mut self,
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        _ = out
        _ = limits
        _ = compressed_basis
        if self._stage != _ZL_DONE:
            raise CompressError.corrupt("truncated zlib stream")

    def decode_into(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        self.reset()
        var basis = compressed_basis if compressed_basis >= 0 else len(data)
        self.write(data, out, limits, compressed_basis=basis)
        self.finish(out, limits, compressed_basis=basis)

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError -> Bytes:
        var dec = Self()
        var init_cap = len(data) * 2
        if init_cap > 65536:
            init_cap = 65536
        if init_cap < 64:
            init_cap = 64
        var out = BytesMut(capacity=init_cap)
        dec.decode_into(data, out, limits, compressed_basis=compressed_basis)
        return out^.freeze()


# ===-----------------------------------------------------------------------===#
# RFC 7692 `permessage-deflate` Streaming Codecs (Zero `dlopen`, `alloc_spy == 0`)
# ===-----------------------------------------------------------------------===#


comptime _RFC7692_TAIL: Array[UInt8, 4] = [
    UInt8(0x00),
    UInt8(0x00),
    UInt8(0xFF),
    UInt8(0xFF),
]


struct RawDeflateStreamEncoder(Deinitable, Movable):
    """RFC 7692 §7.2.1 raw-DEFLATE streaming encoder with `Z_SYNC_FLUSH` (`00 00 FF FF` stripped).

    Preserves the 32 KiB sliding LZ77 history across messages when
    `no_context_takeover == False`, resets per message when `True`, and achieves
    `alloc_spy == 0` in steady state with zero `dlopen` overhead.
    """

    var _core: _DeflateEncoderCore

    def __init__(out self, level: Int = DEFLATE_DEFAULT_LEVEL):
        self._core = _DeflateEncoderCore(level=level)

    def reset(mut self):
        """Clears the 32 KiB sliding LZ77 history and bit state."""
        self._core.reset()

    def compress_message_sync_flush(
        mut self,
        payload: Span[UInt8, _],
        mut out: BytesMut,
        no_context_takeover: Bool = True,
    ) raises CompressError:
        """Compresses one WebSocket message with `Z_SYNC_FLUSH` and strips `00 00 FF FF`.
        """
        if no_context_takeover:
            self._core.reset()
        if len(payload) > 0:
            self._core.encode_chunk(payload, out, is_final=False)
        self._core.sync_flush_rfc7692(out)
        if no_context_takeover:
            self._core.reset()


struct RawDeflateStreamDecoder(Deinitable, Movable):
    """RFC 7692 §7.2.2 raw-DEFLATE streaming decoder appending `00 00 FF FF`.

    Enforces `DecompressionLimits` incrementally (`max_compressed_bytes`,
    `max_output_bytes`, `max_expansion_ratio` after `ratio_floor_bytes`),
    preserves 32 KiB sliding history across messages when
    `no_context_takeover == False`, and achieves `alloc_spy == 0` in steady state.
    """

    var _inf: _InflateCore

    def __init__(out self):
        self._inf = _InflateCore()

    def reset(mut self):
        """Clears the 32 KiB sliding history window and inflater state."""
        self._inf.reset_all()

    def decompress_message_sync_flush(
        mut self,
        compressed: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        no_context_takeover: Bool = True,
    ) raises CompressError:
        """Decompresses one RFC 7692 `permessage-deflate` payload (appending `00 00 FF FF`).
        """
        if (
            limits.max_compressed_bytes >= 0
            and len(compressed) > limits.max_compressed_bytes
        ):
            raise CompressError.input_too_large(
                "compressed RFC 7692 message exceeds max_compressed_bytes"
            )
        if no_context_takeover:
            self._inf.reset_all()
        else:
            self._inf.reset_for_next_sync_message()

        var basis = len(compressed)
        try:
            var c1 = self._inf.feed(
                compressed,
                out,
                limits,
                is_eof=False,
                compressed_basis=basis,
                count_input=True,
            )
            if c1 != len(compressed):
                raise CompressError.corrupt(
                    "trailing or unconsumed bytes in RFC 7692 deflate message"
                )
            if not self._inf.is_done():
                ref tail = global_constant[_RFC7692_TAIL]()
                var c2 = self._inf.feed(
                    Span(tail),
                    out,
                    limits,
                    is_eof=True,
                    compressed_basis=basis,
                    count_input=False,
                )
                if not self._inf.is_done():
                    if (
                        c2 != 4
                        or self._inf.state != _INF_BLOCK_HDR
                        or self._inf.bitcnt != 0
                    ):
                        raise CompressError.corrupt(
                            "truncated or malformed RFC 7692 deflate message"
                        )
        except err:
            self._inf.reset_all()
            raise err^

        if no_context_takeover:
            self._inf.reset_all()
