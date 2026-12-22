"""SIMD byte-scanning and ASCII validation primitives (`perno_http.spi.simd_scan`).

All routines use `simd_width_of[DType.uint8]()` with explicit scalar tail
handling for `0..SIMD_WIDTH-1` unaligned lengths and arbitrary chunk splits.
"""

from std.benchmark import keep
from std.bit import count_trailing_zeros
from std.builtin.globals import global_constant
from std.collections import Array, MutSpan, Span
from std.memory import ImmPointer, MutPointer, pack_bits
from std.sys.info import simd_width_of

from perno.bytes import (
    ascii_to_lower as _bytes_ascii_to_lower,
    ascii_to_lower_in_place as _bytes_ascii_to_lower_in_place,
    find_crlf as _bytes_find_crlf,
    find_crlf_crlf as _bytes_find_crlf_crlf,
    memchr as _bytes_memchr,
)


comptime SIMD_WIDTH: Int = simd_width_of[DType.uint8]()
comptime H2_CLIENT_PREFACE: StaticString = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


@fieldwise_init
struct PrefaceMatch(Equatable, TrivialRegisterPassable, Writable):
    """Result of incremental HTTP/2 connection preface prefix matching."""

    var code: UInt8

    comptime NEED_MORE = Self(0)
    comptime MATCHED = Self(1)
    comptime MISMATCH = Self(2)

    def write_to(self, mut writer: Some[Writer]):
        if self.code == 0:
            writer.write("NEED_MORE")
        elif self.code == 1:
            writer.write("MATCHED")
        else:
            writer.write("MISMATCH")


def _build_tchar_lut() -> Array[UInt8, 256]:
    var lut = Array[UInt8, 256](fill=UInt8(0))
    for i in range(ord("a"), ord("z") + 1):
        lut[i] = UInt8(1)
    for i in range(ord("A"), ord("Z") + 1):
        lut[i] = UInt8(1)
    for i in range(ord("0"), ord("9") + 1):
        lut[i] = UInt8(1)
    lut[ord("!")] = UInt8(1)
    lut[ord("#")] = UInt8(1)
    lut[ord("$")] = UInt8(1)
    lut[ord("%")] = UInt8(1)
    lut[ord("&")] = UInt8(1)
    lut[ord("'")] = UInt8(1)
    lut[ord("*")] = UInt8(1)
    lut[ord("+")] = UInt8(1)
    lut[ord("-")] = UInt8(1)
    lut[ord(".")] = UInt8(1)
    lut[ord("^")] = UInt8(1)
    lut[ord("_")] = UInt8(1)
    lut[ord("`")] = UInt8(1)
    lut[ord("|")] = UInt8(1)
    lut[ord("~")] = UInt8(1)
    return lut^


def _build_hex_val_lut() -> Array[Int8, 256]:
    var lut = Array[Int8, 256](fill=Int8(-1))
    for i in range(10):
        lut[ord("0") + i] = Int8(i)
    for i in range(6):
        lut[ord("a") + i] = Int8(10 + i)
        lut[ord("A") + i] = Int8(10 + i)
    return lut^


comptime _TCHAR_LUT: Array[UInt8, 256] = _build_tchar_lut()
comptime _HEX_VAL_LUT: Array[Int8, 256] = _build_hex_val_lut()
comptime _HEX_LOWER_LUT: Array[UInt8, 16] = [
    UInt8(ord("0")),
    UInt8(ord("1")),
    UInt8(ord("2")),
    UInt8(ord("3")),
    UInt8(ord("4")),
    UInt8(ord("5")),
    UInt8(ord("6")),
    UInt8(ord("7")),
    UInt8(ord("8")),
    UInt8(ord("9")),
    UInt8(ord("a")),
    UInt8(ord("b")),
    UInt8(ord("c")),
    UInt8(ord("d")),
    UInt8(ord("e")),
    UInt8(ord("f")),
]


@inline(.always)
def _is_tchar_scalar(b: UInt8) -> Bool:
    return global_constant[_TCHAR_LUT]()[Int(b)] != 0


@inline(.always)
def _hex_digit_val_lut(b: UInt8) -> Int:
    return Int(global_constant[_HEX_VAL_LUT]()[Int(b)])


@inline(.always)
def _is_tchar_simd[
    w: SIMDLength
](v: SIMD[DType.uint8, w]) -> SIMD[DType.bool, w]:
    """Vectorized RFC 9110 Section 5.6.2 `tchar` check via compact range/bitmask ops.

    Exact match for `0-9`, `A-Z`, `a-z`, and `!#$%&'*+-.^_`|~` across all 256 byte values.
    """
    var is_alpha = (
        (v | SIMD[DType.uint8, w](UInt8(0x20)))
        - SIMD[DType.uint8, w](UInt8(0x61))
    ).le(SIMD[DType.uint8, w](UInt8(25)))
    var is_digit = (v - SIMD[DType.uint8, w](UInt8(0x30))).le(
        SIMD[DType.uint8, w](UInt8(9))
    )
    var is_caret_under_tick = (v - SIMD[DType.uint8, w](UInt8(0x5E))).le(
        SIMD[DType.uint8, w](UInt8(2))
    )
    var is_pipe_tilde = (v & SIMD[DType.uint8, w](UInt8(0xFD))).eq(
        SIMD[DType.uint8, w](UInt8(0x7C))
    )
    # 0x21..0x2E excluding 0x22 ('"'), 0x28 ('('), 0x29 (')'), 0x2C (',')
    var is_punct = (
        (v - SIMD[DType.uint8, w](UInt8(0x21))).le(
            SIMD[DType.uint8, w](UInt8(13))
        )
        & v.ne(SIMD[DType.uint8, w](UInt8(0x22)))
        & (v - SIMD[DType.uint8, w](UInt8(0x28))).gt(
            SIMD[DType.uint8, w](UInt8(1))
        )
        & v.ne(SIMD[DType.uint8, w](UInt8(0x2C)))
    )
    return is_alpha | is_digit | is_caret_under_tick | is_pipe_tilde | is_punct


@inline(.always)
def _is_header_vchar_simd[
    w: SIMDLength
](v: SIMD[DType.uint8, w]) -> SIMD[DType.bool, w]:
    """Vectorized RFC 9110 Section 5.5 field-value byte check (`HTAB`, `SP..~`, `obs-text`).
    """
    var is_htab = v.eq(SIMD[DType.uint8, w](UInt8(0x09)))
    var is_vchar_sp = v.ge(SIMD[DType.uint8, w](UInt8(0x20))) & v.le(
        SIMD[DType.uint8, w](UInt8(0x7E))
    )
    var is_obs = v.ge(SIMD[DType.uint8, w](UInt8(0x80)))
    return is_htab | is_vchar_sp | is_obs


@inline(.always)
def _is_header_vchar_scalar(b: UInt8) -> Bool:
    return b == 0x09 or (b >= 0x20 and b <= 0x7E) or b >= 0x80


@inline(.always)
def _ascii_lower_scalar(b: UInt8) -> UInt8:
    if b >= UInt8(65) and b <= UInt8(90):
        return b | UInt8(32)
    return b


@inline(.always)
def find_byte(data: Span[UInt8, _], needle: UInt8) -> Int:
    """SIMD scan returning the first index of `needle` in `data`, or `-1`."""
    return _bytes_memchr(data, needle)


def find_cr_or_lf(data: Span[UInt8, _]) -> Int:
    """Single-pass SIMD scan returning the first index of `\\r` or `\\n`, or `-1`.
    """
    var n = len(data)
    if n == 0:
        return -1
    var ptr = (
        data.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    comptime w = SIMD_WIDTH
    var cr_v = SIMD[DType.uint8, w](UInt8(13))
    var lf_v = SIMD[DType.uint8, w](UInt8(10))
    var i = 0
    while i + w <= n:
        var chunk = ptr.unsafe_load[width=w](i)
        var bits = pack_bits(chunk.eq(cr_v) | chunk.eq(lf_v))
        if bits != 0:
            keep(data)
            return i + Int(count_trailing_zeros(bits))
        i += w
    while i < n:
        var b = ptr[unsafe_offset=i]
        if b == UInt8(13) or b == UInt8(10):
            keep(data)
            return i
        i += 1
    keep(data)
    return -1


@inline(.always)
def find_crlf(data: Span[UInt8, _]) -> Int:
    """SIMD scan returning the index of the first `\\r\\n` in `data`, or `-1`.
    """
    return _bytes_find_crlf(data)


@inline(.always)
def find_crlf_crlf(data: Span[UInt8, _]) -> Int:
    """SIMD scan returning the index of the first `\\r\\n\\r\\n` in `data`, or `-1`.
    """
    return _bytes_find_crlf_crlf(data)


def scan_header_name_end(data: Span[UInt8, _]) -> Tuple[Int, Bool]:
    """SIMD header-name scanner finding `:` and validating RFC 9110 `tchar`s.

    Returns `(colon_idx, all_valid)`:
      - When `:` is found: `colon_idx >= 0` and `all_valid` is `True` iff
        `colon_idx > 0` and every byte in `data[0:colon_idx]` is a valid `tchar`
        (rejecting spaces before `:`, empty names, and CTLs).
      - When `:` is not found: `(-1, all_tchar_so_far)`.
    """
    var n = len(data)
    if n == 0:
        return (-1, False)
    var ptr = (
        data.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    comptime w = SIMD_WIDTH
    var colon_v = SIMD[DType.uint8, w](UInt8(ord(":")))
    var i = 0
    while i + w <= n:
        var v = ptr.unsafe_load[width=w](i)
        var is_colon = v.eq(colon_v)
        var is_tchar = _is_tchar_simd[w](v)
        var stop_bits = pack_bits(is_colon | (~is_tchar))
        if stop_bits != 0:
            var lane = Int(count_trailing_zeros(stop_bits))
            var pos = i + lane
            if ptr[unsafe_offset=pos] == UInt8(ord(":")):
                keep(data)
                return (pos, pos > 0)
            # Invalid byte before colon; scan forward for colon if present.
            var tail_colon = find_byte(
                data.unsafe_subspan(offset=pos + 1, length=n - pos - 1),
                UInt8(ord(":")),
            )
            keep(data)
            if tail_colon >= 0:
                return (pos + 1 + tail_colon, False)
            return (-1, False)
        i += w
    while i < n:
        var b = ptr[unsafe_offset=i]
        if b == UInt8(ord(":")):
            keep(data)
            return (i, i > 0)
        if not _is_tchar_scalar(b):
            var tail_colon = find_byte(
                data.unsafe_subspan(offset=i + 1, length=n - i - 1),
                UInt8(ord(":")),
            )
            keep(data)
            if tail_colon >= 0:
                return (i + 1 + tail_colon, False)
            return (-1, False)
        i += 1
    keep(data)
    return (-1, True)


def validate_header_name_simd(data: Span[UInt8, _]) -> Bool:
    """Validates HTTP field name bytes via SIMD (`1*tchar` per RFC 9110 §5.6.2).
    """
    var n = len(data)
    if n == 0:
        return False
    var ptr = (
        data.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    comptime w = SIMD_WIDTH
    var i = 0
    while i + w <= n:
        var v = ptr.unsafe_load[width=w](i)
        if not _is_tchar_simd[w](v).reduce_and():
            keep(data)
            return False
        i += w
    while i < n:
        if not _is_tchar_scalar(ptr[unsafe_offset=i]):
            keep(data)
            return False
        i += 1
    keep(data)
    return True


def validate_header_value_simd(data: Span[UInt8, _]) -> Bool:
    """Validates HTTP field value bytes via SIMD (`HTAB`, `0x20..0x7E`, `0x80..0xFF`).

    Rejects `NUL` (`0x00`), `CR` (`0x0D`), `LF` (`0x0A`), `DEL` (`0x7F`), and
    all other control characters.
    """
    var n = len(data)
    if n == 0:
        return True
    var ptr = (
        data.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    comptime w = SIMD_WIDTH
    var i = 0
    while i + w <= n:
        var v = ptr.unsafe_load[width=w](i)
        var ok = _is_header_vchar_simd[w](v)
        if not ok.reduce_and():
            keep(data)
            return False
        i += w
    while i < n:
        if not _is_header_vchar_scalar(ptr[unsafe_offset=i]):
            keep(data)
            return False
        i += 1
    keep(data)
    return True


@inline(.always)
def ascii_tolower_simd(dst: MutSpan[UInt8, _], src: Span[UInt8, _]):
    """Copies `src` into `dst` while lowercasing ASCII `A-Z` via SIMD."""
    _bytes_ascii_to_lower(src, dst)


@inline(.always)
def ascii_tolower_inplace_simd(data: MutSpan[UInt8, _]):
    """Lowercases ASCII `A-Z` in-place via SIMD."""
    _bytes_ascii_to_lower_in_place(data)


def ascii_eq_ignore_case_simd(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    """SIMD ASCII case-insensitive equality over two byte spans."""
    var n = len(a)
    if n != len(b):
        return False
    if n == 0:
        return True
    var pa = (
        a.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var pb = (
        b.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    comptime w = SIMD_WIDTH
    var a_upper = SIMD[DType.uint8, w](UInt8(65))
    var z_upper = SIMD[DType.uint8, w](UInt8(90))
    var bit32 = SIMD[DType.uint8, w](UInt8(32))
    var i = 0
    while i + w <= n:
        var va = pa.unsafe_load[width=w](i)
        var vb = pb.unsafe_load[width=w](i)
        var la = (va.ge(a_upper) & va.le(z_upper)).select(va | bit32, va)
        var lb = (vb.ge(a_upper) & vb.le(z_upper)).select(vb | bit32, vb)
        if not la.eq(lb).reduce_and():
            keep(a)
            keep(b)
            return False
        i += w
    while i < n:
        if _ascii_lower_scalar(pa[unsafe_offset=i]) != _ascii_lower_scalar(
            pb[unsafe_offset=i]
        ):
            keep(a)
            keep(b)
            return False
        i += 1
    keep(a)
    keep(b)
    return True


def is_h2_preface_prefix(data: Span[UInt8, _]) -> PrefaceMatch:
    """Checks `data` against the 24-byte HTTP/2 connection preface prefix.

    Returns:
      - `PrefaceMatch.MISMATCH` if any received byte differs from
        `"PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n"`.
      - `PrefaceMatch.MATCHED` if `len(data) >= 24` and all 24 bytes match.
      - `PrefaceMatch.NEED_MORE` if `len(data) < 24` and all received bytes match.
    """
    var pref = H2_CLIENT_PREFACE.as_bytes()
    var n = len(data)
    var check_len = n if n < len(pref) else len(pref)
    if check_len >= 16:
        var pa = (
            data.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        var pb = (
            pref.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        var va = pa.unsafe_load[width=16](0)
        var vb = pb.unsafe_load[width=16](0)
        if not va.eq(vb).reduce_and():
            keep(data)
            return PrefaceMatch.MISMATCH
        for i in range(16, check_len):
            if data[i] != pref[i]:
                return PrefaceMatch.MISMATCH
        keep(data)
    else:
        for i in range(check_len):
            if data[i] != pref[i]:
                return PrefaceMatch.MISMATCH
    if n >= len(pref):
        return PrefaceMatch.MATCHED
    return PrefaceMatch.NEED_MORE
