"""Pure-Mojo RFC 6455 handshake helpers: FIPS 180-4 SHA-1, RFC 4648 Base64, `Sec-WebSocket-Accept`."""

from std.builtin.globals import global_constant
from std.collections import Array, List, Span

from perno.bytes import BytesMut
from perno_ws.error import WsError, WsErrorCode


comptime WS_GUID: StaticString = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
comptime _B64_ALPHABET: StaticString = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


def _build_b64_encode_table() -> Array[UInt8, 64]:
    var tbl = Array[UInt8, 64](fill=UInt8(0))
    var src = _B64_ALPHABET.as_bytes()
    for i in range(64):
        tbl[i] = src[i]
    return tbl^


def _build_b64_decode_table() -> Array[Int8, 256]:
    var tbl = Array[Int8, 256](fill=Int8(-1))
    for i in range(26):
        tbl[ord("A") + i] = Int8(i)
        tbl[ord("a") + i] = Int8(26 + i)
    for i in range(10):
        tbl[ord("0") + i] = Int8(52 + i)
    tbl[ord("+")] = Int8(62)
    tbl[ord("/")] = Int8(63)
    return tbl^


comptime _B64_ENCODE_TABLE: Array[UInt8, 64] = _build_b64_encode_table()
comptime _B64_DECODE_TABLE: Array[Int8, 256] = _build_b64_decode_table()
comptime _SHA1_INIT: Array[UInt32, 5] = [
    UInt32(0x67452301),
    UInt32(0xEFCDAB89),
    UInt32(0x98BADCFE),
    UInt32(0x10325476),
    UInt32(0xC3D2E1F0),
]
comptime _SHA1_K: Array[UInt32, 4] = [
    UInt32(0x5A827999),
    UInt32(0x6ED9EBA1),
    UInt32(0x8F1BBCDC),
    UInt32(0xCA62C1D6),
]


@inline(.always)
def _rotl32(x: UInt32, n: UInt32) -> UInt32:
    return (x << n) | (x >> (UInt32(32) - n))


def sha1(data: Span[UInt8, _]) -> Array[UInt8, 20]:
    """Computes raw 20-byte FIPS 180-4 SHA-1 digest in pure Mojo."""
    var msg_len = len(data)
    var bit_len = UInt64(msg_len) * UInt64(8)

    var rem = (msg_len + 9) % 64
    var pad_total = msg_len + 9 + ((64 - rem) if rem != 0 else 0)
    var padded = List[UInt8](capacity=pad_total)
    for i in range(msg_len):
        padded.append(data[i])
    padded.append(0x80)
    while len(padded) + 8 < pad_total:
        padded.append(0x00)
    for shift in range(8):
        var b = UInt8((bit_len >> UInt64((7 - shift) * 8)) & 0xFF)
        padded.append(b)

    ref sha1_init = global_constant[_SHA1_INIT]()
    ref sha1_k = global_constant[_SHA1_K]()
    var h0 = sha1_init[0]
    var h1 = sha1_init[1]
    var h2 = sha1_init[2]
    var h3 = sha1_init[3]
    var h4 = sha1_init[4]

    var w = Array[UInt32, 80](fill=UInt32(0))
    var nblocks = len(padded) // 64
    for blk in range(nblocks):
        var off = blk * 64
        for t in range(16):
            var p = off + t * 4
            w[t] = (
                (UInt32(padded[p]) << 24)
                | (UInt32(padded[p + 1]) << 16)
                | (UInt32(padded[p + 2]) << 8)
                | UInt32(padded[p + 3])
            )
        for t in range(16, 80):
            w[t] = _rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1)

        var a = h0
        var b = h1
        var c = h2
        var d = h3
        var e = h4

        for t in range(80):
            var f: UInt32
            var k: UInt32
            if t < 20:
                f = (b & c) | ((~b) & d)
                k = sha1_k[0]
            elif t < 40:
                f = b ^ c ^ d
                k = sha1_k[1]
            elif t < 60:
                f = (b & c) | (b & d) | (c & d)
                k = sha1_k[2]
            else:
                f = b ^ c ^ d
                k = sha1_k[3]

            var temp = _rotl32(a, 5) + f + e + k + w[t]
            e = d
            d = c
            c = _rotl32(b, 30)
            b = a
            a = temp

        h0 += a
        h1 += b
        h2 += c
        h3 += d
        h4 += e

    var out = Array[UInt8, 20](fill=UInt8(0))
    var hs: Array[UInt32, 5] = [h0, h1, h2, h3, h4]
    for idx in range(5):
        var val = hs[idx]
        out[idx * 4 + 0] = UInt8((val >> 24) & 0xFF)
        out[idx * 4 + 1] = UInt8((val >> 16) & 0xFF)
        out[idx * 4 + 2] = UInt8((val >> 8) & 0xFF)
        out[idx * 4 + 3] = UInt8(val & 0xFF)
    return out^


@inline(.always)
def base64_encoded_len(input_len: Int) -> Int:
    """Returns the exact RFC 4648 Base64 output byte length (including `=` padding).
    """
    if input_len <= 0:
        return 0
    return ((input_len + 2) // 3) * 4


@inline(.always)
def _base64_encode_unchecked(
    data: Span[UInt8, _], dst: MutSpan[UInt8, _]
) -> Int:
    var n = len(data)
    if n == 0:
        return 0
    ref alpha = global_constant[_B64_ENCODE_TABLE]()
    var i = 0
    var o = 0
    while i + 3 <= n:
        var b0 = UInt32(data[i])
        var b1 = UInt32(data[i + 1])
        var b2 = UInt32(data[i + 2])
        var triple = (b0 << 16) | (b1 << 8) | b2
        dst[o] = alpha[Int((triple >> 18) & 0x3F)]
        dst[o + 1] = alpha[Int((triple >> 12) & 0x3F)]
        dst[o + 2] = alpha[Int((triple >> 6) & 0x3F)]
        dst[o + 3] = alpha[Int(triple & 0x3F)]
        i += 3
        o += 4
    var rem = n - i
    if rem == 1:
        var b0 = UInt32(data[i])
        var triple = b0 << 16
        dst[o] = alpha[Int((triple >> 18) & 0x3F)]
        dst[o + 1] = alpha[Int((triple >> 12) & 0x3F)]
        dst[o + 2] = UInt8(ord("="))
        dst[o + 3] = UInt8(ord("="))
        o += 4
    elif rem == 2:
        var b0 = UInt32(data[i])
        var b1 = UInt32(data[i + 1])
        var triple = (b0 << 16) | (b1 << 8)
        dst[o] = alpha[Int((triple >> 18) & 0x3F)]
        dst[o + 1] = alpha[Int((triple >> 12) & 0x3F)]
        dst[o + 2] = alpha[Int((triple >> 6) & 0x3F)]
        dst[o + 3] = UInt8(ord("="))
        o += 4
    return o


def base64_encode_into(
    data: Span[UInt8, _], dst: MutSpan[UInt8, _]
) raises WsError -> Int:
    """Zero-allocation RFC 4648 Base64 encoding into a caller-provided mutable byte span.

    Returns the number of ASCII bytes written (`base64_encoded_len(len(data))`).
    Raises `WsError(WsErrorCode.INVALID_CONFIG)` if `len(dst)` is smaller than
    the required encoded length.
    """
    var needed = base64_encoded_len(len(data))
    if needed == 0:
        return 0
    if len(dst) < needed:
        raise WsError.simple(
            WsErrorCode.INVALID_CONFIG,
            "base64 destination buffer too small",
        )
    return _base64_encode_unchecked(data, dst)


def base64_encode_into(data: Span[UInt8, _], mut dst: BytesMut) -> Int:
    """Encodes bytes into standard RFC 4648 Base64, appending directly into `dst`.

    Performs zero heap allocations when `dst` already has at least
    `base64_encoded_len(len(data))` bytes of spare capacity. Returns the number
    of ASCII bytes appended.
    """
    var needed = base64_encoded_len(len(data))
    if needed == 0:
        return 0
    var spare = dst.writable_spare_span(needed)
    var written = _base64_encode_unchecked(data, spare)
    dst.commit_written(written)
    return written


def base64_encode(data: Span[UInt8, _]) -> String:
    """Encodes bytes into standard RFC 4648 Base64 with `=` padding."""
    var needed = base64_encoded_len(len(data))
    if needed == 0:
        return String()
    if needed <= 256:
        var stack_buf = Array[UInt8, 256](fill=UInt8(0))
        var written = _base64_encode_unchecked(data, Span(stack_buf))
        return String(
            unsafe_from_utf8=Span(stack_buf).unsafe_subspan(
                offset=0, length=written
            )
        )
    var out = List[UInt8](unsafe_uninit_length=needed)
    var written = _base64_encode_unchecked(data, Span(out))
    return String(
        unsafe_from_utf8=Span(out).unsafe_subspan(offset=0, length=written)
    )


@inline(.always)
def _b64_val(b: UInt8) -> Int:
    return Int(global_constant[_B64_DECODE_TABLE]()[Int(b)])


def base64_decode(data: Span[UInt8, _]) raises WsError -> List[UInt8]:
    """Strictly decodes RFC 4648 Base64, rejecting invalid characters or non-canonical padding.
    """
    var n = len(data)
    if n == 0:
        return List[UInt8]()
    if (n % 4) != 0:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED, "invalid base64 length"
        )
    var pad = 0
    if data[n - 1] == UInt8(ord("=")):
        pad += 1
        if data[n - 2] == UInt8(ord("=")):
            pad += 1

    var out = List[UInt8](capacity=(n // 4) * 3 - pad)
    var i = 0
    while i < n:
        var is_last = (i + 4) == n
        var c0 = _b64_val(data[i])
        var c1 = _b64_val(data[i + 1])
        if c0 < 0 or c1 < 0:
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED, "invalid base64 character"
            )
        var b2 = data[i + 2]
        var b3 = data[i + 3]
        if is_last and pad == 2:
            if b2 != UInt8(ord("=")) or b3 != UInt8(ord("=")):
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED, "invalid base64 padding"
                )
            if (c1 & 0x0F) != 0:
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "non-canonical base64 padding bits",
                )
            out.append(UInt8((c0 << 2) | (c1 >> 4)))
        elif is_last and pad == 1:
            var c2 = _b64_val(b2)
            if c2 < 0 or b3 != UInt8(ord("=")):
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED, "invalid base64 padding"
                )
            if (c2 & 0x03) != 0:
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "non-canonical base64 padding bits",
                )
            out.append(UInt8((c0 << 2) | (c1 >> 4)))
            out.append(UInt8(((c1 & 0x0F) << 4) | (c2 >> 2)))
        else:
            var c2 = _b64_val(b2)
            var c3 = _b64_val(b3)
            if c2 < 0 or c3 < 0:
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "invalid base64 character",
                )
            out.append(UInt8((c0 << 2) | (c1 >> 4)))
            out.append(UInt8(((c1 & 0x0F) << 4) | (c2 >> 2)))
            out.append(UInt8(((c2 & 0x03) << 6) | c3))
        i += 4
    return out^


def compute_ws_accept(key: Span[UInt8, _]) -> String:
    """Computes `Base64(SHA1(Sec-WebSocket-Key + WS_GUID))` per RFC 6455 §4.2.2.
    """
    var guid_b = WS_GUID.as_bytes()
    var combined = List[UInt8](capacity=len(key) + len(guid_b))
    for i in range(len(key)):
        combined.append(key[i])
    for i in range(len(guid_b)):
        combined.append(guid_b[i])
    var digest = sha1(Span(combined))
    return base64_encode(Span(digest))


def validate_ws_key(key: Span[UInt8, _]) raises WsError:
    """Validates that `Sec-WebSocket-Key` is canonical 24-byte Base64 of 16 bytes.
    """
    if len(key) != 24:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED, "invalid Sec-WebSocket-Key length"
        )
    var decoded = base64_decode(key)
    if len(decoded) != 16:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "Sec-WebSocket-Key must decode to 16 bytes",
        )
