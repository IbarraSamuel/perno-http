"""Pure-Mojo RFC 6455 handshake helpers: FIPS 180-4 SHA-1, RFC 4648 Base64, `Sec-WebSocket-Accept`."""

from std.collections import Array, List, Span

from perno_ws.error import WsError, WsErrorCode


comptime WS_GUID: StaticString = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
comptime _B64_ALPHABET: StaticString = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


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

    var h0: UInt32 = 0x67452301
    var h1: UInt32 = 0xEFCDAB89
    var h2: UInt32 = 0x98BADCFE
    var h3: UInt32 = 0x10325476
    var h4: UInt32 = 0xC3D2E1F0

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
                k = 0x5A827999
            elif t < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif t < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6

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


def base64_encode(data: Span[UInt8, _]) -> String:
    """Encodes bytes into standard RFC 4648 Base64 with `=` padding."""
    var n = len(data)
    if n == 0:
        return String()
    var alpha = _B64_ALPHABET.as_bytes()
    var out_cap = ((n + 2) // 3) * 4
    var out = List[UInt8](capacity=out_cap)
    var i = 0
    while i + 3 <= n:
        var b0 = UInt32(data[i])
        var b1 = UInt32(data[i + 1])
        var b2 = UInt32(data[i + 2])
        var triple = (b0 << 16) | (b1 << 8) | b2
        out.append(alpha[Int((triple >> 18) & 0x3F)])
        out.append(alpha[Int((triple >> 12) & 0x3F)])
        out.append(alpha[Int((triple >> 6) & 0x3F)])
        out.append(alpha[Int(triple & 0x3F)])
        i += 3
    var rem = n - i
    if rem == 1:
        var b0 = UInt32(data[i])
        var triple = b0 << 16
        out.append(alpha[Int((triple >> 18) & 0x3F)])
        out.append(alpha[Int((triple >> 12) & 0x3F)])
        out.append(UInt8(ord("=")))
        out.append(UInt8(ord("=")))
    elif rem == 2:
        var b0 = UInt32(data[i])
        var b1 = UInt32(data[i + 1])
        var triple = (b0 << 16) | (b1 << 8)
        out.append(alpha[Int((triple >> 18) & 0x3F)])
        out.append(alpha[Int((triple >> 12) & 0x3F)])
        out.append(alpha[Int((triple >> 6) & 0x3F)])
        out.append(UInt8(ord("=")))
    return String(unsafe_from_utf8=Span(out))


@inline(.always)
def _b64_val(b: UInt8) -> Int:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return Int(b - UInt8(ord("A")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return Int(b - UInt8(ord("a"))) + 26
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0"))) + 52
    if b == UInt8(ord("+")):
        return 62
    if b == UInt8(ord("/")):
        return 63
    return -1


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
