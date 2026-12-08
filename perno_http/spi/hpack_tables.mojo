"""RFC 7541 HPACK static table (61 entries) and canonical Appendix B Huffman codec."""

from std.builtin.globals import global_constant
from std.collections import Array, Span

from perno.bytes import BytesMut
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderId
from perno_http.spi.simd_scan import ascii_eq_ignore_case_simd


comptime HPACK_STATIC_TABLE_LEN: Int = 61


def hpack_static_header_id(index: Int) -> HeaderId:
    """Returns the interned `HeaderId` for 1-based RFC 7541 static index `1..=61`.
    """
    match index:
        case 15:
            return HeaderId.ACCEPT_CHARSET
        case 16:
            return HeaderId.ACCEPT_ENCODING
        case 17:
            return HeaderId.ACCEPT_LANGUAGE
        case 18:
            return HeaderId.ACCEPT_RANGES
        case 19:
            return HeaderId.ACCEPT
        case 20:
            return HeaderId.ACCESS_CONTROL_ALLOW_ORIGIN
        case 21:
            return HeaderId.AGE
        case 22:
            return HeaderId.ALLOW
        case 23:
            return HeaderId.AUTHORIZATION
        case 24:
            return HeaderId.CACHE_CONTROL
        case 25:
            return HeaderId.CONTENT_DISPOSITION
        case 26:
            return HeaderId.CONTENT_ENCODING
        case 27:
            return HeaderId.CONTENT_LANGUAGE
        case 28:
            return HeaderId.CONTENT_LENGTH
        case 29:
            return HeaderId.CONTENT_LOCATION
        case 30:
            return HeaderId.CONTENT_RANGE
        case 31:
            return HeaderId.CONTENT_TYPE
        case 32:
            return HeaderId.COOKIE
        case 33:
            return HeaderId.DATE
        case 34:
            return HeaderId.ETAG
        case 35:
            return HeaderId.EXPECT
        case 36:
            return HeaderId.EXPIRES
        case 37:
            return HeaderId.FROM
        case 38:
            return HeaderId.HOST
        case 39:
            return HeaderId.IF_MATCH
        case 40:
            return HeaderId.IF_MODIFIED_SINCE
        case 41:
            return HeaderId.IF_NONE_MATCH
        case 42:
            return HeaderId.IF_RANGE
        case 43:
            return HeaderId.IF_UNMODIFIED_SINCE
        case 44:
            return HeaderId.LAST_MODIFIED
        case 46:
            return HeaderId.LOCATION
        case 48:
            return HeaderId.PROXY_AUTHENTICATE
        case 49:
            return HeaderId.PROXY_AUTHORIZATION
        case 50:
            return HeaderId.RANGE
        case 51:
            return HeaderId.REFERER
        case 53:
            return HeaderId.RETRY_AFTER
        case 54:
            return HeaderId.SERVER
        case 55:
            return HeaderId.SET_COOKIE
        case 57:
            return HeaderId.TRANSFER_ENCODING
        case 58:
            return HeaderId.USER_AGENT
        case 59:
            return HeaderId.VARY
        case 60:
            return HeaderId.VIA
        case 61:
            return HeaderId.WWW_AUTHENTICATE
        case _:
            return HeaderId.CUSTOM


def hpack_static_name(index: Int) -> StaticString:
    """Returns the field name for 1-based RFC 7541 static index `1..=61`."""
    match index:
        case 1:
            return ":authority"
        case 2 | 3:
            return ":method"
        case 4 | 5:
            return ":path"
        case 6 | 7:
            return ":scheme"
        case 8 | 9 | 10 | 11 | 12 | 13 | 14:
            return ":status"
        case 15:
            return "accept-charset"
        case 16:
            return "accept-encoding"
        case 17:
            return "accept-language"
        case 18:
            return "accept-ranges"
        case 19:
            return "accept"
        case 20:
            return "access-control-allow-origin"
        case 21:
            return "age"
        case 22:
            return "allow"
        case 23:
            return "authorization"
        case 24:
            return "cache-control"
        case 25:
            return "content-disposition"
        case 26:
            return "content-encoding"
        case 27:
            return "content-language"
        case 28:
            return "content-length"
        case 29:
            return "content-location"
        case 30:
            return "content-range"
        case 31:
            return "content-type"
        case 32:
            return "cookie"
        case 33:
            return "date"
        case 34:
            return "etag"
        case 35:
            return "expect"
        case 36:
            return "expires"
        case 37:
            return "from"
        case 38:
            return "host"
        case 39:
            return "if-match"
        case 40:
            return "if-modified-since"
        case 41:
            return "if-none-match"
        case 42:
            return "if-range"
        case 43:
            return "if-unmodified-since"
        case 44:
            return "last-modified"
        case 45:
            return "link"
        case 46:
            return "location"
        case 47:
            return "max-forwards"
        case 48:
            return "proxy-authenticate"
        case 49:
            return "proxy-authorization"
        case 50:
            return "range"
        case 51:
            return "referer"
        case 52:
            return "refresh"
        case 53:
            return "retry-after"
        case 54:
            return "server"
        case 55:
            return "set-cookie"
        case 56:
            return "strict-transport-security"
        case 57:
            return "transfer-encoding"
        case 58:
            return "user-agent"
        case 59:
            return "vary"
        case 60:
            return "via"
        case 61:
            return "www-authenticate"
        case _:
            return ""


def hpack_static_value(index: Int) -> StaticString:
    """Returns the field value for 1-based RFC 7541 static index `1..=61`."""
    match index:
        case 2:
            return "GET"
        case 3:
            return "POST"
        case 4:
            return "/"
        case 5:
            return "/index.html"
        case 6:
            return "http"
        case 7:
            return "https"
        case 8:
            return "200"
        case 9:
            return "204"
        case 10:
            return "206"
        case 11:
            return "304"
        case 12:
            return "400"
        case 13:
            return "404"
        case 14:
            return "500"
        case 16:
            return "gzip, deflate"
        case _:
            return ""


def hpack_static_find(
    id: HeaderId, name: Span[UInt8, _], value: Span[UInt8, _]
) -> Tuple[Int, Bool]:
    """Finds best static-table match `(index, exact_name_and_value)`.

    Returns `(0, False)` if no static entry matches the name.
    """
    if id != HeaderId.CUSTOM:
        if id == HeaderId.ACCEPT_ENCODING:
            if (
                ascii_eq_ignore_case_simd(
                    value, StringSpan("gzip, deflate").as_bytes()
                )
                and len(value) == 13
            ):
                # Exact byte check for value
                var vb = value
                var ref_b = StringSpan("gzip, deflate").as_bytes()
                var eq = True
                for i in range(13):
                    if vb[i] != ref_b[i]:
                        eq = False
                        break
                if eq:
                    return (16, True)
            return (16, False)
        for idx in range(15, 62):
            if hpack_static_header_id(idx) == id:
                return (idx, len(value) == 0)
        return (0, False)

    # Custom header name (check pseudo-headers or link/max-forwards/refresh/sts)
    var name_idx = 0
    for idx in range(1, 62):
        var sn = hpack_static_name(idx).as_bytes()
        if len(sn) == len(name):
            var eq = True
            for i in range(len(name)):
                if name[i] != sn[i]:
                    eq = False
                    break
            if eq:
                if name_idx == 0:
                    name_idx = idx
                var sv = hpack_static_value(idx).as_bytes()
                if len(sv) == len(value):
                    var veq = True
                    for j in range(len(value)):
                        if value[j] != sv[j]:
                            veq = False
                            break
                    if veq:
                        return (idx, True)
    return (name_idx, False)


# ===-----------------------------------------------------------------------===#
# RFC 7541 Appendix B Canonical Huffman Codes (256 Symbols + Symbol 256 EOS)
# ===-----------------------------------------------------------------------===#


def _huff_bitlen(sym: Int) -> UInt8:
    """RFC 7541 Appendix B canonical bit lengths for symbols `0..=256`."""
    comptime lens: Array[UInt8, 257] = [
        # 0..15
        13,
        23,
        28,
        28,
        28,
        28,
        28,
        28,
        28,
        24,
        30,
        28,
        28,
        30,
        28,
        28,
        # 16..31
        28,
        28,
        28,
        28,
        28,
        28,
        30,
        28,
        28,
        28,
        28,
        28,
        28,
        28,
        28,
        28,
        # 32..47 (' ' .. '/')
        6,
        10,
        10,
        12,
        13,
        6,
        8,
        11,
        10,
        10,
        8,
        11,
        8,
        6,
        6,
        6,
        # 48..63 ('0' .. '?')
        5,
        5,
        5,
        6,
        6,
        6,
        6,
        6,
        6,
        6,
        7,
        8,
        15,
        6,
        12,
        10,
        # 64..79 ('@' .. 'O')
        13,
        6,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        # 80..95 ('P' .. '_')
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        7,
        8,
        7,
        8,
        13,
        19,
        13,
        14,
        6,
        # 96..111 ('`' .. 'o')
        15,
        5,
        6,
        5,
        6,
        5,
        6,
        6,
        6,
        5,
        7,
        7,
        6,
        6,
        6,
        5,
        # 112..127 ('p' .. DEL)
        6,
        7,
        6,
        5,
        5,
        6,
        7,
        7,
        7,
        7,
        7,
        15,
        11,
        14,
        13,
        28,
        # 128..143
        20,
        22,
        20,
        20,
        22,
        22,
        22,
        23,
        22,
        23,
        23,
        23,
        23,
        23,
        24,
        23,
        # 144..159
        24,
        24,
        22,
        23,
        24,
        23,
        23,
        23,
        23,
        21,
        22,
        23,
        22,
        23,
        23,
        24,
        # 160..175
        22,
        21,
        20,
        22,
        22,
        23,
        23,
        21,
        23,
        22,
        22,
        24,
        21,
        22,
        23,
        23,
        # 176..191
        21,
        21,
        22,
        21,
        23,
        22,
        23,
        23,
        20,
        22,
        22,
        22,
        23,
        22,
        22,
        23,
        # 192..207
        26,
        26,
        20,
        19,
        22,
        23,
        22,
        25,
        26,
        26,
        26,
        27,
        27,
        26,
        24,
        25,
        # 208..223
        19,
        21,
        26,
        27,
        27,
        26,
        27,
        24,
        21,
        21,
        26,
        26,
        28,
        27,
        27,
        27,
        # 224..239
        20,
        24,
        20,
        21,
        22,
        21,
        21,
        23,
        22,
        22,
        25,
        25,
        24,
        24,
        26,
        23,
        # 240..255
        26,
        27,
        26,
        26,
        27,
        27,
        27,
        27,
        27,
        28,
        27,
        27,
        27,
        27,
        27,
        26,
        # 256 (EOS)
        30,
    ]
    return global_constant[lens]()[sym]


@fieldwise_init
struct _HuffDecodeTables(Copyable, Defaultable, Deinitable, Movable):
    """Canonical RFC 7541 Appendix B encode/decode tables built cleanly once."""

    var enc_code: Array[UInt32, 257]
    var enc_len: Array[UInt8, 257]
    var fast_sym: Array[Int16, 256]
    var fast_len: Array[UInt8, 256]
    var first_code: Array[UInt32, 31]
    var count_len: Array[UInt16, 31]
    var base_idx: Array[UInt16, 31]
    var sorted_syms: Array[UInt16, 257]

    def __init__(out self):
        self.enc_code = Array[UInt32, 257](fill=UInt32(0))
        self.enc_len = Array[UInt8, 257](fill=UInt8(0))
        self.fast_sym = Array[Int16, 256](fill=Int16(-1))
        self.fast_len = Array[UInt8, 256](fill=UInt8(0))
        self.first_code = Array[UInt32, 31](fill=UInt32(0))
        self.count_len = Array[UInt16, 31](fill=UInt16(0))
        self.base_idx = Array[UInt16, 31](fill=UInt16(0))
        self.sorted_syms = Array[UInt16, 257](fill=UInt16(0))

        for s in range(257):
            var l = _huff_bitlen(s)
            self.enc_len[s] = l
            self.count_len[Int(l)] += 1

        # Compute canonical first_code[L] and base_idx[L]
        var code: UInt32 = 0
        var idx: UInt16 = 0
        for l in range(1, 31):
            self.first_code[l] = code
            self.base_idx[l] = idx
            var cnt = UInt32(self.count_len[l])
            idx += self.count_len[l]
            code = (code + cnt) << 1

        # Assign canonical codes and sorted symbol table in symbol order
        var next_code = Array[UInt32, 31](fill=UInt32(0))
        var next_idx = Array[UInt16, 31](fill=UInt16(0))
        for l in range(1, 31):
            next_code[l] = self.first_code[l]
            next_idx[l] = self.base_idx[l]

        for s in range(257):
            var l = Int(self.enc_len[s])
            var c = next_code[l]
            next_code[l] = c + 1
            self.enc_code[s] = c
            var slot = Int(next_idx[l])
            next_idx[l] = UInt16(slot + 1)
            self.sorted_syms[slot] = UInt16(s)

            # Populate 8-bit fast lookup for symbols with bit_len <= 8
            if l <= 8:
                var shift = 8 - l
                var base_p = Int(c) << shift
                var span_cnt = 1 << shift
                for suffix in range(span_cnt):
                    var b_idx = base_p + suffix
                    self.fast_sym[b_idx] = Int16(s)
                    self.fast_len[b_idx] = UInt8(l)


comptime _HUFF_TABLES = _HuffDecodeTables()


def hpack_huffman_encoded_len(data: Span[UInt8, _]) -> Int:
    """Returns exact byte length of Huffman-encoded `data` (zero allocs)."""
    ref tbl = global_constant[_HUFF_TABLES]()
    var bits: Int = 0
    for i in range(len(data)):
        bits += Int(tbl.enc_len[Int(data[i])])
    return (bits + 7) >> 3


def hpack_huffman_encode(data: Span[UInt8, _], mut dst: BytesMut):
    """Huffman-encodes `data` into `dst` with EOS `1`-bit padding."""
    var n = len(data)
    if n == 0:
        return
    ref tbl = global_constant[_HUFF_TABLES]()
    var est_bytes = (n * 8 + 7) // 8 + 4
    dst.reserve(est_bytes)
    var acc: UInt64 = 0
    var acc_bits: Int = 0
    for i in range(n):
        var sym = Int(data[i])
        var code = UInt64(tbl.enc_code[sym])
        var clen = Int(tbl.enc_len[sym])
        acc = (acc << UInt64(clen)) | code
        acc_bits += clen
        while acc_bits >= 8:
            acc_bits -= 8
            dst.push(UInt8((acc >> UInt64(acc_bits)) & UInt64(0xFF)))
    if acc_bits > 0:
        var pad_bits = 8 - acc_bits
        var last = (
            (acc << UInt64(pad_bits)) | UInt64((1 << pad_bits) - 1)
        ) & UInt64(0xFF)
        dst.push(UInt8(last))


def hpack_huffman_decode(
    src: Span[UInt8, _], mut dst: BytesMut, max_decoded_len: Int = 1048576
) raises HttpError:
    """Decodes an RFC 7541 Appendix B Huffman-encoded byte span into `dst`.

    Strictly enforces:
      - No EOS symbol (`256`) inside the string -> `COMPRESSION_ERROR`.
      - Trailing padding `<= 7` bits -> `COMPRESSION_ERROR`.
      - Trailing padding all `1`s (MSB prefix of EOS) -> `COMPRESSION_ERROR`.
    """
    var n = len(src)
    if n == 0:
        return

    ref tbl = global_constant[_HUFF_TABLES]()
    var start_len = len(dst)
    var acc: UInt64 = 0
    var acc_bits: Int = 0
    var pos: Int = 0

    while True:
        while acc_bits < 32 and pos < n:
            acc = (acc << UInt64(8)) | UInt64(src[pos])
            acc_bits += 8
            pos += 1

        if acc_bits == 0:
            break

        if acc_bits >= 8:
            var top8 = Int((acc >> UInt64(acc_bits - 8)) & UInt64(0xFF))
            var flen = Int(tbl.fast_len[top8])
            if flen > 0:
                var fsym = UInt8(tbl.fast_sym[top8])
                if len(dst) - start_len + 1 > max_decoded_len:
                    raise HttpError.simple(
                        HttpErrorCode.HEADER_TOO_LARGE,
                        "Huffman decoded string exceeds limit",
                    )
                dst.push(fsym)
                acc_bits -= flen
                continue

        # Either acc_bits < 8 (tail) or symbol bit-length > 8
        var matched = False
        var max_try = acc_bits if acc_bits < 30 else 30
        if max_try >= 5:
            var l_start = 5 if acc_bits < 8 else 9
            for l in range(l_start, max_try + 1):
                var cnt = Int(tbl.count_len[l])
                if cnt == 0:
                    continue
                var cand = UInt32(
                    (acc >> UInt64(acc_bits - l))
                    & ((UInt64(1) << UInt64(l)) - UInt64(1))
                )
                var fc = tbl.first_code[l]
                if cand >= fc and cand < fc + UInt32(cnt):
                    var sym_idx = Int(tbl.base_idx[l]) + Int(cand - fc)
                    var sym = Int(tbl.sorted_syms[sym_idx])
                    if sym == 256:
                        raise HttpError.simple(
                            HttpErrorCode.COMPRESSION_ERROR,
                            "EOS symbol encountered in HPACK Huffman string",
                        )
                    if len(dst) - start_len + 1 > max_decoded_len:
                        raise HttpError.simple(
                            HttpErrorCode.HEADER_TOO_LARGE,
                            "Huffman decoded string exceeds limit",
                        )
                    dst.push(UInt8(sym))
                    acc_bits -= l
                    matched = True
                    break

        if matched:
            continue

        # No symbol could complete. If more input exists, wait? No: we already
        # filled up to 32 bits (max code len is 30), so if pos < n we couldn't
        # fail to match unless a code wasn't found (impossible in full prefix tree).
        if pos < n:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "invalid HPACK Huffman code sequence",
            )

        # End of input: remaining `acc_bits` MUST be valid EOS padding:
        #   1) <= 7 bits
        #   2) all 1s
        if acc_bits > 7:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK Huffman padding exceeds 7 bits",
            )
        var ones_mask = (UInt64(1) << UInt64(acc_bits)) - UInt64(1)
        if (acc & ones_mask) != ones_mask:
            raise HttpError.simple(
                HttpErrorCode.COMPRESSION_ERROR,
                "HPACK Huffman padding is not MSB of EOS",
            )
        break
