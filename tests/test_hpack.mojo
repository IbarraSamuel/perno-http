"""M2 unit, RFC 7541 Appendix C test vectors, error & alloc_spy==0 tests for HPACK."""

from std.collections import List, Span
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno.bytes import Bytes, BytesMut
from perno_http.body import Body
from perno_http.error import HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.spi.hpack import (
    HpackDecoder,
    HpackDynamicTable,
    HpackEncoder,
    HpackPseudoHeaders,
    _decode_int,
    _encode_int,
)
from perno_http.spi.hpack_tables import (
    hpack_huffman_decode,
    hpack_huffman_encode,
    hpack_static_name,
    hpack_static_value,
)
from perno_http.status import StatusCode
from tests.support.alloc_spy_guard import AllocSpy


def _from_hex(hex_str: StaticString) -> Bytes:
    var b = hex_str.as_bytes()
    var bm = BytesMut(capacity=len(b) // 2)
    var i = 0
    while i + 1 < len(b):
        var c0 = b[i]
        if c0 == UInt8(ord(" ")):
            i += 1
            continue
        var c1 = b[i + 1]
        var hi = _hex_val(c0)
        var lo = _hex_val(c1)
        bm.push(UInt8((hi << 4) | lo))
        i += 2
    return bm^.freeze()


def _hex_val(c: UInt8) -> Int:
    if c >= UInt8(ord("0")) and c <= UInt8(ord("9")):
        return Int(c - UInt8(ord("0")))
    if c >= UInt8(ord("a")) and c <= UInt8(ord("f")):
        return Int(c - UInt8(ord("a"))) + 10
    if c >= UInt8(ord("A")) and c <= UInt8(ord("F")):
        return Int(c - UInt8(ord("A"))) + 10
    return 0


def test_huffman_roundtrip_all_256_bytes_and_eos_padding_errors() raises:
    # 1. Roundtrip all 256 byte values individually & together
    var all_bytes = BytesMut(capacity=256)
    for b in range(256):
        all_bytes.push(UInt8(b))
        var single = BytesMut(capacity=1)
        single.push(UInt8(b))
        var enc = BytesMut(capacity=8)
        hpack_huffman_encode(single.as_span(), enc)
        var dec = BytesMut(capacity=4)
        hpack_huffman_decode(enc.as_span(), dec)
        assert_equal(len(dec), 1)
        assert_equal(dec[0], UInt8(b))

    var enc_all = BytesMut(capacity=1024)
    hpack_huffman_encode(all_bytes.as_span(), enc_all)
    var dec_all = BytesMut(capacity=256)
    hpack_huffman_decode(enc_all.as_span(), dec_all)
    assert_equal(dec_all^.freeze(), all_bytes^.freeze())

    # 2. Padding > 7 bits (0xFF = 8 ones) -> COMPRESSION_ERROR
    var pad8 = _from_hex("ff")
    var out = BytesMut()
    var got_err = False
    try:
        hpack_huffman_decode(pad8.as_span(), out)
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)

    # 3. Non-1s padding ('0' = 00000, pad = 110 -> 0x06) -> COMPRESSION_ERROR
    var bad_pad = _from_hex("06")
    out.clear()
    got_err = False
    try:
        hpack_huffman_decode(bad_pad.as_span(), out)
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)

    # 4. Explicit EOS symbol (30 ones = ff ff ff fc) -> COMPRESSION_ERROR
    var eos_bytes = _from_hex("fffffffc")
    out.clear()
    got_err = False
    try:
        hpack_huffman_decode(eos_bytes.as_span(), out)
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)


def test_rfc7541_appendix_c_vectors() raises:
    assert_equal(hpack_static_name(1), ":authority")
    assert_equal(hpack_static_value(2), "GET")
    assert_equal(hpack_static_value(16), "gzip, deflate")

    # C.2.1: Literal Header Field with Indexing (custom-key: custom-header)
    var dec = HpackDecoder()
    var c21 = _from_hex(
        "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572"
    )
    var l21 = dec.decode_raw_list(c21.as_span())
    assert_equal(len(l21), 1)
    assert_equal(l21[0][0], Bytes.from_static("custom-key"))
    assert_equal(l21[0][1], Bytes.from_static("custom-header"))
    assert_equal(len(dec.dyn_table), 1)
    assert_equal(dec.dyn_table.current_size(), 55)

    # C.2.2: Literal Header Field without Indexing (:path: /sample/path)
    dec.reset()
    var c22 = _from_hex("040c 2f73 616d 706c 652f 7061 7468")
    var l22 = dec.decode_raw_list(c22.as_span())
    assert_equal(len(l22), 1)
    assert_equal(l22[0][0], Bytes.from_static(":path"))
    assert_equal(l22[0][1], Bytes.from_static("/sample/path"))
    assert_equal(len(dec.dyn_table), 0)

    # C.2.3: Literal Header Field Never Indexed (password: secret)
    var c23 = _from_hex("1008 7061 7373 776f 7264 0673 6563 7265 74")
    var l23 = dec.decode_raw_list(c23.as_span())
    assert_equal(l23[0][0], Bytes.from_static("password"))
    assert_equal(l23[0][1], Bytes.from_static("secret"))
    assert_equal(len(dec.dyn_table), 0)

    # C.2.4: Indexed Header Field (:method: GET)
    var c24 = _from_hex("82")
    var l24 = dec.decode_raw_list(c24.as_span())
    assert_equal(l24[0][0], Bytes.from_static(":method"))
    assert_equal(l24[0][1], Bytes.from_static("GET"))

    # C.4: Request Examples WITH Huffman Coding (sequential C.4.1, C.4.2, C.4.3)
    dec.reset()
    var c41 = _from_hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")
    var l41 = dec.decode_raw_list(c41.as_span())
    assert_equal(len(l41), 4)
    assert_equal(l41[3][0], Bytes.from_static(":authority"))
    assert_equal(l41[3][1], Bytes.from_static("www.example.com"))
    assert_equal(dec.dyn_table.current_size(), 57)

    var c42 = _from_hex("8286 84be 5886 a8eb 1064 9cbf")
    var l42 = dec.decode_raw_list(c42.as_span())
    assert_equal(len(l42), 5)
    assert_equal(l42[3][1], Bytes.from_static("www.example.com"))
    assert_equal(l42[4][0], Bytes.from_static("cache-control"))
    assert_equal(l42[4][1], Bytes.from_static("no-cache"))
    assert_equal(dec.dyn_table.current_size(), 110)

    var c43 = _from_hex(
        "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"
    )
    var l43 = dec.decode_raw_list(c43.as_span())
    assert_equal(len(l43), 5)
    assert_equal(l43[1][1], Bytes.from_static("https"))
    assert_equal(l43[2][1], Bytes.from_static("/index.html"))
    assert_equal(l43[4][0], Bytes.from_static("custom-key"))
    assert_equal(l43[4][1], Bytes.from_static("custom-value"))
    assert_equal(dec.dyn_table.current_size(), 164)

    # C.6: Response Examples WITH Huffman Coding & max_table_size=256 (eviction!)
    var dec_resp = HpackDecoder(max_table_size=256)
    var c61 = _from_hex(
        "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81"
        " 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3"
    )
    var l61 = dec_resp.decode_raw_list(c61.as_span())
    assert_equal(len(l61), 4)
    assert_equal(l61[0][1], Bytes.from_static("302"))
    assert_equal(l61[1][1], Bytes.from_static("private"))
    assert_equal(l61[2][1], Bytes.from_static("Mon, 21 Oct 2013 20:13:21 GMT"))
    assert_equal(l61[3][1], Bytes.from_static("https://www.example.com"))
    assert_equal(dec_resp.dyn_table.current_size(), 222)

    var c62 = _from_hex("4883 640e ffc1 c0bf")
    var l62 = dec_resp.decode_raw_list(c62.as_span())
    assert_equal(l62[0][1], Bytes.from_static("307"))
    assert_equal(l62[1][1], Bytes.from_static("private"))
    assert_equal(dec_resp.dyn_table.current_size(), 222)

    var c63 = _from_hex(
        "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a"
        " 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36"
        " 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07"
    )
    var l63 = dec_resp.decode_raw_list(c63.as_span())
    assert_equal(len(l63), 6)
    assert_equal(l63[0][1], Bytes.from_static("200"))
    assert_equal(l63[1][1], Bytes.from_static("private"))
    assert_equal(l63[2][1], Bytes.from_static("Mon, 21 Oct 2013 20:13:22 GMT"))
    assert_equal(l63[3][1], Bytes.from_static("https://www.example.com"))
    assert_equal(l63[4][1], Bytes.from_static("gzip"))
    assert_equal(
        l63[5][1],
        Bytes.from_static(
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
        ),
    )
    assert_equal(dec_resp.dyn_table.current_size(), 215)


def test_hpack_size_update_and_max_header_list_size_errors() raises:
    # 1. Dynamic table size update exceeding protocol max -> COMPRESSION_ERROR
    var dec = HpackDecoder(max_table_size=256)
    var too_big = _from_hex("3fe201")  # size update = 257 (31 + 98 + 128)
    var got_err = False
    try:
        _ = dec.decode_raw_list(too_big.as_span())
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)

    # 2. Dynamic table size update AFTER first header field -> COMPRESSION_ERROR
    var after_hdr = _from_hex("8220")  # :method GET, then size update 0
    got_err = False
    try:
        _ = dec.decode_raw_list(after_hdr.as_span())
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)

    # 3. Dynamic table size update to 0 evicts entries; referencing old index fails
    dec.reset()
    var add_entry = _from_hex("4003 666f 6f03 6261 72")  # foo: bar
    _ = dec.decode_raw_list(add_entry.as_span())
    assert_equal(len(dec.dyn_table), 1)
    var shrink_and_ref = _from_hex("20be")  # size=0, then index 62
    got_err = False
    try:
        _ = dec.decode_raw_list(shrink_and_ref.as_span())
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)

    # 4. SETTINGS_MAX_HEADER_LIST_SIZE (32 + name + val)
    # ":method: GET" -> 32 + 7 + 3 = 42 bytes
    var dec_lim = HpackDecoder(max_table_size=4096, max_header_list_size=42)
    var get_only = _from_hex("82")
    var ok_res = dec_lim.decode_raw_list(get_only.as_span())
    assert_equal(len(ok_res), 1)

    var dec_lim_41 = HpackDecoder(max_table_size=4096, max_header_list_size=41)
    got_err = False
    try:
        _ = dec_lim_41.decode_raw_list(get_only.as_span())
    except err:
        got_err = err.code == HttpErrorCode.HEADER_TOO_LARGE
    assert_true(got_err)


def test_hpack_encode_decode_roundtrip_and_alloc_spy_zero() raises:
    var spy = AllocSpy()
    var enc = HpackEncoder(
        max_table_size=4096, use_huffman=True, use_dynamic_table=True
    )
    var dec = HpackDecoder(max_table_size=4096, max_header_list_size=65536)
    var wire = BytesMut(capacity=1024)
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()

    var req = (
        Request.builder()
        .method(Method.POST)
        .uri("https://example.com/api/v1/echo?x=1")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .header("x-trace-id", "trace-9999")
        .body("hello")
        .build()
    )

    # Warmup dynamic table & scratch buffers
    for _ in range(20):
        wire.clear()
        enc.encode_request(req, is_https=True, dst=wire)
        dec.decode_into(wire.as_span(), pseudo, hdrs, validate_h2_rules=True)
        assert_equal(pseudo.method.value(), Bytes.from_static("POST"))
        assert_equal(pseudo.scheme.value(), Bytes.from_static("https"))
        assert_equal(pseudo.authority.value(), Bytes.from_static("example.com"))
        assert_equal(pseudo.path.value(), Bytes.from_static("/api/v1/echo?x=1"))
        assert_equal(
            hdrs.get(HeaderId.CONTENT_TYPE).value(),
            Bytes.from_static("application/json"),
        )
        assert_equal(
            hdrs.get("x-trace-id").value(), Bytes.from_static("trace-9999")
        )
        pseudo.clear()
        hdrs.clear()

    if spy.active:
        spy.reset()

    for _ in range(500):
        wire.clear()
        enc.encode_request(req, is_https=True, dst=wire)
        dec.decode_into(wire.as_span(), pseudo, hdrs, validate_h2_rules=True)
        pseudo.clear()
        hdrs.clear()

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        var delta = spy.live_delta()
        if cnt != 0 or tcnt != 0 or delta > 0:
            spy.dump_recent()
        assert_equal(
            cnt, UInt64(0), "HPACK encode+decode steady state alloc_spy == 0"
        )
        assert_equal(tcnt, UInt64(0))
        assert_true(delta <= Int64(0))


def test_hpack_31bit_max_int_roundtrip() raises:
    # RFC 7541 §5.1 requires supporting unsigned integers up to 2^31 - 1.
    var buf = BytesMut()
    _encode_int(buf, 7, UInt8(0x00), 0x7FFF_FFFF)
    var pos = 0
    var decoded = _decode_int(buf.as_span(), pos, 7)
    assert_equal(decoded, 0x7FFF_FFFF)

    # 2^31 (0x8000_0000) must be rejected with COMPRESSION_ERROR.
    var ov = _from_hex("7f81ffffff07")
    var ov_pos = 0
    var got_err = False
    try:
        _ = _decode_int(ov.as_span(), ov_pos, 7)
    except err:
        got_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_err)

    # Overlong shift > 28 must also be rejected with COMPRESSION_ERROR.
    var overlong = _from_hex("7f808080808000")
    var ol_pos = 0
    var got_ol = False
    try:
        _ = _decode_int(overlong.as_span(), ol_pos, 7)
    except err:
        got_ol = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(got_ol)


def test_hpack_interned_header_dyn_table_eviction_and_lowercase_custom() raises:
    # RFC 7541 §4.4: interned headers must include static name length in 32 + name + val!
    # content-type (12) + "text/plain" (10) + 32 = 54 bytes
    # server (6) + "perno" (5) + 32 = 43 bytes
    # 54 + 43 = 97 > max_table_size (80) -> inserting second must evict first!
    var dec = HpackDecoder(max_table_size=80, max_header_list_size=4096)
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()

    # Literal with indexing: static name idx 31 (content-type) = 0x5f, value "text/plain" (len 10)
    var blk1 = _from_hex("5f0a 746578742f706c61696e")
    dec.decode_into(blk1.as_span(), pseudo, hdrs, validate_h2_rules=False)
    assert_equal(len(dec.dyn_table), 1)
    assert_equal(dec.dyn_table.current_size(), 54)

    # Literal with indexing: static name idx 54 (server) = 0x76, value "perno" (len 5)
    var blk2 = _from_hex("7605 7065726e6f")
    dec.decode_into(blk2.as_span(), pseudo, hdrs, validate_h2_rules=False)
    assert_equal(len(dec.dyn_table), 1)
    assert_equal(dec.dyn_table.current_size(), 43)

    # Index 62 is "server: perno"; index 63 must be evicted (COMPRESSION_ERROR)
    var ref62 = _from_hex("be")
    dec.decode_into(ref62.as_span(), pseudo, hdrs, validate_h2_rules=False)
    assert_equal(hdrs.get(HeaderId.SERVER).value(), Bytes.from_static("perno"))

    var ref63 = _from_hex("bf")
    var evicted_err = False
    try:
        dec.decode_into(ref63.as_span(), pseudo, hdrs, validate_h2_rules=False)
    except err:
        evicted_err = err.code == HttpErrorCode.COMPRESSION_ERROR
    assert_true(evicted_err)

    # Verify HpackEncoder stores lowercased CUSTOM header name in dynamic table
    var enc = HpackEncoder(
        max_table_size=4096, use_huffman=True, use_dynamic_table=True
    )
    var dst = BytesMut(capacity=128)
    enc.encode_field_bytes(
        HeaderId.CUSTOM,
        Bytes.from_static("X-Mixed-Case"),
        Bytes.from_static("val1"),
        dst,
        lowercase_name=True,
    )
    assert_equal(len(enc.dyn_table), 1)
    ref stored = enc.dyn_table.entry_at_dyn_offset(0)
    assert_equal(stored.name, Bytes.from_static("x-mixed-case"))

    # Subsequent lookup with lowercase name hits dynamic table exact match (1 byte indexed)!
    dst.clear()
    enc.encode_field_bytes(
        HeaderId.CUSTOM,
        Bytes.from_static("x-mixed-case"),
        Bytes.from_static("val1"),
        dst,
        lowercase_name=True,
    )
    assert_equal(len(dst), 1)
    assert_equal(dst[0], UInt8(0x80 | 62))


def test_hpack_ows_rejection_min_size_update_and_dynamic_date() raises:
    # 1. RFC 9113 §8.2.1: leading or trailing SP / HTAB in H2 header values -> PROTOCOL_ERROR
    var dec = HpackDecoder(max_table_size=4096, max_header_list_size=4096)
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var enc_bad = HpackEncoder(
        max_table_size=4096, use_huffman=False, use_dynamic_table=False
    )
    var bad_vals = List[StaticString]()
    bad_vals.append(" leading")
    bad_vals.append("trailing ")
    bad_vals.append("\tleading-tab")
    bad_vals.append("trailing-tab\t")
    for i in range(len(bad_vals)):
        var bdst = BytesMut(capacity=64)
        enc_bad.encode_field_bytes(
            HeaderId.CUSTOM,
            Bytes.from_static("x-test"),
            Bytes.from_static(bad_vals[i]),
            bdst,
        )
        var got_err = False
        try:
            dec.decode_into(
                bdst.as_span(), pseudo, hdrs, validate_h2_rules=True
            )
        except err:
            got_err = err.code == HttpErrorCode.PROTOCOL_ERROR
        assert_true(got_err)

    # 2. RFC 7541 §4.2: shrink then grow before flush emits BOTH min and final updates
    var enc2 = HpackEncoder(
        max_table_size=4096, use_huffman=False, use_dynamic_table=True
    )
    enc2.set_max_table_size(128)
    enc2.set_max_table_size(256)
    var ubuf = BytesMut(capacity=64)
    enc2.encode_field_bytes(
        HeaderId.CUSTOM, Bytes.from_static("x-k"), Bytes.from_static("v"), ubuf
    )
    # First update: 0x20 | 31, (128-31)=97 -> 0x3f, 0x61
    # Second update: 0x20 | 31, (256-31)=225 -> 0x3f, 0xe1, 0x01
    assert_equal(ubuf[0], UInt8(0x3F))
    assert_equal(ubuf[1], UInt8(97))
    assert_equal(ubuf[2], UInt8(0x3F))
    var dec2 = HpackDecoder(max_table_size=4096, max_header_list_size=4096)
    dec2.decode_into(ubuf.as_span(), pseudo, hdrs, validate_h2_rules=True)
    assert_equal(dec2.dyn_table.max_size, 256)
    assert_equal(hdrs.get("x-k").value(), Bytes.from_static("v"))

    # 3. Dynamic-indexed Date: 1st response inserts, 2nd hits 1-byte indexed entry!
    var enc_d = HpackEncoder(
        max_table_size=4096, use_huffman=True, use_dynamic_table=True
    )
    var dec_d = HpackDecoder(max_table_size=4096, max_header_list_size=4096)
    var resp = Response.ok(Body.from_static("hi"))
    var d1 = StringSpan("Mon, 07 Dec 2026 00:00:00 GMT").as_bytes()
    var d2 = StringSpan("Mon, 07 Dec 2026 00:00:01 GMT").as_bytes()
    var b1 = BytesMut(capacity=128)
    var b2 = BytesMut(capacity=128)
    enc_d.encode_response(resp, b1, date_value=Optional(d1))
    enc_d.encode_response(resp, b2, date_value=Optional(d1))
    # 2nd block saves the entire ~25-byte literal Date header!
    assert_true(len(b2) + 15 < len(b1))

    dec_d.decode_into(b1.as_span(), pseudo, hdrs, validate_h2_rules=True)
    assert_equal(
        hdrs.get(HeaderId.DATE).value(),
        Bytes.from_static("Mon, 07 Dec 2026 00:00:00 GMT"),
    )
    dec_d.decode_into(b2.as_span(), pseudo, hdrs, validate_h2_rules=True)
    assert_equal(
        hdrs.get(HeaderId.DATE).value(),
        Bytes.from_static("Mon, 07 Dec 2026 00:00:00 GMT"),
    )

    # Next second updates dynamic table cleanly and decodes to d2
    var b3 = BytesMut(capacity=128)
    enc_d.encode_response(resp, b3, date_value=Optional(d2))
    dec_d.decode_into(b3.as_span(), pseudo, hdrs, validate_h2_rules=True)
    assert_equal(
        hdrs.get(HeaderId.DATE).value(),
        Bytes.from_static("Mon, 07 Dec 2026 00:00:01 GMT"),
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
