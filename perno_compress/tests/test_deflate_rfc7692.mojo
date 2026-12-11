"""Unit, streaming, RFC 7692 `permessage-deflate`, bomb, and Python/CLI interop tests for pure-Mojo DEFLATE/gzip/zlib."""

from std.collections import List
from std.ffi import c_int, external_call
from std.os import remove
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.bytes import Bytes, BytesMut
from perno_compress import (
    CompressError,
    CompressErrorCode,
    DecompressionLimits,
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    ZlibDecoder,
    ZlibEncoder,
)
from perno_compress.spi import (
    Adler32,
    Crc32,
    RawDeflateStreamDecoder,
    RawDeflateStreamEncoder,
    adler32,
    adler32_update,
    crc32,
    crc32_update,
)


def _run_shell(cmd: String) -> Int:
    var s = cmd
    return Int(external_call["system", c_int](s.as_c_string_span().ptr()))


def _make_pattern(length: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=length)
    var phrase = "The quick brown fox jumps over the lazy dog! 0123456789 "
    var pb = phrase.as_bytes()
    var pn = len(pb)
    for i in range(length):
        var blk = i // pn
        out.append(pb[i % pn] ^ UInt8((blk * 37 + (i & 3) * 13) & 0x3F))
    return out^


def _make_incompressible(length: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=length)
    var x: UInt64 = 0x9E3779B97F4A7C15
    for _ in range(length):
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        out.append(UInt8(x & UInt64(0xFF)))
    return out^


def _assert_bytes_eq(a: Span[UInt8, _], b: Span[UInt8, _]) raises:
    assert_equal(len(a), len(b))
    for i in range(len(a)):
        if a[i] != b[i]:
            raise Error(
                String("byte mismatch at index ", i, ": ", a[i], " != ", b[i])
            )


def test_crc32_and_adler32_vectors() raises:
    # Official IEEE CRC-32 check vector: "123456789" -> 0xCBF43926
    assert_equal(crc32(StaticString("").as_bytes()), UInt32(0))
    assert_equal(crc32("123456789".as_bytes()), UInt32(0xCBF43926))

    var c = Crc32()
    c.update("1234".as_bytes())
    c.update("56789".as_bytes())
    assert_equal(c.finalize(), UInt32(0xCBF43926))
    c.reset()
    assert_equal(c.finalize(), UInt32(0))
    assert_equal(
        crc32_update(crc32("1234".as_bytes()), "56789".as_bytes()),
        UInt32(0xCBF43926),
    )

    # Official RFC 1950 Adler-32 check vector: "Wikipedia" -> 0x11E60398
    assert_equal(adler32(StaticString("").as_bytes()), UInt32(1))
    assert_equal(adler32("Wikipedia".as_bytes()), UInt32(0x11E60398))

    var a = Adler32()
    a.update("Wiki".as_bytes())
    a.update("pedia".as_bytes())
    assert_equal(a.finalize(), UInt32(0x11E60398))
    a.reset()
    assert_equal(a.finalize(), UInt32(1))
    assert_equal(
        adler32_update(adler32("Wiki".as_bytes()), "pedia".as_bytes()),
        UInt32(0x11E60398),
    )


def test_deflate_gzip_zlib_roundtrip_and_levels() raises:
    var sizes = [0, 1, 5, 16, 17, 255, 4096, 40000, 90000]
    for si in range(len(sizes)):
        var data = _make_pattern(sizes[si])
        var sp = Span(data)

        # Raw DEFLATE
        var d_comp = DeflateEncoder.encode(sp)
        var d_dec = DeflateDecoder.decode(d_comp.as_span())
        _assert_bytes_eq(d_dec.as_span(), sp)

        # Gzip
        var g_comp = GzipEncoder.encode(sp)
        var g_dec = GzipDecoder.decode(g_comp.as_span())
        _assert_bytes_eq(g_dec.as_span(), sp)

        # Zlib
        var z_comp = ZlibEncoder.encode(sp)
        var z_dec = ZlibDecoder.decode(z_comp.as_span())
        _assert_bytes_eq(z_dec.as_span(), sp)

    # Incompressible pseudo-random data (exercises stored-block fallback)
    var rnd = _make_incompressible(12000)
    var g_rnd = GzipEncoder.encode(Span(rnd))
    var g_rnd_dec = GzipDecoder.decode(g_rnd.as_span())
    _assert_bytes_eq(g_rnd_dec.as_span(), Span(rnd))

    # Level 0 (store-only) and Level 9
    var pat = _make_pattern(8192)
    var g0 = GzipEncoder.encode(Span(pat), level=0)
    var g9 = GzipEncoder.encode(Span(pat), level=9)
    assert_true(len(g9) < len(g0))
    _assert_bytes_eq(GzipDecoder.decode(g0.as_span()).as_span(), Span(pat))
    _assert_bytes_eq(GzipDecoder.decode(g9.as_span()).as_span(), Span(pat))


def test_streaming_byte_by_byte_decode_and_gzip_optional_headers() raises:
    var payload = _make_pattern(5000)
    var gz = GzipEncoder.encode(Span(payload))
    var zl = ZlibEncoder.encode(Span(payload))
    var df = DeflateEncoder.encode(Span(payload))

    # 1-byte-at-a-time streaming decode for Gzip
    var gdec = GzipDecoder()
    var gout = BytesMut(capacity=6000)
    var gsp = gz.as_span()
    for i in range(len(gsp)):
        gdec.write(gsp.unsafe_subspan(offset=i, length=1), gout)
    gdec.finish(gout)
    _assert_bytes_eq(gout.as_span(), Span(payload))

    # 1-byte-at-a-time streaming decode for Zlib
    var zdec = ZlibDecoder()
    var zout = BytesMut(capacity=6000)
    var zsp = zl.as_span()
    for i in range(len(zsp)):
        zdec.write(zsp.unsafe_subspan(offset=i, length=1), zout)
    zdec.finish(zout)
    _assert_bytes_eq(zout.as_span(), Span(payload))

    # 7-byte chunked streaming decode for Raw DEFLATE
    var ddec = DeflateDecoder()
    var dout = BytesMut(capacity=6000)
    var dsp = df.as_span()
    var off = 0
    while off < len(dsp):
        var step = 7 if off + 7 <= len(dsp) else len(dsp) - off
        _ = ddec.write(dsp.unsafe_subspan(offset=off, length=step), dout)
        off += step
    ddec.finish(dout)
    _assert_bytes_eq(dout.as_span(), Span(payload))

    # Gzip optional headers: FEXTRA + FNAME + FCOMMENT + FHCRC
    var hdr = BytesMut(capacity=128)
    hdr.push(0x1F)
    hdr.push(0x8B)
    hdr.push(0x08)
    hdr.push(0x1E)  # FHCRC | FEXTRA | FNAME | FCOMMENT
    for _ in range(4):
        hdr.push(0x00)
    hdr.push(0x00)
    hdr.push(0xFF)
    # FEXTRA: XLEN=3, bytes "abc"
    hdr.push(3)
    hdr.push(0)
    hdr.extend("abc".as_bytes())
    # FNAME: "test.txt\0"
    hdr.extend("test.txt".as_bytes())
    hdr.push(0)
    # FCOMMENT: "comment\0"
    hdr.extend("comment".as_bytes())
    hdr.push(0)
    # FHCRC: low 16 bits of CRC32 over header so far
    var hcrc = crc32(hdr.as_span()) & UInt32(0xFFFF)
    hdr.push(UInt8(hcrc & UInt32(0xFF)))
    hdr.push(UInt8((hcrc >> UInt32(8)) & UInt32(0xFF)))
    # Append deflate payload + trailer from `gz` (skip 10-byte standard header)
    hdr.extend(gsp.unsafe_subspan(offset=10, length=len(gsp) - 10))
    var full_opt_gz = hdr^.freeze()

    gdec.reset()
    gout.clear()
    var osp = full_opt_gz.as_span()
    for i in range(len(osp)):
        gdec.write(osp.unsafe_subspan(offset=i, length=1), gout)
    gdec.finish(gout)
    _assert_bytes_eq(gout.as_span(), Span(payload))


def test_rfc7692_sync_flush_no_context_takeover_and_takeover() raises:
    var enc = RawDeflateStreamEncoder(level=6)
    var dec = RawDeflateStreamDecoder()
    var limits = DecompressionLimits()

    # 1. RFC 7692 §7.2.3.6 empty message -> single byte 0x00
    var comp = BytesMut(capacity=4096)
    var decomp = BytesMut(capacity=4096)
    enc.compress_message_sync_flush(
        StaticString("").as_bytes(), comp, no_context_takeover=True
    )
    assert_equal(len(comp), 1)
    assert_equal(comp[0], UInt8(0x00))
    dec.decompress_message_sync_flush(
        comp.as_span(), decomp, limits, no_context_takeover=True
    )
    assert_equal(len(decomp), 0)

    # 2. no_context_takeover = True: messages are independent; trailing 00 00 FF FF stripped
    var msg_a = (
        "Hello WebSocket permessage-deflate world! Hello WebSocket"
        " permessage-deflate world!"
    )
    comp.clear()
    decomp.clear()
    enc.compress_message_sync_flush(
        msg_a.as_bytes(), comp, no_context_takeover=True
    )
    assert_true(len(comp) > 0)
    if len(comp) >= 4:
        var n = len(comp)
        var has_tail = (
            comp[n - 4] == 0x00
            and comp[n - 3] == 0x00
            and comp[n - 2] == 0xFF
            and comp[n - 1] == 0xFF
        )
        assert_false(has_tail, "RFC 7692 must strip trailing 00 00 FF FF")
    dec.decompress_message_sync_flush(
        comp.as_span(), decomp, limits, no_context_takeover=True
    )
    _assert_bytes_eq(decomp.as_span(), msg_a.as_bytes())

    # 3. no_context_takeover = False: verify 32 KiB sliding history shrinks repeated messages dramatically!
    enc.reset()
    dec.reset()
    var repeated_msg = _make_pattern(1024)

    var comp1 = BytesMut(capacity=2048)
    var comp2 = BytesMut(capacity=2048)
    var out1 = BytesMut(capacity=2048)
    var out2 = BytesMut(capacity=2048)

    enc.compress_message_sync_flush(
        Span(repeated_msg), comp1, no_context_takeover=False
    )
    enc.compress_message_sync_flush(
        Span(repeated_msg), comp2, no_context_takeover=False
    )
    # Message 2 references message 1 in the 32 KiB sliding window -> much smaller!
    assert_true(
        len(comp2) < len(comp1) // 2,
        (
            "context takeover message 2 must compress via prior message LZ77"
            " history"
        ),
    )

    dec.decompress_message_sync_flush(
        comp1.as_span(), out1, limits, no_context_takeover=False
    )
    dec.decompress_message_sync_flush(
        comp2.as_span(), out2, limits, no_context_takeover=False
    )
    _assert_bytes_eq(out1.as_span(), Span(repeated_msg))
    _assert_bytes_eq(out2.as_span(), Span(repeated_msg))

    # 4. Context takeover wrap-around past 32 KiB (20 messages x 4 KiB = 80 KiB > 32 KiB)
    enc.reset()
    dec.reset()
    for m in range(20):
        var chunk = _make_pattern(4096)
        chunk[0] = UInt8(m)
        chunk[2048] = UInt8((m * 37) & 0xFF)
        comp.clear()
        decomp.clear()
        enc.compress_message_sync_flush(
            Span(chunk), comp, no_context_takeover=False
        )
        dec.decompress_message_sync_flush(
            comp.as_span(), decomp, limits, no_context_takeover=False
        )
        _assert_bytes_eq(decomp.as_span(), Span(chunk))


def test_rfc7692_and_gzip_python_interop() raises:
    # Write Mojo RFC 7692 context-takeover messages to temp files and verify Python zlib decodes them,
    # AND have Python zlib encode RFC 7692 messages and verify Mojo RawDeflateStreamDecoder decodes them!
    var enc = RawDeflateStreamEncoder(level=6)
    var m1 = (
        "RFC 7692 interop message one with repeated payload user=alice"
        " role=admin!"
    )
    var m2 = (
        "RFC 7692 interop message two with repeated payload user=alice"
        " role=admin!"
    )
    var c1 = BytesMut(capacity=256)
    var c2 = BytesMut(capacity=256)
    enc.compress_message_sync_flush(
        m1.as_bytes(), c1, no_context_takeover=False
    )
    enc.compress_message_sync_flush(
        m2.as_bytes(), c2, no_context_takeover=False
    )

    var p_m1 = "/tmp/perno_compress_rfc7692_c1.bin"
    var p_m2 = "/tmp/perno_compress_rfc7692_c2.bin"
    var p_py1 = "/tmp/perno_compress_rfc7692_py1.bin"
    var p_py2 = "/tmp/perno_compress_rfc7692_py2.bin"

    with open(p_m1, "w") as f:
        f.write_bytes(c1.as_span())
    with open(p_m2, "w") as f:
        f.write_bytes(c2.as_span())

    var py_cmd = (
        "python3 -c \"import zlib; d = zlib.decompressobj(-15); b1 = open('"
        + p_m1
        + "', 'rb').read(); b2 = open('"
        + p_m2
        + "', 'rb').read(); o1 = d.decompress(b1 + b'\\x00\\x00\\xff\\xff'); o2"
        " = d.decompress(b2 + b'\\x00\\x00\\xff\\xff'); assert o1 == b'RFC"
        " 7692 interop message one with repeated payload user=alice"
        " role=admin!', o1; assert o2 == b'RFC 7692 interop message two with"
        " repeated payload user=alice role=admin!', o2; c ="
        " zlib.compressobj(6, zlib.DEFLATED, -15); e1 = c.compress(o1) +"
        " c.flush(zlib.Z_SYNC_FLUSH); e2 = c.compress(o2) +"
        " c.flush(zlib.Z_SYNC_FLUSH); assert"
        " e1.endswith(b'\\x00\\x00\\xff\\xff') and"
        " e2.endswith(b'\\x00\\x00\\xff\\xff'); open('"
        + p_py1
        + "', 'wb').write(e1[:-4]); open('"
        + p_py2
        + "', 'wb').write(e2[:-4])\""
    )
    var rc = _run_shell(py_cmd)
    assert_equal(rc, 0, "Python zlib RFC 7692 interop failed")

    var py1_bytes: List[UInt8]
    var py2_bytes: List[UInt8]
    with open(p_py1, "r") as f:
        py1_bytes = f.read_bytes()
    with open(p_py2, "r") as f:
        py2_bytes = f.read_bytes()

    var dec = RawDeflateStreamDecoder()
    var out1 = BytesMut(capacity=256)
    var out2 = BytesMut(capacity=256)
    var limits = DecompressionLimits()
    dec.decompress_message_sync_flush(
        Span(py1_bytes), out1, limits, no_context_takeover=False
    )
    dec.decompress_message_sync_flush(
        Span(py2_bytes), out2, limits, no_context_takeover=False
    )
    _assert_bytes_eq(out1.as_span(), m1.as_bytes())
    _assert_bytes_eq(out2.as_span(), m2.as_bytes())

    try:
        remove(p_m1)
        remove(p_m2)
        remove(p_py1)
        remove(p_py2)
    except:
        pass


def test_deflate_bombs_and_corrupt_streams() raises:
    # 256 KiB of zeros compresses to < 500 bytes (> 500:1 expansion ratio!)
    var zeros = List[UInt8]()
    zeros.resize(256 * 1024, UInt8(0))
    var gz_bomb = GzipEncoder.encode(Span(zeros))
    var zl_bomb = ZlibEncoder.encode(Span(zeros))
    var raw_bomb = DeflateEncoder.encode(Span(zeros))
    assert_true(len(gz_bomb) < 1024)

    var limits = DecompressionLimits(
        max_compressed_bytes=16 * 1024 * 1024,
        max_output_bytes=16 * 1024 * 1024,
        max_expansion_ratio=100,
        ratio_floor_bytes=65536,
    )

    var saw_gz_bomb = False
    try:
        _ = GzipDecoder.decode(gz_bomb.as_span(), limits)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_gz_bomb = True
    assert_true(saw_gz_bomb)

    var saw_zl_bomb = False
    try:
        _ = ZlibDecoder.decode(zl_bomb.as_span(), limits)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_zl_bomb = True
    assert_true(saw_zl_bomb)

    var saw_raw_bomb = False
    try:
        _ = DeflateDecoder.decode(raw_bomb.as_span(), limits)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_raw_bomb = True
    assert_true(saw_raw_bomb)

    # RFC 7692 bomb
    var ws_enc = RawDeflateStreamEncoder()
    var ws_dec = RawDeflateStreamDecoder()
    var ws_comp = BytesMut(capacity=1024)
    ws_enc.compress_message_sync_flush(Span(zeros), ws_comp)
    var ws_out = BytesMut(capacity=1024)
    var saw_ws_bomb = False
    try:
        ws_dec.decompress_message_sync_flush(ws_comp.as_span(), ws_out, limits)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_ws_bomb = True
    assert_true(saw_ws_bomb)

    # max_output_bytes enforcement
    var tight_out = DecompressionLimits(
        max_output_bytes=1024, max_expansion_ratio=10000
    )
    var saw_out_limit = False
    try:
        _ = GzipDecoder.decode(gz_bomb.as_span(), tight_out)
    except err:
        assert_equal(err.code, CompressErrorCode.OUTPUT_TOO_LARGE)
        saw_out_limit = True
    assert_true(saw_out_limit)

    # Corrupt CRC / Adler / truncated streams
    var bad_gz = BytesMut(capacity=len(gz_bomb))
    bad_gz.extend(gz_bomb.as_span())
    bad_gz[len(bad_gz) - 6] ^= UInt8(0xFF)
    var saw_corrupt_gz = False
    try:
        _ = GzipDecoder.decode(
            bad_gz.as_span(),
            DecompressionLimits(max_expansion_ratio=0),
        )
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA)
        saw_corrupt_gz = True
    assert_true(saw_corrupt_gz)

    var saw_empty_ws = False
    try:
        ws_out.clear()
        ws_dec.decompress_message_sync_flush(
            StaticString("").as_bytes(), ws_out, limits
        )
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA)
        saw_empty_ws = True
    assert_true(saw_empty_ws)


struct _TestBitWriter(Deinitable, Movable):
    var buf: List[UInt8]
    var acc: UInt64
    var cnt: Int

    def __init__(out self):
        self.buf = List[UInt8]()
        self.acc = 0
        self.cnt = 0

    def write_lsb(mut self, val: Int, bits: Int):
        self.acc |= UInt64(val) << UInt64(self.cnt)
        self.cnt += bits
        while self.cnt >= 8:
            self.buf.append(UInt8(self.acc & UInt64(0xFF)))
            self.acc >>= UInt64(8)
            self.cnt -= 8

    def write_msb(mut self, val: Int, bits: Int):
        var i = bits - 1
        while i >= 0:
            self.write_lsb((val >> i) & 1, 1)
            i -= 1

    def finish(mut self) -> List[UInt8]:
        if self.cnt > 0:
            self.buf.append(UInt8(self.acc & UInt64(0xFF)))
            self.acc = 0
            self.cnt = 0
        return self.buf.copy()


def _assert_deflate_corrupt(data: Span[UInt8, _], msg: StaticString) raises:
    var saw = False
    try:
        _ = DeflateDecoder.decode(
            data, DecompressionLimits(max_expansion_ratio=0)
        )
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA, msg)
        saw = True
    assert_true(saw, msg)


def _assert_zlib_corrupt(data: Span[UInt8, _], msg: StaticString) raises:
    var saw = False
    try:
        _ = ZlibDecoder.decode(data, DecompressionLimits(max_expansion_ratio=0))
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA, msg)
        saw = True
    assert_true(saw, msg)


def _assert_gzip_corrupt(data: Span[UInt8, _], msg: StaticString) raises:
    var saw = False
    try:
        _ = GzipDecoder.decode(data, DecompressionLimits(max_expansion_ratio=0))
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA, msg)
        saw = True
    assert_true(saw, msg)


def test_deflate_negative_vectors_and_rfc7692_bfinal_trailing() raises:
    var payload = _make_pattern(2048)
    var psp = Span(payload)
    var raw = DeflateEncoder.encode(psp)
    var zl = ZlibEncoder.encode(psp)
    var gz = GzipEncoder.encode(psp)

    # 1. Truncated raw DEFLATE, zlib, and gzip streams
    _assert_deflate_corrupt(StaticString("").as_bytes(), "empty raw deflate")
    _assert_deflate_corrupt(
        raw.as_span().unsafe_subspan(offset=0, length=len(raw) // 2),
        "half-truncated raw deflate",
    )
    _assert_deflate_corrupt(
        raw.as_span().unsafe_subspan(offset=0, length=len(raw) - 1),
        "1-byte-truncated raw deflate",
    )

    _assert_zlib_corrupt(StaticString("").as_bytes(), "empty zlib")
    _assert_zlib_corrupt(
        zl.as_span().unsafe_subspan(offset=0, length=1),
        "truncated zlib header",
    )
    _assert_zlib_corrupt(
        zl.as_span().unsafe_subspan(offset=0, length=len(zl) // 2),
        "half-truncated zlib payload",
    )
    _assert_zlib_corrupt(
        zl.as_span().unsafe_subspan(offset=0, length=len(zl) - 1),
        "truncated zlib adler32 trailer",
    )

    _assert_gzip_corrupt(StaticString("").as_bytes(), "empty gzip")
    _assert_gzip_corrupt(
        gz.as_span().unsafe_subspan(offset=0, length=5),
        "truncated gzip header",
    )
    _assert_gzip_corrupt(
        gz.as_span().unsafe_subspan(offset=0, length=len(gz) // 2),
        "half-truncated gzip payload",
    )
    _assert_gzip_corrupt(
        gz.as_span().unsafe_subspan(offset=0, length=len(gz) - 1),
        "truncated gzip trailer",
    )

    # 2. Adler-32 mismatch in zlib trailer
    var bad_adler = BytesMut(capacity=len(zl))
    bad_adler.extend(zl.as_span())
    bad_adler[len(bad_adler) - 1] ^= UInt8(0x01)
    _assert_zlib_corrupt(bad_adler.as_span(), "zlib adler-32 mismatch")

    # 3. Gzip ISIZE mismatch (last 4 bytes, leaving CRC-32 intact)
    var bad_isize = BytesMut(capacity=len(gz))
    bad_isize.extend(gz.as_span())
    bad_isize[len(bad_isize) - 1] ^= UInt8(0x01)
    _assert_gzip_corrupt(bad_isize.as_span(), "gzip ISIZE mismatch")

    # 4. Reserved BTYPE == 3 (BFINAL=1, BTYPE=11 -> 0x07)
    var btype3: List[UInt8] = [0x07, 0x00]
    _assert_deflate_corrupt(Span(btype3), "deflate reserved btype 3")

    # 5. Stored block LEN / NLEN mismatch (BFINAL=1, BTYPE=00, LEN=3, NLEN=0)
    var bad_nlen: List[UInt8] = [
        0x01,
        0x03,
        0x00,
        0x00,
        0x00,
        0x41,
        0x42,
        0x43,
    ]
    _assert_deflate_corrupt(Span(bad_nlen), "stored block LEN/NLEN mismatch")

    # 6. Over-subscribed Huffman code-length table in dynamic block
    var bw_over = _TestBitWriter()
    bw_over.write_lsb(1, 1)  # BFINAL = 1
    bw_over.write_lsb(2, 2)  # BTYPE = 2 (dynamic)
    bw_over.write_lsb(0, 5)  # HLIT = 0 (257 lit/len codes)
    bw_over.write_lsb(0, 5)  # HDIST = 0 (1 dist code)
    bw_over.write_lsb(0, 4)  # HCLEN = 0 (4 code-length codes)
    # 4 symbols all with code length 1 -> Kraft sum = 4 * (1/2) = 2 > 1
    bw_over.write_lsb(1, 3)
    bw_over.write_lsb(1, 3)
    bw_over.write_lsb(1, 3)
    bw_over.write_lsb(1, 3)
    var oversub = bw_over.finish()
    _assert_deflate_corrupt(Span(oversub), "over-subscribed Huffman tree")

    # 7. Match distance beyond sliding window (1 literal 'A', then len=3 dist=5)
    var bw_dist = _TestBitWriter()
    bw_dist.write_lsb(1, 1)  # BFINAL = 1
    bw_dist.write_lsb(1, 2)  # BTYPE = 1 (fixed Huffman)
    bw_dist.write_msb(48 + 65, 8)  # literal 'A' (0x41) -> 8-bit fixed code 113
    bw_dist.write_msb(1, 7)  # length 3 (sym 257) -> 7-bit fixed code 0000001
    bw_dist.write_msb(4, 5)  # dist sym 4 (base 5, 1 extra bit)
    bw_dist.write_lsb(0, 1)  # extra bit 0 -> distance 5 > win_avail (1)
    bw_dist.write_msb(0, 7)  # EOB (sym 256)
    var bad_dist = bw_dist.finish()
    _assert_deflate_corrupt(Span(bad_dist), "distance beyond sliding window")

    # 8. RFC 7692 RawDeflateStreamDecoder: BFINAL=1 with trailing bytes MUST raise CORRUPT
    var ws_dec = RawDeflateStreamDecoder()
    var ws_out = BytesMut(capacity=4096)
    var limits = DecompressionLimits()

    # Exact BFINAL=1 message without trailing bytes succeeds
    ws_dec.decompress_message_sync_flush(raw.as_span(), ws_out, limits)
    _assert_bytes_eq(ws_out.as_span(), psp)

    # BFINAL=1 message followed by trailing garbage raises CORRUPT_DATA
    var raw_trailing = BytesMut(capacity=len(raw) + 4)
    raw_trailing.extend(raw.as_span())
    raw_trailing.push(0xAA)
    var saw_trailing = False
    try:
        ws_out.clear()
        ws_dec.decompress_message_sync_flush(
            raw_trailing.as_span(), ws_out, limits
        )
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA)
        saw_trailing = True
    assert_true(
        saw_trailing,
        "RawDeflateStreamDecoder must reject trailing bytes after BFINAL=1",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
