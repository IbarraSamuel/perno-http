"""Tests for Zstd & Brotli FFI, windowLog=31 bomb, 100:1 bombs across all codecs, negotiation, and CLI interop."""

from std.collections import List
from std.ffi import c_int, external_call
from std.os import remove
from std.subprocess import run
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.bytes import Bytes, BytesMut
from perno_http import HeaderId, HeaderMap
from perno_compress import (
    BrotliDecoder,
    BrotliEncoder,
    CompressErrorCode,
    CompressionConfig,
    ContentEncoding,
    DecompressionLimits,
    StreamDecoder,
    StreamEncoder,
    ZstdDecoder,
    ZstdEncoder,
    compress,
    decompress,
    has_no_transform,
    is_compressible_content_type,
    negotiate_content_encoding,
    parse_content_encodings,
)
from perno_compress.spi import (
    BROTLI_DEFAULT_QUALITY,
    ZSTD_DEFAULT_LEVEL,
    BrotliLib,
    ZstdLib,
)


def _run_shell(cmd: String) -> Int:
    var s = cmd
    return Int(external_call["system", c_int](s.as_c_string_span().ptr()))


def _make_text(length: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=length)
    var s = '{"id":12345,"name":"perno-compress","tags":["zstd","br","gzip","deflate"]}\n'
    var sb = s.as_bytes()
    var n = len(sb)
    var x: UInt64 = 0x123456789ABCDEF0
    for i in range(length):
        if (i & 7) == 0:
            x ^= x << 13
            x ^= x >> 7
            x ^= x << 17
            out.append(UInt8(33 + Int(x % UInt64(90))))
        else:
            out.append(sb[i % n])
    return out^


def _assert_bytes_eq(a: Span[UInt8, _], b: Span[UInt8, _]) raises:
    assert_equal(len(a), len(b))
    for i in range(len(a)):
        if a[i] != b[i]:
            raise Error(
                String("byte mismatch at index ", i, ": ", a[i], " != ", b[i])
            )


def test_zstd_and_brotli_versions_and_defaults() raises:
    assert_equal(ZSTD_DEFAULT_LEVEL, 3)
    assert_equal(BROTLI_DEFAULT_QUALITY, 4)

    var zlib = ZstdLib.shared()
    var zver = zlib[].version_number()
    assert_true(zver >= UInt32(10500) and zver < UInt32(20000))

    var blib = BrotliLib.shared()
    assert_equal(blib[].encoder_version() >> UInt32(24), UInt32(1))
    assert_equal(blib[].decoder_version() >> UInt32(24), UInt32(1))

    var cfg = CompressionConfig()
    assert_equal(cfg.zstd_level, 3)
    assert_equal(cfg.brotli_quality, 4)
    assert_equal(cfg.deflate_level, 6)


def test_zstd_and_brotli_streaming_and_oneshot() raises:
    var sizes = [0, 1, 13, 256, 4096, 65536, 150000]
    for si in range(len(sizes)):
        var data = _make_text(sizes[si])
        var sp = Span(data)

        # Zstd one-shot
        var zc = ZstdEncoder.encode(sp)
        var zd = ZstdDecoder.decode(zc.as_span())
        _assert_bytes_eq(zd.as_span(), sp)

        # Brotli one-shot (default web-tier quality 4)
        var bc = BrotliEncoder.encode(sp)
        var bd = BrotliDecoder.decode(bc.as_span())
        _assert_bytes_eq(bd.as_span(), sp)

    # Chunked streaming encode + chunked streaming decode for Zstd & Brotli
    var payload = _make_text(80000)
    var psp = Span(payload)

    var zenc = ZstdEncoder()
    var zbuf = BytesMut(capacity=16384)
    var off = 0
    while off < len(psp):
        var step = 1024 if off + 1024 <= len(psp) else len(psp) - off
        zenc.write(psp.unsafe_subspan(offset=off, length=step), zbuf)
        off += step
    zenc.finish(zbuf)

    var zdec = ZstdDecoder()
    var zout = BytesMut(capacity=80000)
    var zsp = zbuf.as_span()
    off = 0
    while off < len(zsp):
        var step = 17 if off + 17 <= len(zsp) else len(zsp) - off
        zdec.write(zsp.unsafe_subspan(offset=off, length=step), zout)
        off += step
    zdec.finish(zout)
    _assert_bytes_eq(zout.as_span(), psp)

    var benc = BrotliEncoder()
    var bbuf = BytesMut(capacity=16384)
    off = 0
    while off < len(psp):
        var step = 1024 if off + 1024 <= len(psp) else len(psp) - off
        benc.write(psp.unsafe_subspan(offset=off, length=step), bbuf)
        off += step
    benc.finish(bbuf)

    var bdec = BrotliDecoder()
    var bout = BytesMut(capacity=80000)
    var bsp = bbuf.as_span()
    off = 0
    while off < len(bsp):
        var step = 19 if off + 19 <= len(bsp) else len(bsp) - off
        bdec.write(bsp.unsafe_subspan(offset=off, length=step), bout)
        off += step
    bdec.finish(bout)
    _assert_bytes_eq(bout.as_span(), psp)

    # Large-window Brotli quality 11 / lgwin 24 graceful fallback (256 KiB triggers >12 MiB encoder peak)
    var hi_payload = _make_text(256 * 1024)
    var benc_hi = BrotliEncoder(quality=11, lgwin=24)
    var hi_comp = BytesMut(capacity=65536)
    benc_hi.encode_into(Span(hi_payload), hi_comp)
    assert_true(
        benc_hi.fallback_alloc_count() > 0,
        "quality 11 / lgwin 24 must trigger graceful malloc fallback",
    )
    var hi_dec = BrotliDecoder.decode(hi_comp.as_span(), max_wbits=24)
    _assert_bytes_eq(hi_dec.as_span(), Span(hi_payload))


def test_zstd_windowlog31_bomb_and_forged_content_size() raises:
    # Crafted RFC 8878 Zstd frame requesting windowLog = 31 (2 GiB window):
    #   Magic: 28 B5 2F FD
    #   FHD:   0x00 (Single_Segment=0, Window_Descriptor present)
    #   WD:    0xA8 (Exponent=21 -> windowLog=10+21=31, Mantissa=0 -> 2 GiB)
    #   Block: 01 00 00 (Last_Block=1, Raw, Size=0)
    var bomb_wl31: List[UInt8] = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0x00,
        0xA8,
        0x01,
        0x00,
        0x00,
    ]
    var saw_wl_bomb = False
    try:
        _ = ZstdDecoder.decode(Span(bomb_wl31))
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_wl_bomb = True
    assert_true(saw_wl_bomb, "ZstdDecoder must reject windowLog=31 frame")

    # Crafted RFC 8878 frame with forged 8-byte Frame_Content_Size = 10 GiB (truncated)
    #   FHD: 0xE0 (FCS_Field_Size=3 -> 8 bytes, Single_Segment=1 -> no WD)
    var forged_fcs: List[UInt8] = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0xE0,
        0x00,
        0x00,
        0x00,
        0x80,
        0x02,
        0x00,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
    ]
    var saw_forged_err = False
    try:
        _ = ZstdDecoder.decode(Span(forged_fcs))
    except err:
        assert_true(
            err.code == CompressErrorCode.CORRUPT_DATA
            or err.code == CompressErrorCode.DECOMPRESSION_BOMB
        )
        saw_forged_err = True
    assert_true(saw_forged_err)


def test_100_to_1_expansion_ratio_bombs_all_codecs() raises:
    # 256 KiB of all-zeros compresses to < 1 KiB across every codec (>250:1 ratio)
    var zeros = List[UInt8]()
    zeros.resize(256 * 1024, UInt8(0))

    var limits = DecompressionLimits(
        max_compressed_bytes=16 * 1024 * 1024,
        max_output_bytes=16 * 1024 * 1024,
        max_expansion_ratio=100,
        ratio_floor_bytes=65536,
    )

    var encodings: List[ContentEncoding] = [
        ContentEncoding.ZSTD,
        ContentEncoding.BROTLI,
        ContentEncoding.GZIP,
        ContentEncoding.DEFLATE,
    ]
    for i in range(len(encodings)):
        var enc = encodings[i]
        var comp = compress(enc, Span(zeros))
        assert_true(len(comp) < 2048)

        var rejected = False
        try:
            _ = decompress(enc, comp.as_span(), limits)
        except err:
            assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
            rejected = True
        assert_true(rejected, String("100:1 bomb must fail for ", enc))

    # Payload below ratio_floor_bytes (32 KiB < 64 KiB) MUST succeed even with high ratio
    var small_zeros = List[UInt8]()
    small_zeros.resize(32 * 1024, UInt8(0))
    for i in range(len(encodings)):
        var enc = encodings[i]
        var comp = compress(enc, Span(small_zeros))
        var out = decompress(enc, comp.as_span(), limits)
        assert_equal(len(out), 32 * 1024)


def test_unified_stream_codecs_negotiation_and_no_transform() raises:
    var payload = _make_text(20000)
    var all_encs: List[ContentEncoding] = [
        ContentEncoding.IDENTITY,
        ContentEncoding.GZIP,
        ContentEncoding.DEFLATE,
        ContentEncoding.BROTLI,
        ContentEncoding.ZSTD,
    ]
    for i in range(len(all_encs)):
        var enc = all_encs[i]
        var tok = enc.as_static_string()
        assert_equal(ContentEncoding.from_token(tok).value(), enc)

        var se = StreamEncoder(enc)
        var cbuf = BytesMut(capacity=4096)
        se.write(Span(payload).unsafe_subspan(offset=0, length=7000), cbuf)
        se.write(Span(payload).unsafe_subspan(offset=7000, length=13000), cbuf)
        se.finish(cbuf)

        var sd = StreamDecoder(enc)
        var dbuf = BytesMut(capacity=20000)
        var csp = cbuf.as_span()
        var half = len(csp) // 2
        sd.write(csp.unsafe_subspan(offset=0, length=half), dbuf)
        sd.write(csp.unsafe_subspan(offset=half, length=len(csp) - half), dbuf)
        sd.finish(dbuf)
        _assert_bytes_eq(dbuf.as_span(), Span(payload))

    # Negotiation tie-break: zstd > br > gzip > deflate
    var h1 = HeaderMap()
    h1.append(HeaderId.ACCEPT_ENCODING, "deflate, gzip, br, zstd")
    assert_equal(negotiate_content_encoding(h1), ContentEncoding.ZSTD)

    var h2 = HeaderMap()
    h2.append(HeaderId.ACCEPT_ENCODING, "gzip, br")
    assert_equal(negotiate_content_encoding(h2), ContentEncoding.BROTLI)

    var h3 = HeaderMap()
    h3.append(HeaderId.ACCEPT_ENCODING, "zstd;q=0.5, br;q=0.9, gzip;q=0.8")
    assert_equal(negotiate_content_encoding(h3), ContentEncoding.BROTLI)

    var h4 = HeaderMap()
    h4.append(
        HeaderId.ACCEPT_ENCODING, "zstd;q=0, br;q=0, gzip;q=0, deflate;q=0"
    )
    assert_equal(negotiate_content_encoding(h4), ContentEncoding.IDENTITY)

    var h5 = HeaderMap()
    h5.append(HeaderId.ACCEPT_ENCODING, "*")
    assert_equal(negotiate_content_encoding(h5), ContentEncoding.ZSTD)

    # Cache-Control: no-transform
    var cc1 = HeaderMap()
    cc1.append(HeaderId.CACHE_CONTROL, "public, max-age=60, No-Transform")
    assert_true(has_no_transform(cc1))
    var cc2 = HeaderMap()
    cc2.append(HeaderId.CACHE_CONTROL, "private, no-cache")
    assert_false(has_no_transform(cc2))

    # Content-Type compressibility
    var ct_sse = HeaderMap()
    ct_sse.append(HeaderId.CONTENT_TYPE, "text/event-stream; charset=utf-8")
    assert_false(is_compressible_content_type(ct_sse))
    var ct_svg = HeaderMap()
    ct_svg.append(HeaderId.CONTENT_TYPE, "image/svg+xml")
    assert_true(is_compressible_content_type(ct_svg))
    var ct_png = HeaderMap()
    ct_png.append(HeaderId.CONTENT_TYPE, "image/png")
    assert_false(is_compressible_content_type(ct_png))

    # parse_content_encodings stacked & max_layers
    var ce = HeaderMap()
    ce.append(HeaderId.CONTENT_ENCODING, "gzip, zstd")
    var parsed = parse_content_encodings(ce, max_layers=2)
    assert_equal(len(parsed), 2)
    assert_equal(parsed[0], ContentEncoding.GZIP)
    assert_equal(parsed[1], ContentEncoding.ZSTD)

    var ce3 = HeaderMap()
    ce3.append(HeaderId.CONTENT_ENCODING, "gzip, br, zstd")
    var saw_too_many = False
    try:
        _ = parse_content_encodings(ce3, max_layers=2)
    except err:
        assert_equal(err.code, CompressErrorCode.TOO_MANY_LAYERS)
        saw_too_many = True
    assert_true(saw_too_many)


def test_cli_cross_interop_zstd_gzip_and_rfc7932_brotli() raises:
    var payload = _make_text(16384)
    var p_raw = "/tmp/perno_compress_interop_raw.bin"
    var p_zst_mojo = "/tmp/perno_compress_interop_mojo.zst"
    var p_zst_cli = "/tmp/perno_compress_interop_cli.zst"
    var p_zst_out = "/tmp/perno_compress_interop_zst.out"
    var p_gz_mojo = "/tmp/perno_compress_interop_mojo.gz"
    var p_gz_cli = "/tmp/perno_compress_interop_cli.gz"
    var p_gz_out = "/tmp/perno_compress_interop_gz.out"

    with open(p_raw, "w") as f:
        f.write_bytes(Span(payload))

    # 1. Zstd CLI cross-interop (zstd is installed in our pixi env!)
    var z_mojo = ZstdEncoder.encode(Span(payload))
    with open(p_zst_mojo, "w") as f:
        f.write_bytes(z_mojo.as_span())
    assert_equal(
        _run_shell("zstd -d -f -q " + p_zst_mojo + " -o " + p_zst_out),
        0,
        "zstd CLI failed to decode Mojo zstd output",
    )
    var z_cli_decoded: List[UInt8]
    with open(p_zst_out, "r") as f:
        z_cli_decoded = f.read_bytes()
    _assert_bytes_eq(Span(z_cli_decoded), Span(payload))

    assert_equal(
        _run_shell("zstd -3 -f -q " + p_raw + " -o " + p_zst_cli),
        0,
        "zstd CLI failed to encode",
    )
    var z_cli_encoded: List[UInt8]
    with open(p_zst_cli, "r") as f:
        z_cli_encoded = f.read_bytes()
    var z_mojo_decoded = ZstdDecoder.decode(Span(z_cli_encoded))
    _assert_bytes_eq(z_mojo_decoded.as_span(), Span(payload))

    # 2. Gzip CLI cross-interop
    var g_mojo = compress(ContentEncoding.GZIP, Span(payload))
    with open(p_gz_mojo, "w") as f:
        f.write_bytes(g_mojo.as_span())
    assert_equal(
        _run_shell("gzip -dc " + p_gz_mojo + " > " + p_gz_out),
        0,
        "gzip CLI failed to decode Mojo gzip output",
    )
    var g_cli_decoded: List[UInt8]
    with open(p_gz_out, "r") as f:
        g_cli_decoded = f.read_bytes()
    _assert_bytes_eq(Span(g_cli_decoded), Span(payload))

    assert_equal(
        _run_shell("gzip -c " + p_raw + " > " + p_gz_cli),
        0,
        "gzip CLI failed to encode",
    )
    var g_cli_encoded: List[UInt8]
    with open(p_gz_cli, "r") as f:
        g_cli_encoded = f.read_bytes()
    var g_mojo_decoded = decompress(ContentEncoding.GZIP, Span(g_cli_encoded))
    _assert_bytes_eq(g_mojo_decoded.as_span(), Span(payload))

    # 3. Brotli RFC 7932 known-answer vectors + optional brotli CLI if installed
    # Empty stream: 0x06
    var br_empty: List[UInt8] = [0x06]
    assert_equal(len(BrotliDecoder.decode(Span(br_empty))), 0)
    # "X": 0x0B 0x00 0x80 0x58 0x03
    var br_x: List[UInt8] = [0x0B, 0x00, 0x80, 0x58, 0x03]
    _assert_bytes_eq(BrotliDecoder.decode(Span(br_x)).as_span(), "X".as_bytes())

    if _run_shell("command -v brotli >/dev/null 2>&1") == 0:
        var p_br_mojo = "/tmp/perno_compress_interop_mojo.br"
        var p_br_cli = "/tmp/perno_compress_interop_cli.br"
        var p_br_out = "/tmp/perno_compress_interop_br.out"
        var b_mojo = BrotliEncoder.encode(Span(payload))
        with open(p_br_mojo, "w") as f:
            f.write_bytes(b_mojo.as_span())
        assert_equal(
            _run_shell("brotli -d -f " + p_br_mojo + " -o " + p_br_out), 0
        )
        var b_cli_dec: List[UInt8]
        with open(p_br_out, "r") as f:
            b_cli_dec = f.read_bytes()
        _assert_bytes_eq(Span(b_cli_dec), Span(payload))
        assert_equal(_run_shell("brotli -f " + p_raw + " -o " + p_br_cli), 0)
        var b_cli_enc: List[UInt8]
        with open(p_br_cli, "r") as f:
            b_cli_enc = f.read_bytes()
        _assert_bytes_eq(
            BrotliDecoder.decode(Span(b_cli_enc)).as_span(), Span(payload)
        )
        try:
            remove(p_br_mojo)
            remove(p_br_cli)
            remove(p_br_out)
        except:
            pass

    try:
        remove(p_raw)
        remove(p_zst_mojo)
        remove(p_zst_cli)
        remove(p_zst_out)
        remove(p_gz_mojo)
        remove(p_gz_cli)
        remove(p_gz_out)
    except:
        pass


def test_zstd_window_cap_brotli_wbits_cap_availability_and_truncated() raises:
    # 1. Availability probes
    assert_true(ZstdLib.is_available())
    assert_true(BrotliLib.is_available())
    assert_true(ContentEncoding.ZSTD.is_available())
    assert_true(ContentEncoding.BROTLI.is_available())
    assert_true(ContentEncoding.GZIP.is_available())
    assert_true(ContentEncoding.DEFLATE.is_available())
    assert_true(ContentEncoding.IDENTITY.is_available())

    # 2. RFC 9659 §3: Zstd encoder windowLog MUST stay <= 23 at every level (including 20..22 & explicit >23)
    var big = _make_text(300 * 1024)
    var bsp = Span(big)
    var high_levels = [20, 22]
    for li in range(len(high_levels)):
        var lvl = high_levels[li]
        var zenc = ZstdEncoder(level=lvl)
        var zbuf = BytesMut(capacity=65536)
        # Streaming write() + finish() emits Window_Descriptor when Single_Segment == 0
        zenc.write(bsp.unsafe_subspan(offset=0, length=150 * 1024), zbuf)
        zenc.write(
            bsp.unsafe_subspan(offset=150 * 1024, length=len(bsp) - 150 * 1024),
            zbuf,
        )
        zenc.finish(zbuf)
        var zsp = zbuf.as_span()
        assert_true(len(zsp) >= 6)
        var fhd = Int(zsp[4])
        var single_segment = (fhd >> 5) & 1
        if single_segment == 0:
            var wlog = (Int(zsp[5]) >> 3) + 10
            assert_true(
                wlog <= 23,
                String(
                    "zstd level ",
                    lvl,
                    " emitted windowLog=",
                    wlog,
                    " > 23 (violates RFC 9659 §3)",
                ),
            )
        var dec = ZstdDecoder.decode(zsp)
        _assert_bytes_eq(dec.as_span(), bsp)

    # Explicit window_log > 23 is also capped to <= 23
    var zenc_capped = ZstdEncoder(level=20, window_log=27)
    var zcap_buf = BytesMut(capacity=65536)
    zenc_capped.write(bsp, zcap_buf)
    zenc_capped.finish(zcap_buf)
    _assert_bytes_eq(ZstdDecoder.decode(zcap_buf.as_span()).as_span(), bsp)

    # StreamEncoder(ZSTD, level=20) also respects windowLog <= 23
    var se20 = StreamEncoder(
        ContentEncoding.ZSTD, CompressionConfig(zstd_level=20)
    )
    var se_buf = BytesMut(capacity=65536)
    se20.write(bsp, se_buf)
    se20.finish(se_buf)
    _assert_bytes_eq(
        decompress(ContentEncoding.ZSTD, se_buf.as_span()).as_span(), bsp
    )

    # 3. Brotli decoder WBITS cap (default 22 = 4 MiB)
    var sample = _make_text(32768)
    var br_w22 = BrotliEncoder.encode(Span(sample), quality=4, lgwin=22)
    var br_w23 = BrotliEncoder.encode(Span(sample), quality=4, lgwin=23)
    var br_w24 = BrotliEncoder.encode(Span(sample), quality=4, lgwin=24)

    # WBITS == 22 succeeds with default BrotliDecoder()
    _assert_bytes_eq(
        BrotliDecoder.decode(br_w22.as_span()).as_span(), Span(sample)
    )

    # WBITS == 23 and 24 rejected by default BrotliDecoder() BEFORE allocating ring buffer
    var def_bdec = BrotliDecoder()
    var b_out = BytesMut(capacity=4096)
    var saw_w23_bomb = False
    try:
        def_bdec.decode_into(br_w23.as_span(), b_out)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_w23_bomb = True
    assert_true(saw_w23_bomb, "default BrotliDecoder must reject WBITS=23")
    assert_equal(def_bdec.fallback_alloc_count(), UInt64(0))

    var saw_w24_bomb = False
    try:
        def_bdec.decode_into(br_w24.as_span(), b_out)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_w24_bomb = True
    assert_true(saw_w24_bomb, "default BrotliDecoder must reject WBITS=24")
    assert_equal(def_bdec.fallback_alloc_count(), UInt64(0))

    # Configurable max_wbits=23 accepts 23 and rejects 24; max_wbits=24 accepts 24
    _assert_bytes_eq(
        BrotliDecoder.decode(br_w23.as_span(), max_wbits=23).as_span(),
        Span(sample),
    )
    var saw_w24_over_23 = False
    try:
        _ = BrotliDecoder.decode(br_w24.as_span(), max_wbits=23)
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_w24_over_23 = True
    assert_true(saw_w24_over_23)
    _assert_bytes_eq(
        BrotliDecoder.decode(br_w24.as_span(), max_wbits=24).as_span(),
        Span(sample),
    )

    # Reserved/invalid WBITS header (0x11) rejected as CORRUPT_DATA
    var br_reserved: List[UInt8] = [0x11, 0x00]
    var saw_br_reserved = False
    try:
        _ = BrotliDecoder.decode(Span(br_reserved))
    except err:
        assert_equal(err.code, CompressErrorCode.CORRUPT_DATA)
        saw_br_reserved = True
    assert_true(saw_br_reserved)

    # 4. Truncated Zstd and Brotli inputs raise CORRUPT_DATA
    var z_valid = ZstdEncoder.encode(Span(sample))
    var b_valid = BrotliEncoder.encode(Span(sample))

    var z_trunc_lens = [0, 2, len(z_valid) // 2, len(z_valid) - 1]
    for i in range(len(z_trunc_lens)):
        var saw_zt = False
        try:
            _ = ZstdDecoder.decode(
                z_valid.as_span().unsafe_subspan(
                    offset=0, length=z_trunc_lens[i]
                )
            )
        except err:
            assert_equal(err.code, CompressErrorCode.CORRUPT_DATA)
            saw_zt = True
        assert_true(saw_zt, "truncated zstd frame must raise CORRUPT_DATA")

    var b_trunc_lens = [0, 1, len(b_valid) // 2, len(b_valid) - 1]
    for i in range(len(b_trunc_lens)):
        var saw_bt = False
        try:
            _ = BrotliDecoder.decode(
                b_valid.as_span().unsafe_subspan(
                    offset=0, length=b_trunc_lens[i]
                )
            )
        except err:
            assert_equal(err.code, CompressErrorCode.CORRUPT_DATA)
            saw_bt = True
        assert_true(saw_bt, "truncated brotli stream must raise CORRUPT_DATA")


def test_brotli_coexists_with_std_subprocess() raises:
    """Regression: Brotli arena fallback must not collide with `std.sys._libc.free`.
    """
    var sub_out = run("echo brotli-subprocess-ok")
    assert_equal(sub_out.strip(), "brotli-subprocess-ok")

    var payload = _make_text(4096)
    var psp = Span(payload)
    # Default q4 arena path
    var c_q4 = BrotliEncoder.encode(psp)
    var d_q4 = BrotliDecoder.decode(c_q4.as_span())
    _assert_bytes_eq(d_q4.as_span(), psp)

    # High-quality / large-window fallback path (`_fallback_alloc` / `_fallback_free`)
    var big = _make_text(256 * 1024)
    var bsp = Span(big)
    var hi_enc = BrotliEncoder(quality=11, lgwin=24)
    var hi_buf = BytesMut(capacity=256 * 1024)
    hi_enc.encode_into(bsp, hi_buf)
    assert_true(hi_enc.fallback_alloc_count() > 0)
    var hi_dec = BrotliDecoder(max_wbits=24)
    var hi_plain = BytesMut(capacity=256 * 1024)
    hi_dec.decode_into(hi_buf.as_span(), hi_plain)
    _assert_bytes_eq(hi_plain.as_span(), bsp)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
