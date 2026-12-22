"""Zero steady-state heap allocation (`alloc_spy == 0`) verification across all `perno_compress` codecs.

Verifies `alloc_spy == 0` after warmup for:
  1. Pure-Mojo `crc32` & `adler32`
  2. Pooled `DeflateEncoder`/`DeflateDecoder`, `GzipEncoder`/`GzipDecoder`, `ZlibEncoder`/`ZlibDecoder`
  3. RFC 7692 `RawDeflateStreamEncoder`/`RawDeflateStreamDecoder` (both takeover modes)
  4. Pooled `ZstdEncoder` (default level 3) & `ZstdDecoder`
  5. Custom-arena `BrotliEncoder` (default quality 4, 0 fallback allocs) & `BrotliDecoder`
  6. Graceful `malloc`/`free` fallback on caller-configured large Brotli windows (quality 11, lgwin 24)
     with `live_delta == 0` after teardown.
"""

from std.collections import List
from std.testing import TestSuite, assert_equal, assert_true

from perno.bytes import BytesMut
from perno_compress import (
    BrotliDecoder,
    BrotliEncoder,
    DecompressionLimits,
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    ZlibDecoder,
    ZlibEncoder,
    ZstdDecoder,
    ZstdEncoder,
)
from perno_compress.spi import (
    BROTLI_DEFAULT_DEC_ARENA_BYTES,
    BROTLI_DEFAULT_ENC_ARENA_BYTES,
    BROTLI_LARGE_ENC_ARENA_BYTES,
    RawDeflateStreamDecoder,
    RawDeflateStreamEncoder,
    adler32,
    crc32,
)
from tests.support.compress_alloc_spy_guard import AllocSpy


def _make_payload(length: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=length)
    var s = (
        '{"service":"perno-compress","msg":"steady-state zero-alloc compression'
        ' verification"}\n'
    )
    var sb = s.as_bytes()
    var n = len(sb)
    for i in range(length):
        out.append(sb[i % n])
    return out^


def test_alloc_spy_zero_steady_state_all_codecs() raises:
    var spy = AllocSpy()
    var payload = _make_payload(4096)
    var psp = Span(payload)
    var limits = DecompressionLimits()

    var comp_buf = BytesMut(capacity=16384)
    var dec_buf = BytesMut(capacity=16384)

    # Pre-construct reusable shard-local codecs
    var d_enc = DeflateEncoder()
    var d_dec = DeflateDecoder()
    var g_enc = GzipEncoder()
    var g_dec = GzipDecoder()
    var z_enc = ZlibEncoder()
    var z_dec = ZlibDecoder()
    var ws_enc = RawDeflateStreamEncoder()
    var ws_dec = RawDeflateStreamDecoder()
    var zs_enc = ZstdEncoder()
    var zs_dec = ZstdDecoder()
    var br_enc = BrotliEncoder()
    var br_dec = BrotliDecoder()
    assert_equal(br_enc.arena_capacity(), BROTLI_DEFAULT_ENC_ARENA_BYTES)
    assert_equal(br_dec.arena_capacity(), BROTLI_DEFAULT_DEC_ARENA_BYTES)

    # Warmup (initializes ZSTD_CCtx/DCtx internal tables and verifies buffers)
    for _ in range(4):
        comp_buf.clear()
        dec_buf.clear()
        d_enc.encode_into(psp, comp_buf)
        _ = d_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        g_enc.encode_into(psp, comp_buf)
        g_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        z_enc.encode_into(psp, comp_buf)
        z_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        ws_enc.compress_message_sync_flush(
            psp, comp_buf, no_context_takeover=True
        )
        ws_dec.decompress_message_sync_flush(
            comp_buf.as_span(), dec_buf, limits, no_context_takeover=True
        )
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        zs_enc.encode_into(psp, comp_buf)
        zs_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        br_enc.encode_into(psp, comp_buf)
        br_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

    assert_equal(
        br_enc.fallback_alloc_count(),
        UInt64(0),
        "default BrotliEncoder quality 4 must fit inside custom arena",
    )
    assert_equal(
        br_dec.fallback_alloc_count(),
        UInt64(0),
        "default BrotliDecoder must fit inside custom arena",
    )

    # 1. Checksums: 0 allocs
    spy.reset()
    var c_sum: UInt32 = 0
    var a_sum: UInt32 = 0
    for _ in range(64):
        c_sum ^= crc32(psp)
        a_sum ^= adler32(psp)
    assert_true(c_sum == 0 and a_sum == 0)
    assert_equal(
        spy.thread_count(), UInt64(0), "crc32/adler32 must hit 0 allocs"
    )

    # 2. Pure-Mojo DEFLATE / Gzip / Zlib: 0 allocs
    spy.reset()
    for _ in range(32):
        comp_buf.clear()
        dec_buf.clear()
        d_enc.encode_into(psp, comp_buf)
        _ = d_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        g_enc.encode_into(psp, comp_buf)
        g_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

        comp_buf.clear()
        dec_buf.clear()
        z_enc.encode_into(psp, comp_buf)
        z_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))
    assert_equal(
        spy.thread_count(),
        UInt64(0),
        "DEFLATE/gzip/zlib steady-state must hit 0 allocs",
    )

    # 3. RFC 7692 RawDeflateStreamEncoder / Decoder (takeover True & False): 0 allocs
    ws_enc.reset()
    ws_dec.reset()
    spy.reset()
    for _ in range(32):
        comp_buf.clear()
        dec_buf.clear()
        ws_enc.compress_message_sync_flush(
            psp, comp_buf, no_context_takeover=True
        )
        ws_dec.decompress_message_sync_flush(
            comp_buf.as_span(), dec_buf, limits, no_context_takeover=True
        )
        assert_equal(len(dec_buf), len(psp))
    for _ in range(32):
        comp_buf.clear()
        dec_buf.clear()
        ws_enc.compress_message_sync_flush(
            psp, comp_buf, no_context_takeover=False
        )
        ws_dec.decompress_message_sync_flush(
            comp_buf.as_span(), dec_buf, limits, no_context_takeover=False
        )
        assert_equal(len(dec_buf), len(psp))
    assert_equal(
        spy.thread_count(),
        UInt64(0),
        "RFC 7692 sync-flush steady-state must hit 0 allocs",
    )

    # 4. Zstd (default level 3): 0 allocs
    spy.reset()
    for _ in range(64):
        comp_buf.clear()
        dec_buf.clear()
        zs_enc.encode_into(psp, comp_buf)
        zs_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))
    assert_equal(
        spy.thread_count(),
        UInt64(0),
        "Zstd level 3 steady-state must hit 0 allocs",
    )

    # 5. Brotli (default quality 4 custom arena): 0 allocs
    spy.reset()
    for _ in range(64):
        comp_buf.clear()
        dec_buf.clear()
        br_enc.encode_into(psp, comp_buf)
        br_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))
    assert_equal(
        spy.thread_count(),
        UInt64(0),
        "Brotli quality 4 steady-state must hit 0 allocs",
    )
    assert_equal(br_enc.fallback_alloc_count(), UInt64(0))
    assert_equal(br_dec.fallback_alloc_count(), UInt64(0))


def _make_mixed_payload(length: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=length)
    var s = (
        '{"service":"perno-compress","msg":"steady-state zero-alloc 1mib'
        ' verification"}\n'
    )
    var sb = s.as_bytes()
    var n = len(sb)
    var x: UInt64 = 0x123456789ABCDEF0
    for i in range(length):
        if (i & 15) == 0:
            x ^= x << 13
            x ^= x >> 7
            x ^= x << 17
            out.append(UInt8(33 + Int(x % UInt64(90))))
        else:
            out.append(sb[i % n])
    return out^


def test_alloc_spy_brotli_q4_1mib_zero_fallback() raises:
    var spy = AllocSpy()
    var limits = DecompressionLimits()
    var payload = _make_mixed_payload(1024 * 1024 + 4096)
    var psp = Span(payload)

    var comp_buf = BytesMut(capacity=1536 * 1024)
    var dec_buf = BytesMut(capacity=1536 * 1024)
    var br_enc = BrotliEncoder(
        arena_bytes=BROTLI_LARGE_ENC_ARENA_BYTES
    )  # large-payload 12 MiB arena; default 4 MiB covers typical web payloads
    var br_dec = (
        BrotliDecoder()
    )  # default 2 MiB arena fits lgwin <= 20 with 0 fallbacks
    assert_equal(br_enc.arena_capacity(), BROTLI_LARGE_ENC_ARENA_BYTES)
    assert_equal(br_dec.arena_capacity(), BROTLI_DEFAULT_DEC_ARENA_BYTES)

    # Warmup
    br_enc.encode_into(psp, comp_buf)
    br_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
    assert_equal(len(dec_buf), len(psp))
    assert_equal(
        br_enc.fallback_alloc_count(),
        UInt64(0),
        "q4/lgwin20 1 MiB warmup must fit in arena with 0 fallbacks",
    )
    assert_equal(
        br_dec.fallback_alloc_count(),
        UInt64(0),
        "BrotliDecoder 1 MiB warmup must fit in arena with 0 fallbacks",
    )

    # Steady-state >= 1 MiB q4 encode + decode: 0 heap allocs & 0 arena fallbacks
    spy.reset()
    for _ in range(4):
        comp_buf.clear()
        dec_buf.clear()
        br_enc.encode_into(psp, comp_buf)
        br_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
        assert_equal(len(dec_buf), len(psp))

    # Also test chunked streaming write() + finish() at >= 1 MiB
    comp_buf.clear()
    dec_buf.clear()
    br_enc.reset()
    var off = 0
    while off < len(psp):
        var step = 65536 if off + 65536 <= len(psp) else len(psp) - off
        br_enc.write(psp.unsafe_subspan(offset=off, length=step), comp_buf)
        off += step
    br_enc.finish(comp_buf)
    br_dec.decode_into(comp_buf.as_span(), dec_buf, limits)
    assert_equal(len(dec_buf), len(psp))

    assert_equal(
        spy.thread_count(),
        UInt64(0),
        "Brotli q4/lgwin20 >= 1 MiB steady-state must hit alloc_spy == 0",
    )
    assert_equal(
        br_enc.fallback_alloc_count(),
        UInt64(0),
        "BrotliEncoder q4/lgwin20 >= 1 MiB must hit fallback_alloc_count == 0",
    )
    assert_equal(
        br_dec.fallback_alloc_count(),
        UInt64(0),
        "BrotliDecoder >= 1 MiB must hit fallback_alloc_count == 0",
    )
    # Spot-check decoded bytes match payload
    var dsp = dec_buf.as_span()
    assert_equal(dsp[0], psp[0])
    assert_equal(dsp[524288], psp[524288])
    assert_equal(dsp[len(psp) - 1], psp[len(psp) - 1])


def test_brotli_large_window_fallback_zero_leak() raises:
    var spy = AllocSpy()
    var limits = DecompressionLimits()
    # 256 KiB at q11/lgwin24 peaks at ~52 MiB (> 12 MiB arena -> exercises fallback)
    var big_payload = _make_mixed_payload(256 * 1024)
    var big_comp = BytesMut(capacity=256 * 1024)
    var big_dec = BytesMut(capacity=256 * 1024)
    var br_dec = BrotliDecoder(max_wbits=24)

    # Warm up shared BrotliLib singleton before measuring live_delta
    var warm = BrotliEncoder(quality=4)
    _ = warm^

    spy.reset()
    var hi_enc = BrotliEncoder(quality=11, lgwin=24)
    hi_enc.encode_into(Span(big_payload), big_comp)
    assert_true(
        hi_enc.fallback_alloc_count() > 0,
        "Brotli quality 11 / lgwin 24 must use malloc fallback",
    )
    _ = hi_enc^
    var delta = spy.live_delta()

    # Verify decoded output & keep pre-existing buffers alive past spy.live_delta()
    br_dec.decode_into(big_comp.as_span(), big_dec, limits)
    assert_equal(len(big_dec), len(big_payload))
    assert_equal(
        delta,
        Int64(0),
        "Brotli large-window fallback must free all allocations cleanly",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
