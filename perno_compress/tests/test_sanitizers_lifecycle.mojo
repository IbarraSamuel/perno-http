"""ASan/LSan non-singleton native lifecycle & multi-threaded TSan stress verification suite.

Intentionally constructs explicit non-singleton `ZstdLib()` and `BrotliLib()`
instances (avoiding process-wide singletons) so Linux LSan (`detect_leaks=1`)
catches any leaked `ZSTD_CCtx`/`ZSTD_DCtx`/`Brotli*State`/arena/fallback C
allocations with zero false positives.
"""

from std.atomic import Atomic, Ordering
from std.collections import List
from std.ffi import c_int, external_call
from std.memory import (
    ArcPointer,
    MutOpaquePointer,
    MutPointer,
    Pointer,
)
from std.testing import TestSuite, assert_equal, assert_true

from perno.bytes import BytesMut
from perno_compress import (
    BrotliDecoder,
    BrotliEncoder,
    DecompressionLimits,
    GzipDecoder,
    GzipEncoder,
    ZstdDecoder,
    ZstdEncoder,
)
from perno_compress.spi import (
    BrotliLib,
    RawDeflateStreamDecoder,
    RawDeflateStreamEncoder,
    ZstdLib,
)


comptime _PthreadOpaque = MutOpaquePointer[MutUnsafeUntrackedOrigin]
comptime _PthreadStartFn = def(_PthreadOpaque) thin abi(.c) -> Optional[
    _PthreadOpaque
]


def _make_sample(seed: Int, length: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=length)
    var s = "sanitizer-lifecycle-payload-0123456789-abcdefghij-"
    var sb = s.as_bytes()
    var n = len(sb)
    for i in range(length):
        out.append(sb[(i + seed) % n])
    return out^


def test_non_singleton_zstd_and_brotli_lsan_lifecycle() raises:
    # 40 full cycles of non-singleton ZstdLib() / BrotliLib() open -> encode/decode -> error -> destroy!
    var limits = DecompressionLimits()
    var sample = _make_sample(7, 8192)
    var sp = Span(sample)

    for i in range(40):
        var zlib = ArcPointer(ZstdLib())
        var zenc = ZstdEncoder(zlib.copy(), level=3)
        var zdec = ZstdDecoder(zlib.copy())
        var cbuf = BytesMut(capacity=8192)
        var dbuf = BytesMut(capacity=8192)
        zenc.encode_into(sp, cbuf)
        zdec.decode_into(cbuf.as_span(), dbuf, limits)
        assert_equal(len(dbuf), len(sp))
        # Exercise error path cleanup
        var bad: List[UInt8] = [0xDE, 0xAD, 0xBE, 0xEF]
        var saw_z_err = False
        try:
            dbuf.clear()
            zdec.decode_into(Span(bad), dbuf, limits)
        except:
            saw_z_err = True
        assert_true(saw_z_err)
        _ = zdec^
        _ = zenc^
        _ = zlib^

        var blib = ArcPointer(BrotliLib())
        var benc = BrotliEncoder(blib.copy(), quality=4)
        var bdec = BrotliDecoder(blib.copy())
        cbuf.clear()
        dbuf.clear()
        benc.encode_into(sp, cbuf)
        bdec.decode_into(cbuf.as_span(), dbuf, limits)
        assert_equal(len(dbuf), len(sp))
        var saw_b_err = False
        try:
            dbuf.clear()
            bdec.decode_into(Span(bad), dbuf, limits)
        except:
            saw_b_err = True
        assert_true(saw_b_err)
        _ = bdec^
        _ = benc^

        # Also exercise quality 11 / lgwin 24 malloc fallback cleanup on every 10th cycle
        if i % 10 == 0:
            var hi = BrotliEncoder(blib.copy(), quality=11, lgwin=24)
            var hdec = BrotliDecoder(blib.copy(), max_wbits=24)
            cbuf.clear()
            dbuf.clear()
            hi.encode_into(sp, cbuf)
            hdec.decode_into(cbuf.as_span(), dbuf, limits)
            assert_equal(len(dbuf), len(sp))
            _ = hdec^
            _ = hi^

        _ = blib^


struct _WorkerArg(Movable):
    var tid: Int
    var zstd_lib: ArcPointer[ZstdLib]
    var brotli_lib: ArcPointer[BrotliLib]
    var ok_count: MutPointer[Atomic[Int], MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        tid: Int,
        var zstd_lib: ArcPointer[ZstdLib],
        var brotli_lib: ArcPointer[BrotliLib],
        ok_count: MutPointer[Atomic[Int], MutUnsafeUntrackedOrigin],
    ):
        self.tid = tid
        self.zstd_lib = zstd_lib^
        self.brotli_lib = brotli_lib^
        self.ok_count = ok_count


def _tsan_worker_entry(arg: _PthreadOpaque) abi(.c) -> Optional[_PthreadOpaque]:
    var wp = arg.unsafe_bitcast[_WorkerArg]()
    var tid = wp[].tid
    var sample = _make_sample(tid * 13, 4096)
    var sp = Span(sample)
    var limits = DecompressionLimits()

    try:
        var zenc = ZstdEncoder(wp[].zstd_lib.copy(), level=3)
        var zdec = ZstdDecoder(wp[].zstd_lib.copy())
        var benc = BrotliEncoder(wp[].brotli_lib.copy(), quality=4)
        var bdec = BrotliDecoder(wp[].brotli_lib.copy())
        var genc = GzipEncoder()
        var gdec = GzipDecoder()
        var ws_enc = RawDeflateStreamEncoder()
        var ws_dec = RawDeflateStreamDecoder()

        var cbuf = BytesMut(capacity=8192)
        var dbuf = BytesMut(capacity=8192)

        for _ in range(16):
            cbuf.clear()
            dbuf.clear()
            zenc.encode_into(sp, cbuf)
            zdec.decode_into(cbuf.as_span(), dbuf, limits)
            if len(dbuf) != len(sp):
                return None

            cbuf.clear()
            dbuf.clear()
            benc.encode_into(sp, cbuf)
            bdec.decode_into(cbuf.as_span(), dbuf, limits)
            if len(dbuf) != len(sp):
                return None

            cbuf.clear()
            dbuf.clear()
            genc.encode_into(sp, cbuf)
            gdec.decode_into(cbuf.as_span(), dbuf, limits)
            if len(dbuf) != len(sp):
                return None

            cbuf.clear()
            dbuf.clear()
            ws_enc.compress_message_sync_flush(
                sp, cbuf, no_context_takeover=False
            )
            ws_dec.decompress_message_sync_flush(
                cbuf.as_span(), dbuf, limits, no_context_takeover=False
            )
            if len(dbuf) != len(sp):
                return None

        _ = wp[].ok_count[].fetch_add[ordering=Ordering.release](1)
    except:
        pass
    return None


def test_multithread_tsan_shared_libs_and_shard_local_codecs() raises:
    comptime N_THREADS: Int = 4
    var zstd_lib = ArcPointer(ZstdLib())
    var brotli_lib = ArcPointer(BrotliLib())
    var ok_count = Atomic[Int](0)
    var ok_ptr = Pointer(to=ok_count).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    var args = List[_WorkerArg](capacity=N_THREADS)
    for t in range(N_THREADS):
        args.append(_WorkerArg(t, zstd_lib.copy(), brotli_lib.copy(), ok_ptr))

    var tids = List[UInt64]()
    tids.resize(N_THREADS, UInt64(0))

    for t in range(N_THREADS):
        var tid_ptr = (
            Pointer(to=tids[t])
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        var arg_ptr = (
            Pointer(to=args[t])
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        var rc = external_call["pthread_create", c_int](
            tid_ptr,
            Optional[_PthreadOpaque](None),
            _tsan_worker_entry,
            arg_ptr,
        )
        assert_equal(rc, c_int(0))

    for t in range(N_THREADS):
        var rc = external_call["pthread_join", c_int](
            tids[t], Optional[_PthreadOpaque](None)
        )
        assert_equal(rc, c_int(0))

    assert_equal(ok_count.load[ordering=Ordering.acquire](), N_THREADS)
    _ = args^
    _ = zstd_lib^
    _ = brotli_lib^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
