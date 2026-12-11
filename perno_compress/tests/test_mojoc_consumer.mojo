"""Isolated downstream `.mojoc` & `rattler-build` consumer test for `perno_compress`.

Runs strictly against precompiled `perno_compress.mojoc`, `perno_http.mojoc`,
`perno_tls.mojoc`, and `perno.mojoc` (zero source-tree access) under both
`mojo run --Werror` and `mojo build --Werror -O3`.
"""

from std.collections import List
from std.subprocess import run
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import FiberIo, StopToken, sim_run
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Io, Send, SimProactor
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    Request,
    Response,
    StatusCode,
)
from perno_compress import (
    PERNO_COMPRESS_VERSION,
    BrotliDecoder,
    BrotliEncoder,
    CompressErrorCode,
    CompressionConfig,
    ContentEncoding,
    DecompressionClientLayer,
    DecompressionLimits,
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    StreamDecoder,
    StreamEncoder,
    ZlibDecoder,
    ZlibEncoder,
    ZstdDecoder,
    ZstdEncoder,
    compress,
    decompress,
    has_no_transform,
    negotiate_content_encoding,
)
from perno_compress.spi import (
    BROTLI_DEFAULT_QUALITY,
    ZSTD_DEFAULT_LEVEL,
    BrotliLib,
    RawDeflateStreamDecoder,
    RawDeflateStreamEncoder,
    ZstdLib,
    adler32,
    crc32,
)


@fieldwise_init
struct _MojocMockSvc(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        var enc = negotiate_content_encoding(req.headers)
        var wire: Bytes
        try:
            wire = compress(
                enc, "mojoc-compressed-response-payload!".as_bytes()
            )
        except cerr:
            raise cerr.to_http_error()
        var resp = Response(status=StatusCode.OK, body=Body.full(wire^))
        if not enc.is_identity():
            resp.headers.append(
                HeaderId.CONTENT_ENCODING, enc.as_static_string()
            )
        return resp^


def test_mojoc_tier1_and_spi_surface() raises:
    assert_equal(PERNO_COMPRESS_VERSION, "0.2.0")
    assert_equal(ZSTD_DEFAULT_LEVEL, 3)
    assert_equal(BROTLI_DEFAULT_QUALITY, 4)

    assert_equal(crc32("123456789".as_bytes()), UInt32(0xCBF43926))
    assert_equal(adler32("Wikipedia".as_bytes()), UInt32(0x11E60398))

    var msg = (
        "perno_compress isolated mojoc consumer verification payload! " * 8
    )
    var msp = msg.as_bytes()

    # Pure-Mojo DEFLATE / gzip / zlib
    assert_equal(
        DeflateDecoder.decode(DeflateEncoder.encode(msp).as_span()),
        Bytes.copy_from(msp),
    )
    assert_equal(
        GzipDecoder.decode(GzipEncoder.encode(msp).as_span()),
        Bytes.copy_from(msp),
    )
    assert_equal(
        ZlibDecoder.decode(ZlibEncoder.encode(msp).as_span()),
        Bytes.copy_from(msp),
    )

    # RFC 7692 RawDeflateStreamEncoder / Decoder (context takeover on)
    var ws_enc = RawDeflateStreamEncoder()
    var ws_dec = RawDeflateStreamDecoder()
    var c1 = BytesMut(capacity=512)
    var d1 = BytesMut(capacity=512)
    ws_enc.compress_message_sync_flush(msp, c1, no_context_takeover=False)
    ws_dec.decompress_message_sync_flush(
        c1.as_span(), d1, DecompressionLimits(), no_context_takeover=False
    )
    assert_equal(d1^.freeze(), Bytes.copy_from(msp))

    # Zstd & Brotli via versioned SONAME FFI
    assert_true(ZstdLib.shared()[].version_number() >= UInt32(10500))
    assert_equal(
        BrotliLib.shared()[].encoder_version() >> UInt32(24), UInt32(1)
    )
    assert_equal(
        ZstdDecoder.decode(ZstdEncoder.encode(msp).as_span()),
        Bytes.copy_from(msp),
    )
    assert_equal(
        BrotliDecoder.decode(BrotliEncoder.encode(msp).as_span()),
        Bytes.copy_from(msp),
    )

    # Unified StreamEncoder / StreamDecoder & has_no_transform
    var se = StreamEncoder(ContentEncoding.ZSTD, CompressionConfig())
    var sb = BytesMut(capacity=512)
    se.write(msp, sb)
    se.finish(sb)
    var sd = StreamDecoder(ContentEncoding.ZSTD)
    var out = BytesMut(capacity=512)
    sd.write(sb.as_span(), out)
    sd.finish(out)
    assert_equal(out^.freeze(), Bytes.copy_from(msp))

    var hdrs = HeaderMap()
    hdrs.append(HeaderId.CACHE_CONTROL, "no-transform")
    assert_true(has_no_transform(hdrs))

    # Zstd windowLog=31 bomb rejected across mojoc boundary
    var wl31: List[UInt8] = [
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
    var saw_bomb = False
    try:
        _ = decompress(ContentEncoding.ZSTD, Span(wl31))
    except err:
        assert_equal(err.code, CompressErrorCode.DECOMPRESSION_BOMB)
        saw_bomb = True
    assert_true(saw_bomb)

    # Verify perno_compress.mojoc coexists with std.subprocess (`_libc.free`)
    assert_equal(run("echo brotli-mojoc-ok").strip(), "brotli-mojoc-ok")
    assert_equal(
        BrotliDecoder.decode(BrotliEncoder.encode(msp).as_span()),
        Bytes.copy_from(msp),
    )


def test_mojoc_decompression_client_layer_sim() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var svc = _MojocMockSvc() | DecompressionClientLayer()
        var resp = svc.call(io, Request.get("/ok"), StopToken())
        assert_equal(resp.status, StatusCode.OK)
        assert_false(resp.headers.contains(HeaderId.CONTENT_ENCODING))
        var body = resp.take_body().collect(io)
        assert_equal(
            String(from_utf8_lossy=body.as_span()),
            "mojoc-compressed-response-payload!",
        )
        svc.on_shard_shutdown(io)
        return True

    assert_true(sim_run(_entry, seed=11, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
