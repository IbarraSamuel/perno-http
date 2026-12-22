"""Steady-state `alloc_spy == 0` verification for `perno_ws` (uncompressed & RFC 7692 `permessage-deflate`)."""

from std.collections import Array, List, Span
from std.ffi import OwnedDLHandle
from std.os import getenv
from std.testing import TestSuite, assert_equal, assert_true

from perno.bytes import BytesMut
from perno_compress.spi import RawDeflateStreamEncoder
from perno_ws import (
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    WsCloseCode,
    WsConfig,
    WsMessage,
)
from perno_ws.spi import (
    WS_OPCODE_BINARY,
    WS_OPCODE_TEXT,
    WsFrameCodec,
    base64_encode_into,
)


def test_ws_codec_alloc_spy_zero_plain_and_deflate() raises:
    var dl = OwnedDLHandle()
    var spy_active = dl.check_symbol(
        "perno_alloc_spy_thread_count"
    ) and dl.check_symbol("perno_alloc_spy_thread_reset")
    if getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1":
        assert_true(
            spy_active,
            "PERNO_REQUIRE_ALLOC_SPY=1 set but alloc_spy symbols are missing",
        )

    var mk: Array[UInt8, 4] = [0xAA, 0xBB, 0xCC, 0xDD]
    var payload = (
        "perno-ws steady-state zero-alloc payload repeated repeated repeated! "
        "perno-ws steady-state zero-alloc payload repeated repeated repeated!"
    )

    # 1. Plain RFC 6455 steady-state encode + decode
    var plain_codec = WsFrameCodec(config=WsConfig(), is_server=True)
    var wire = BytesMut(capacity=1024)
    for _ in range(16):
        wire.clear()
        WsFrameCodec.encode_frame(
            wire, True, WS_OPCODE_TEXT, payload.as_bytes(), Optional(mk.copy())
        )
        plain_codec.feed(wire.as_span())
        var mo = plain_codec.next_message()
        var m = mo.unsafe_take()
        assert_equal(len(m.data), payload.byte_length())
        _ = m^
        _ = mo^

    if spy_active:
        var f_reset = dl.get_function[NoneType]("perno_alloc_spy_thread_reset")
        var f_count = dl.get_function[UInt64]("perno_alloc_spy_thread_count")
        f_reset()
        for _ in range(128):
            wire.clear()
            WsFrameCodec.encode_frame(
                wire,
                True,
                WS_OPCODE_TEXT,
                payload.as_bytes(),
                Optional(mk.copy()),
            )
            plain_codec.feed(wire.as_span())
            var mo = plain_codec.next_message()
            var m = mo.unsafe_take()
            assert_equal(m.as_text_slice().byte_length(), payload.byte_length())
            assert_equal(m.as_text_slice(), payload)
            _ = m^
            _ = mo^
        assert_equal(
            f_count(),
            UInt64(0),
            "plain WsFrameCodec steady-state must hit 0 allocs",
        )

    # 2. RFC 7692 permessage-deflate steady-state (pure-Mojo pooled DEFLATE!)
    var neg = NegotiatedPerMessageDeflate(
        server_no_context_takeover=True, client_no_context_takeover=True
    )
    var def_cfg = WsConfig(
        permessage_deflate=PerMessageDeflateConfig.default_enabled()
    )
    var def_codec = WsFrameCodec(
        config=def_cfg, is_server=True, negotiated_deflate=Optional(neg)
    )
    var def_enc = RawDeflateStreamEncoder(level=6)
    var comp = BytesMut(capacity=1024)

    for _ in range(16):
        comp.clear()
        wire.clear()
        def_enc.compress_message_sync_flush(
            payload.as_bytes(), comp, no_context_takeover=True
        )
        WsFrameCodec.encode_frame(
            wire,
            True,
            WS_OPCODE_TEXT,
            comp.as_span(),
            Optional(mk.copy()),
            rsv1=True,
        )
        def_codec.feed(wire.as_span())
        var mo = def_codec.next_message()
        var m = mo.unsafe_take()
        assert_equal(len(m.data), payload.byte_length())
        _ = m^
        _ = mo^

    if spy_active:
        var f_reset = dl.get_function[NoneType]("perno_alloc_spy_thread_reset")
        var f_count = dl.get_function[UInt64]("perno_alloc_spy_thread_count")
        f_reset()
        for _ in range(64):
            comp.clear()
            wire.clear()
            def_enc.compress_message_sync_flush(
                payload.as_bytes(), comp, no_context_takeover=True
            )
            WsFrameCodec.encode_frame(
                wire,
                True,
                WS_OPCODE_TEXT,
                comp.as_span(),
                Optional(mk.copy()),
                rsv1=True,
            )
            def_codec.feed(wire.as_span())
            var mo = def_codec.next_message()
            var m = mo.unsafe_take()
            assert_equal(len(m.data), payload.byte_length())
            _ = m^
            _ = mo^
        assert_equal(
            f_count(),
            UInt64(0),
            "permessage-deflate WsFrameCodec steady-state must hit 0 allocs",
        )

    # 3. After an oversized message triggers peak buffer shrinking back to 4 KiB,
    #    steady-state small messages AND Close frame encoding MUST return to 0 allocs!
    var shrink_cfg = WsConfig(max_retained_buffer_bytes=32 * 1024)
    var shrink_codec = WsFrameCodec(config=shrink_cfg, is_server=True)
    var big = List[UInt8](capacity=64 * 1024)
    big.resize(64 * 1024, UInt8(ord("Z")))
    var big_wire = BytesMut(capacity=70 * 1024)
    WsFrameCodec.encode_frame(
        big_wire, True, WS_OPCODE_BINARY, Span(big), Optional(mk.copy())
    )
    shrink_codec.feed(big_wire.as_span())
    var big_msg = shrink_codec.next_message().value().copy()
    assert_equal(len(big_msg.data), 64 * 1024)
    _ = big_msg^
    assert_true(shrink_codec.rx_capacity() <= 4096)
    assert_true(shrink_codec.payload_slab_capacity() <= 4096)

    # Warm up steady state after shrink, then verify 0 allocs
    for _ in range(4):
        wire.clear()
        WsFrameCodec.encode_frame(
            wire, True, WS_OPCODE_TEXT, payload.as_bytes(), Optional(mk.copy())
        )
        shrink_codec.feed(wire.as_span())
        var mo = shrink_codec.next_message()
        var m = mo.unsafe_take()
        _ = m^
        _ = mo^

    if spy_active:
        var f_reset = dl.get_function[NoneType]("perno_alloc_spy_thread_reset")
        var f_count = dl.get_function[UInt64]("perno_alloc_spy_thread_count")
        var close_msg = WsMessage.close(WsCloseCode.NORMAL, "bye")
        f_reset()
        for _ in range(64):
            wire.clear()
            WsFrameCodec.encode_frame(
                wire,
                True,
                WS_OPCODE_TEXT,
                payload.as_bytes(),
                Optional(mk.copy()),
            )
            shrink_codec.feed(wire.as_span())
            var mo = shrink_codec.next_message()
            var m = mo.unsafe_take()
            assert_equal(m.as_text_slice().byte_length(), payload.byte_length())
            _ = m^
            _ = mo^
            wire.clear()
            WsFrameCodec.encode_message(wire, close_msg, Optional(mk.copy()))
        assert_equal(
            f_count(),
            UInt64(0),
            (
                "post-shrink steady-state, as_text_slice & Close encoding must"
                " hit 0 allocs"
            ),
        )

        # 4. Zero-alloc base64_encode_into (stack MutSpan + pre-reserved BytesMut)
        var b64_src = Array[UInt8, 20](fill=UInt8(0x5A))
        var b64_stack = Array[UInt8, 32](fill=UInt8(0))
        var b64_bmut = BytesMut(capacity=64)
        f_reset()
        for _ in range(128):
            var n1 = base64_encode_into(Span(b64_src), Span(b64_stack))
            assert_equal(n1, 28)
            b64_bmut.clear()
            var n2 = base64_encode_into(Span(b64_src), b64_bmut)
            assert_equal(n2, 28)
        assert_equal(
            f_count(),
            UInt64(0),
            "base64_encode_into must hit 0 allocs",
        )
    _ = dl^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
