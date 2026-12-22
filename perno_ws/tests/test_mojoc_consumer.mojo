"""Isolated `.mojoc` & `pixi-build-mojo` consumer test for `perno_ws`."""

from std.collections import Array, Span
from std.testing import TestSuite, assert_equal, assert_true

from perno import Duration
from perno.bytes import Bytes, BytesMut
from perno_compress.spi import RawDeflateStreamEncoder
from perno_ws import (
    PERNO_WS_VERSION,
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    WsClient,
    WsClientConfig,
    WsCloseCode,
    WsConfig,
    WsHeartbeat,
    WsHeartbeatConfig,
    WsMessage,
    WsTransportMode,
)
from perno_ws.spi import (
    WS_OPCODE_TEXT,
    WsFrameCodec,
    base64_encode_into,
    base64_encoded_len,
    compute_ws_accept,
    format_client_permessage_deflate_offer,
)


def test_perno_ws_mojoc_consumer() raises:
    assert_equal(PERNO_WS_VERSION, "0.2.0")
    assert_equal(
        compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==".as_bytes()),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    )
    var offer = format_client_permessage_deflate_offer(
        PerMessageDeflateConfig.default_enabled()
    )
    assert_true("permessage-deflate" in offer)

    var neg = NegotiatedPerMessageDeflate()
    var cfg = WsConfig(
        permessage_deflate=PerMessageDeflateConfig.default_enabled()
    )
    var codec = WsFrameCodec(
        config=cfg, is_server=True, negotiated_deflate=Optional(neg)
    )
    var enc = RawDeflateStreamEncoder()
    var comp = BytesMut(capacity=256)
    var text = "Hello from precompiled perno_ws.mojoc with permessage-deflate!"
    enc.compress_message_sync_flush(text.as_bytes(), comp)

    var mk: Array[UInt8, 4] = [1, 2, 3, 4]
    var wire = BytesMut(capacity=256)
    WsFrameCodec.encode_frame(
        wire,
        True,
        WS_OPCODE_TEXT,
        comp.as_span(),
        Optional(mk.copy()),
        rsv1=True,
    )
    codec.feed(wire.as_span())
    var msg = codec.next_message().value().copy()
    assert_true(msg.is_text())
    assert_equal(msg.as_text(), text)
    assert_equal(msg.as_text_slice(), text)

    var b64_buf = Array[UInt8, 32](fill=UInt8(0))
    var b64_len = base64_encode_into(
        "the sample nonce".as_bytes(), Span(b64_buf)
    )
    assert_equal(b64_len, base64_encoded_len(16))
    assert_equal(
        StringSpan(
            unsafe_from_utf8=Span(b64_buf).unsafe_subspan(
                offset=0, length=b64_len
            )
        ),
        "dGhlIHNhbXBsZSBub25jZQ==",
    )

    var hb = WsHeartbeat(
        WsHeartbeatConfig(
            ping_interval=Duration.secs(15), pong_timeout=Duration.secs(5)
        )
    )
    assert_equal(hb.pings_sent(), UInt64(0))

    var cli = WsClient(
        WsClientConfig(transport_mode=WsTransportMode.H2_THEN_H1)
    )
    assert_equal(cli.config.transport_mode, WsTransportMode.H2_THEN_H1)
    assert_true(WsCloseCode.is_valid_wire_code(WsCloseCode.NORMAL))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
