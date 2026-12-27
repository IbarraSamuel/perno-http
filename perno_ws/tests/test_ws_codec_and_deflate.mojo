"""Unit tests for `perno_ws` RFC 6455 codec, crypto, and RFC 7692 `permessage-deflate`."""

from std.collections import Array, List, Span
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from perno import Duration
from perno.bytes import Bytes, BytesMut
from perno_http import (
    Body,
    Extensions,
    HeaderId,
    HeaderMap,
    Method,
    Response,
    StatusCode,
    Version,
)
from perno_http.spi import H2ExtendedConnectProtocol
from perno_ws.client import (
    _append_common_ws_headers,
    _per_addr_connect_timeout,
    _validate_selected_protocol,
)
from perno_ws import (
    PERNO_WS_VERSION,
    NegotiatedPerMessageDeflate,
    PerMessageDeflateConfig,
    WsClientConfig,
    WsCloseCode,
    WsConfig,
    WsErrorCode,
    WsMessage,
)
from perno_ws.spi import (
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_TEXT,
    WsCodecError,
    WsFrameCodec,
    base64_decode,
    base64_encode,
    base64_encode_into,
    base64_encoded_len,
    compute_ws_accept,
    format_client_permessage_deflate_offer,
    format_server_permessage_deflate_response,
    negotiate_server_permessage_deflate,
    parse_server_permessage_deflate_response,
    sha1,
    validate_h1_ws_upgrade,
    validate_h2_ws_connect,
)
from perno_compress.spi import RawDeflateStreamEncoder


def _hex_of(data: Span[UInt8, _]) -> String:
    var hex = "0123456789abcdef".as_bytes()
    var out = List[UInt8](capacity=len(data) * 2)
    for i in range(len(data)):
        var b = Int(data[i])
        out.append(hex[(b >> 4) & 0xF])
        out.append(hex[b & 0xF])
    return String(unsafe_from_utf8=Span(out))


def test_version_sha1_base64_and_rfc6455_accept() raises:
    assert_equal(PERNO_WS_VERSION, "1.3.4")

    # FIPS 180-4 SHA-1("abc")
    var d_abc = sha1("abc".as_bytes())
    assert_equal(
        _hex_of(Span(d_abc)), "a9993e364706816aba3e25717850c26c9cd0d89d"
    )

    # RFC 6455 §1.3 official Sec-WebSocket-Accept test vector
    var key = "dGhlIHNhbXBsZSBub25jZQ=="
    assert_equal(
        compute_ws_accept(key.as_bytes()), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    )

    var dec = base64_decode(key.as_bytes())
    assert_equal(len(dec), 16)
    assert_equal(base64_encode(Span(dec)), key)

    # Reject non-canonical padding bits
    var bad_pad_rejected = False
    try:
        _ = base64_decode("AB==".as_bytes())
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        bad_pad_rejected = True
    assert_true(bad_pad_rejected)


def test_frame_codec_masking_fragmentation_and_validation() raises:
    var codec = WsFrameCodec(config=WsConfig(), is_server=True)
    var mk: Array[UInt8, 4] = [0x37, 0xFA, 0x21, 0x3D]

    # Fragmented TEXT with interleaved PING + 16-byte SIMD masking + tail
    var wire = BytesMut(capacity=256)
    WsFrameCodec.encode_frame(
        wire,
        fin=False,
        opcode=WS_OPCODE_TEXT,
        payload="Hello, fragmented ".as_bytes(),
        mask_key=Optional(mk.copy()),
    )
    WsFrameCodec.encode_frame(
        wire,
        fin=True,
        opcode=WS_OPCODE_PING,
        payload="ping-mid".as_bytes(),
        mask_key=Optional(mk.copy()),
    )
    WsFrameCodec.encode_frame(
        wire,
        fin=True,
        opcode=WS_OPCODE_CONTINUATION,
        payload="WebSocket world 0123456789abcdef!".as_bytes(),
        mask_key=Optional(mk.copy()),
    )

    codec.feed(wire.as_span())
    var m1 = codec.next_message().value().copy()
    assert_true(m1.is_ping())
    assert_equal(String(from_utf8_lossy=m1.data.as_span()), "ping-mid")

    var m2 = codec.next_message().value().copy()
    assert_true(m2.is_text())
    assert_equal(
        m2.as_text(), "Hello, fragmented WebSocket world 0123456789abcdef!"
    )
    assert_false(Bool(codec.next_message()))

    # Reject RSV1=1 when permessage-deflate is NOT negotiated (close 1002)
    var rsv_wire = BytesMut(capacity=32)
    WsFrameCodec.encode_frame(
        rsv_wire,
        fin=True,
        opcode=WS_OPCODE_TEXT,
        payload="abc".as_bytes(),
        mask_key=Optional(mk.copy()),
        rsv1=True,
    )
    var c_no_ext = WsFrameCodec(config=WsConfig(), is_server=True)
    c_no_ext.feed(rsv_wire.as_span())
    var rsv_err = False
    try:
        _ = c_no_ext.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        rsv_err = True
    assert_true(rsv_err)

    # Reject unmasked client frame on server
    var unmasked_wire = BytesMut(capacity=16)
    WsFrameCodec.encode_frame(
        unmasked_wire, True, WS_OPCODE_TEXT, "hi".as_bytes(), None
    )
    var c_srv = WsFrameCodec(config=WsConfig(), is_server=True)
    c_srv.feed(unmasked_wire.as_span())
    var mask_err = False
    try:
        _ = c_srv.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        mask_err = True
    assert_true(mask_err)

    # Reject invalid UTF-8 text frame (close 1007)
    var bad_utf8: Array[UInt8, 3] = [0xC3, 0x28, 0xFF]
    var utf_wire = BytesMut(capacity=16)
    WsFrameCodec.encode_frame(
        utf_wire, True, WS_OPCODE_TEXT, Span(bad_utf8), Optional(mk.copy())
    )
    var c_utf = WsFrameCodec(config=WsConfig(), is_server=True)
    c_utf.feed(utf_wire.as_span())
    var utf_err = False
    try:
        _ = c_utf.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.INVALID_PAYLOAD)
        utf_err = True
    assert_true(utf_err)

    # Reject invalid close code 1005 on wire (close 1002)
    var bad_close: Array[UInt8, 2] = [0x03, 0xED]  # 1005
    var cl_wire = BytesMut(capacity=16)
    WsFrameCodec.encode_frame(
        cl_wire, True, WS_OPCODE_CLOSE, Span(bad_close), Optional(mk.copy())
    )
    var c_cl = WsFrameCodec(config=WsConfig(), is_server=True)
    c_cl.feed(cl_wire.as_span())
    var cl_err = False
    try:
        _ = c_cl.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        cl_err = True
    assert_true(cl_err)


def test_rfc7692_extension_negotiation_and_handshake_helpers() raises:
    var cfg = PerMessageDeflateConfig.default_enabled()
    var offer = format_client_permessage_deflate_offer(cfg)
    assert_true("permessage-deflate" in offer)
    assert_true("client_no_context_takeover" in offer)
    assert_true("server_no_context_takeover" in offer)

    var req_hdrs = HeaderMap()
    req_hdrs.append(HeaderId.UPGRADE, "websocket")
    req_hdrs.append(HeaderId.CONNECTION, "keep-alive, Upgrade")
    req_hdrs.append(HeaderId.SEC_WEBSOCKET_VERSION, "13")
    req_hdrs.append(HeaderId.SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
    req_hdrs.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "graphql-ws, chat.v1")
    req_hdrs.append(
        HeaderId.SEC_WEBSOCKET_EXTENSIONS,
        Bytes.copy_from(offer.as_bytes()),
    )

    var hs1 = validate_h1_ws_upgrade(
        Method.GET, Version.HTTP_1_1, req_hdrs, cfg
    )
    assert_false(hs1.is_h2)
    assert_equal(hs1.accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    assert_true(Bool(hs1.negotiated_deflate))
    var allow: Array[StaticString, 2] = ["chat.v1", "other"]
    var sel = hs1.select_protocol(Span(allow))
    assert_equal(sel.value(), "chat.v1")

    var resp_hdrs = hs1.build_response_headers()
    var parsed = parse_server_permessage_deflate_response(resp_hdrs, cfg)
    assert_true(Bool(parsed))
    assert_true(parsed.value().server_no_context_takeover)
    assert_true(parsed.value().client_no_context_takeover)

    # RFC 8441 H2 handshake helper
    var h2_hdrs = HeaderMap()
    h2_hdrs.append(HeaderId.SEC_WEBSOCKET_VERSION, "13")
    h2_hdrs.append(
        HeaderId.SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate; client_no_context_takeover",
    )
    var h2_ext = Extensions()
    _ = h2_ext.insert(H2ExtendedConnectProtocol(Bytes.from_static("websocket")))
    var hs2 = validate_h2_ws_connect(
        Method.CONNECT, Version.HTTP_2_0, h2_hdrs, h2_ext, cfg
    )
    assert_true(hs2.is_h2)
    assert_true(Bool(hs2.negotiated_deflate))

    # Reject unrequested Sec-WebSocket-Extensions in server response
    var bad_unreq = False
    try:
        _ = parse_server_permessage_deflate_response(
            resp_hdrs, PerMessageDeflateConfig(enabled=False)
        )
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        bad_unreq = True
    assert_true(bad_unreq)


def test_rfc7692_permessage_deflate_fragmented_context_takeover_and_bombs() raises:
    var mk: Array[UInt8, 4] = [0x12, 0x34, 0x56, 0x78]

    # 1. Context takeover ON (no_context_takeover=False) + fragmented compressed message
    var neg_ct = NegotiatedPerMessageDeflate(
        server_no_context_takeover=False,
        client_no_context_takeover=False,
    )
    var cfg = WsConfig(
        max_frame_bytes=65536,
        max_message_bytes=65536,
        permessage_deflate=PerMessageDeflateConfig(
            enabled=True,
            server_no_context_takeover=False,
            client_no_context_takeover=False,
            min_compress_bytes=0,
        ),
    )
    var enc = RawDeflateStreamEncoder(level=6)
    var dec_codec = WsFrameCodec(
        config=cfg, is_server=True, negotiated_deflate=Optional(neg_ct)
    )

    var payload = String()
    for _ in range(32):
        payload += "The quick brown fox jumps over the lazy dog in RFC 7692! "

    var comp1 = BytesMut(capacity=1024)
    enc.compress_message_sync_flush(
        payload.as_bytes(), comp1, no_context_takeover=False
    )
    var comp2 = BytesMut(capacity=1024)
    enc.compress_message_sync_flush(
        payload.as_bytes(), comp2, no_context_takeover=False
    )
    # Second identical message should compress even tighter with context takeover!
    assert_true(len(comp2) < len(comp1))

    # Fragment comp1 into 2 frames: RSV1=1 on first, RSV1=0 on continuation
    var split_at = len(comp1) // 2
    var wire = BytesMut(capacity=1024)
    WsFrameCodec.encode_frame(
        wire,
        fin=False,
        opcode=WS_OPCODE_TEXT,
        payload=comp1.as_span().unsafe_subspan(offset=0, length=split_at),
        mask_key=Optional(mk.copy()),
        rsv1=True,
    )
    WsFrameCodec.encode_frame(
        wire,
        fin=True,
        opcode=WS_OPCODE_CONTINUATION,
        payload=comp1.as_span().unsafe_subspan(
            offset=split_at, length=len(comp1) - split_at
        ),
        mask_key=Optional(mk.copy()),
        rsv1=False,
    )
    # Second message as single compressed frame
    WsFrameCodec.encode_frame(
        wire,
        fin=True,
        opcode=WS_OPCODE_TEXT,
        payload=comp2.as_span(),
        mask_key=Optional(mk.copy()),
        rsv1=True,
    )

    dec_codec.feed(wire.as_span())
    var out1 = dec_codec.next_message().value().copy()
    assert_true(out1.is_text())
    assert_equal(out1.as_text(), payload)
    var out2 = dec_codec.next_message().value().copy()
    assert_true(out2.is_text())
    assert_equal(out2.as_text(), payload)

    # 2. Reject RSV1=1 on continuation frame even when deflate is enabled
    var bad_cont = BytesMut(capacity=64)
    WsFrameCodec.encode_frame(
        bad_cont,
        fin=False,
        opcode=WS_OPCODE_TEXT,
        payload=comp1.as_span().unsafe_subspan(offset=0, length=split_at),
        mask_key=Optional(mk.copy()),
        rsv1=True,
    )
    WsFrameCodec.encode_frame(
        bad_cont,
        fin=True,
        opcode=WS_OPCODE_CONTINUATION,
        payload=comp1.as_span().unsafe_subspan(
            offset=split_at, length=len(comp1) - split_at
        ),
        mask_key=Optional(mk.copy()),
        rsv1=True,
    )
    var c_bad_cont = WsFrameCodec(
        config=cfg, is_server=True, negotiated_deflate=Optional(neg_ct)
    )
    c_bad_cont.feed(bad_cont.as_span())
    var cont_err = False
    try:
        _ = c_bad_cont.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        cont_err = True
    assert_true(cont_err)

    # 3. Decompression bomb cap: 128 KiB of 'A' compresses tiny, exceeds 8 KiB max_message_bytes -> 1009!
    var bomb_raw = List[UInt8](capacity=128 * 1024)
    bomb_raw.resize(128 * 1024, UInt8(ord("A")))
    var bomb_enc = RawDeflateStreamEncoder(level=6)
    var bomb_comp = BytesMut(capacity=4096)
    bomb_enc.compress_message_sync_flush(
        Span(bomb_raw), bomb_comp, no_context_takeover=True
    )
    assert_true(len(bomb_comp) < 2048)

    var neg_nct = NegotiatedPerMessageDeflate(
        server_no_context_takeover=True, client_no_context_takeover=True
    )
    var small_cfg = WsConfig(
        max_frame_bytes=4096,
        max_message_bytes=8192,
        permessage_deflate=PerMessageDeflateConfig.default_enabled(),
    )
    var bomb_wire = BytesMut(capacity=4096)
    WsFrameCodec.encode_frame(
        bomb_wire,
        fin=True,
        opcode=WS_OPCODE_BINARY,
        payload=bomb_comp.as_span(),
        mask_key=Optional(mk.copy()),
        rsv1=True,
    )
    var c_bomb = WsFrameCodec(
        config=small_cfg, is_server=True, negotiated_deflate=Optional(neg_nct)
    )
    c_bomb.feed(bomb_wire.as_span())
    var bomb_rejected = False
    try:
        _ = c_bomb.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.MESSAGE_TOO_BIG)
        assert_equal(err.ws_code, WsErrorCode.MESSAGE_TOO_BIG)
        bomb_rejected = True
    assert_true(bomb_rejected)


def test_rfc6455_and_rfc7692_negative_guards() raises:
    var mk: Array[UInt8, 4] = [0x11, 0x22, 0x33, 0x44]

    # 1. RFC 6455 §7.4.2 close code validation (reject 1016-2999 & reserved)
    assert_true(WsCloseCode.is_valid_wire_code(1000))
    assert_true(WsCloseCode.is_valid_wire_code(1003))
    assert_true(WsCloseCode.is_valid_wire_code(1007))
    assert_true(WsCloseCode.is_valid_wire_code(1014))
    assert_true(WsCloseCode.is_valid_wire_code(3000))
    assert_true(WsCloseCode.is_valid_wire_code(4999))
    assert_false(WsCloseCode.is_valid_wire_code(999))
    assert_false(WsCloseCode.is_valid_wire_code(1004))
    assert_false(WsCloseCode.is_valid_wire_code(1005))
    assert_false(WsCloseCode.is_valid_wire_code(1006))
    assert_false(WsCloseCode.is_valid_wire_code(1015))
    assert_false(WsCloseCode.is_valid_wire_code(1016))
    assert_false(WsCloseCode.is_valid_wire_code(1500))
    assert_false(WsCloseCode.is_valid_wire_code(2999))
    assert_false(WsCloseCode.is_valid_wire_code(5000))

    # Reserved close codes 1016 and 2999 on the wire -> 1002 PROTOCOL_ERROR
    var reserved_codes: Array[UInt16, 2] = [1016, 2999]
    for ci in range(2):
        var code = reserved_codes[ci]
        var payload: Array[UInt8, 2] = [
            UInt8((code >> 8) & 0xFF),
            UInt8(code & 0xFF),
        ]
        var w = BytesMut(capacity=16)
        WsFrameCodec.encode_frame(
            w, True, WS_OPCODE_CLOSE, Span(payload), Optional(mk.copy())
        )
        var c = WsFrameCodec(config=WsConfig(), is_server=True)
        c.feed(w.as_span())
        var rejected = False
        try:
            _ = c.next_message()
        except err:
            assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
            rejected = True
        assert_true(rejected)

    # 2. RSV1 on a control frame (PING) even when permessage-deflate is active -> 1002
    var neg_def = NegotiatedPerMessageDeflate()
    var def_cfg = WsConfig(
        permessage_deflate=PerMessageDeflateConfig.default_enabled()
    )
    var raw_rsv_ctrl: Array[UInt8, 8] = [
        0xC9,  # FIN | RSV1 | PING
        0x82,  # MASK | len=2
        0x11,
        0x22,
        0x33,
        0x44,
        UInt8(ord("h")) ^ 0x11,
        UInt8(ord("i")) ^ 0x22,
    ]
    var c_rsv_ctrl = WsFrameCodec(
        config=def_cfg,
        is_server=True,
        negotiated_deflate=Optional(neg_def),
    )
    c_rsv_ctrl.feed(Span(raw_rsv_ctrl))
    var rsv_ctrl_err = False
    try:
        _ = c_rsv_ctrl.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        rsv_ctrl_err = True
    assert_true(rsv_ctrl_err)

    # 3. Reserved opcodes (0x3 data, 0xB control) -> 1002
    var bad_ops: Array[UInt8, 2] = [0x03, 0x0B]
    for oi in range(2):
        var raw_op: Array[UInt8, 6] = [
            UInt8(0x80 | bad_ops[oi]),
            UInt8(0x80),
            0x01,
            0x02,
            0x03,
            0x04,
        ]
        var c_op = WsFrameCodec(config=WsConfig(), is_server=True)
        c_op.feed(Span(raw_op))
        var op_err = False
        try:
            _ = c_op.next_message()
        except err:
            assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
            op_err = True
        assert_true(op_err)

    # 4. 64-bit extended payload length with MSB set -> 1002
    var raw_msb: Array[UInt8, 14] = [
        0x82,  # FIN | BINARY
        0xFF,  # MASK | 127
        0x80,
        0x00,
        0x00,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,  # MSB set!
        0x01,
        0x02,
        0x03,
        0x04,
    ]
    var c_msb = WsFrameCodec(config=WsConfig(), is_server=True)
    c_msb.feed(Span(raw_msb))
    var msb_err = False
    try:
        _ = c_msb.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        msb_err = True
    assert_true(msb_err)

    # 5. Control frame > 125 bytes AND fragmented control frame -> 1002
    # Craft raw wire frames directly since encode_frame itself rejects invalid control frames.
    var raw_big_ctrl = List[UInt8](capacity=134)
    raw_big_ctrl.append(0x89)  # FIN | PING
    raw_big_ctrl.append(0xFE)  # MASK | 126 (extended 16-bit length)
    raw_big_ctrl.append(0x00)
    raw_big_ctrl.append(0x7E)  # 126 bytes (> 125!)
    for i in range(4):
        raw_big_ctrl.append(mk[i])
    for _ in range(126):
        raw_big_ctrl.append(UInt8(ord("x")))
    var c_big_ctrl = WsFrameCodec(config=WsConfig(), is_server=True)
    c_big_ctrl.feed(Span(raw_big_ctrl))
    var big_ctrl_err = False
    try:
        _ = c_big_ctrl.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        big_ctrl_err = True
    assert_true(big_ctrl_err)

    var raw_frag_ctrl: Array[UInt8, 7] = [
        0x09,  # FIN=0 | PING (fragmented control frame!)
        0x81,  # MASK | len=1
        0x11,
        0x22,
        0x33,
        0x44,
        0x70 ^ 0x11,
    ]
    var c_frag_ctrl = WsFrameCodec(config=WsConfig(), is_server=True)
    c_frag_ctrl.feed(Span(raw_frag_ctrl))
    var frag_ctrl_err = False
    try:
        _ = c_frag_ctrl.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        frag_ctrl_err = True
    assert_true(frag_ctrl_err)

    # 6. Invalid UTF-8 split across 2 fragments -> 1007 INVALID_PAYLOAD
    var frag1: Array[UInt8, 2] = [UInt8(ord("a")), 0xC3]
    var frag2: Array[UInt8, 2] = [0x28, UInt8(ord("b"))]  # invalid 2nd byte
    var w_bad_utf = BytesMut(capacity=32)
    WsFrameCodec.encode_frame(
        w_bad_utf, False, WS_OPCODE_TEXT, Span(frag1), Optional(mk.copy())
    )
    WsFrameCodec.encode_frame(
        w_bad_utf,
        True,
        WS_OPCODE_CONTINUATION,
        Span(frag2),
        Optional(mk.copy()),
    )
    var c_bad_utf = WsFrameCodec(config=WsConfig(), is_server=True)
    c_bad_utf.feed(w_bad_utf.as_span())
    var bad_utf_err = False
    try:
        _ = c_bad_utf.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.INVALID_PAYLOAD)
        bad_utf_err = True
    assert_true(bad_utf_err)

    # 7. max_message_bytes exceeded across uncompressed fragments -> 1009
    var small_lim = WsConfig(max_frame_bytes=64, max_message_bytes=100)
    var chunk60 = List[UInt8](capacity=60)
    chunk60.resize(60, UInt8(ord("B")))
    var w_big_msg = BytesMut(capacity=160)
    WsFrameCodec.encode_frame(
        w_big_msg, False, WS_OPCODE_BINARY, Span(chunk60), Optional(mk.copy())
    )
    WsFrameCodec.encode_frame(
        w_big_msg,
        True,
        WS_OPCODE_CONTINUATION,
        Span(chunk60),
        Optional(mk.copy()),
    )
    var c_big_msg = WsFrameCodec(config=small_lim, is_server=True)
    c_big_msg.feed(w_big_msg.as_span())
    var big_msg_err = False
    try:
        _ = c_big_msg.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.MESSAGE_TOO_BIG)
        big_msg_err = True
    assert_true(big_msg_err)

    # 8. Client codec MUST reject a masked server frame -> 1002
    var w_masked_srv = BytesMut(capacity=32)
    WsFrameCodec.encode_frame(
        w_masked_srv,
        True,
        WS_OPCODE_TEXT,
        "srv".as_bytes(),
        Optional(mk.copy()),
    )
    var c_cli = WsFrameCodec(config=WsConfig(), is_server=False)
    c_cli.feed(w_masked_srv.as_span())
    var cli_mask_err = False
    try:
        _ = c_cli.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        cli_mask_err = True
    assert_true(cli_mask_err)

    # 9. RFC 7692 window-bits & negotiation guards
    # 9a. Client MUST reject client_max_window_bits < 15 when formatting offer
    var bad_offer_cfg = PerMessageDeflateConfig(
        enabled=True, client_max_window_bits=12
    )
    var offer_rejected = False
    try:
        _ = format_client_permessage_deflate_offer(bad_offer_cfg)
    except err:
        assert_equal(err.code, WsErrorCode.INVALID_CONFIG)
        offer_rejected = True
    assert_true(offer_rejected)

    # Default offer omits client_max_window_bits so server cannot lower it < 15
    var def_offer = format_client_permessage_deflate_offer(
        PerMessageDeflateConfig.default_enabled()
    )
    assert_false("client_max_window_bits" in def_offer)

    # 9b. Client MUST reject server response demanding client_max_window_bits < 15
    var bad_cmwb_hdrs = HeaderMap()
    bad_cmwb_hdrs.append(
        HeaderId.SEC_WEBSOCKET_EXTENSIONS,
        (
            "permessage-deflate; server_no_context_takeover;"
            " client_max_window_bits=12"
        ),
    )
    var cmwb_rejected = False
    try:
        _ = parse_server_permessage_deflate_response(
            bad_cmwb_hdrs, PerMessageDeflateConfig.default_enabled()
        )
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        cmwb_rejected = True
    assert_true(cmwb_rejected)

    # 9c. Server MUST echo server_max_window_bits=15 when offered (RFC 7692 §7.1.2.1)
    var smwb15_hdrs = HeaderMap()
    smwb15_hdrs.append(
        HeaderId.SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate; server_max_window_bits=15",
    )
    var neg_smwb15 = negotiate_server_permessage_deflate(
        smwb15_hdrs, PerMessageDeflateConfig.default_enabled()
    )
    assert_true(Bool(neg_smwb15))
    var smwb15_resp = format_server_permessage_deflate_response(
        neg_smwb15.value()
    )
    assert_true("server_max_window_bits=15" in smwb15_resp)

    # Server MUST decline server_max_window_bits < 15 (15-bit encoder)
    var smwb12_hdrs = HeaderMap()
    smwb12_hdrs.append(
        HeaderId.SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate; server_max_window_bits=12",
    )
    assert_false(
        Bool(
            negotiate_server_permessage_deflate(
                smwb12_hdrs, PerMessageDeflateConfig.default_enabled()
            )
        )
    )

    # 9d. Reject missing server_no_context_takeover, duplicate/unknown params, out-of-range bits
    var bad_resps = List[StaticString]()
    bad_resps.append("permessage-deflate")  # missing server_no_context_takeover
    bad_resps.append(
        "permessage-deflate; server_no_context_takeover;"
        " server_no_context_takeover"
    )
    bad_resps.append(
        "permessage-deflate; server_no_context_takeover; unknown_param=1"
    )
    bad_resps.append(
        "permessage-deflate; server_no_context_takeover;"
        " server_max_window_bits=7"
    )
    bad_resps.append(
        "permessage-deflate; server_no_context_takeover;"
        " server_max_window_bits=16"
    )
    bad_resps.append(
        "permessage-deflate; server_no_context_takeover;"
        " server_max_window_bits=09"
    )
    for bi in range(len(bad_resps)):
        var bh = HeaderMap()
        bh.append(HeaderId.SEC_WEBSOCKET_EXTENSIONS, bad_resps[bi])
        var failed = False
        try:
            _ = parse_server_permessage_deflate_response(
                bh, PerMessageDeflateConfig.default_enabled()
            )
        except err:
            assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
            failed = True
        assert_true(failed)


def test_codec_peak_buffer_shrinking_and_protocol_validation() raises:
    # 1. P1-24b: Peak buffer shrinking after oversized plain, fragmented, and deflated messages
    var mk: Array[UInt8, 4] = [0x21, 0x43, 0x65, 0x87]
    var shrink_cfg = WsConfig(
        max_frame_bytes=1024 * 1024,
        max_message_bytes=1024 * 1024,
        permessage_deflate=PerMessageDeflateConfig(
            enabled=True, min_compress_bytes=16
        ),
        max_retained_buffer_bytes=32 * 1024,
    )
    var neg = NegotiatedPerMessageDeflate(
        server_no_context_takeover=True, client_no_context_takeover=True
    )
    var codec = WsFrameCodec(
        config=shrink_cfg, is_server=True, negotiated_deflate=Optional(neg)
    )

    # 1a. Oversized single plain frame (64 KiB > 32 KiB threshold)
    var big_plain = List[UInt8](capacity=64 * 1024)
    big_plain.resize(64 * 1024, UInt8(ord("P")))
    var wire1 = BytesMut(capacity=70 * 1024)
    WsFrameCodec.encode_frame(
        wire1, True, WS_OPCODE_BINARY, Span(big_plain), Optional(mk.copy())
    )
    codec.feed(wire1.as_span())
    assert_true(codec.rx_capacity() > 32 * 1024)
    var m1 = codec.next_message().value().copy()
    assert_true(m1.is_binary())
    assert_equal(len(m1.data), 64 * 1024)
    _ = m1^
    assert_true(codec.rx_capacity() <= 4096)
    assert_true(codec.payload_slab_capacity() <= 4096)

    # 1b. Oversized fragmented message (2 x 32 KiB = 64 KiB > 32 KiB threshold)
    var half_big = List[UInt8](capacity=32 * 1024)
    half_big.resize(32 * 1024, UInt8(ord("F")))
    var wire2 = BytesMut(capacity=70 * 1024)
    WsFrameCodec.encode_frame(
        wire2, False, WS_OPCODE_BINARY, Span(half_big), Optional(mk.copy())
    )
    WsFrameCodec.encode_frame(
        wire2,
        True,
        WS_OPCODE_CONTINUATION,
        Span(half_big),
        Optional(mk.copy()),
    )
    codec.feed(wire2.as_span())
    var m2 = codec.next_message().value().copy()
    assert_true(m2.is_binary())
    assert_equal(len(m2.data), 64 * 1024)
    _ = m2^
    assert_true(codec.rx_capacity() <= 4096)
    assert_true(codec.frag_capacity() <= 4096)
    assert_true(codec.payload_slab_capacity() <= 4096)

    # 1c. Oversized permessage-deflate payload (80 KiB uncompressed > 32 KiB threshold)
    # Use pseudo-random bytes with moderate redundancy (~2-4x compression, below 100:1 bomb cap)
    var big_def_raw = List[UInt8](capacity=80 * 1024)
    var prng: UInt32 = 0x12345678
    for _ in range(80 * 1024):
        prng = prng * 1664525 + 1013904223
        big_def_raw.append(UInt8((prng >> 24) & 0x3F) + UInt8(32))
    var def_enc = RawDeflateStreamEncoder(level=6)
    var comp = BytesMut(capacity=8192)
    def_enc.compress_message_sync_flush(
        Span(big_def_raw), comp, no_context_takeover=True
    )
    var wire3 = BytesMut(capacity=8192)
    WsFrameCodec.encode_frame(
        wire3,
        True,
        WS_OPCODE_BINARY,
        comp.as_span(),
        Optional(mk.copy()),
        rsv1=True,
    )
    codec.feed(wire3.as_span())
    var m3 = codec.next_message().value().copy()
    assert_true(m3.is_binary())
    assert_equal(len(m3.data), 80 * 1024)
    _ = m3^
    assert_true(codec.decomp_slab_capacity() <= 4096)

    # 1d. Explicit shrink_buffers() keeps normal codec functional
    codec.shrink_buffers()
    var small_wire = BytesMut(capacity=64)
    WsFrameCodec.encode_frame(
        small_wire,
        True,
        WS_OPCODE_TEXT,
        "ok-after-shrink".as_bytes(),
        Optional(mk.copy()),
    )
    codec.feed(small_wire.as_span())
    var m4 = codec.next_message().value().copy()
    assert_equal(m4.as_text(), "ok-after-shrink")

    # 2. P1-21b: _validate_selected_protocol inspects ALL Sec-WebSocket-Protocol headers
    var offered = List[String]()
    offered.append(String("chat.v1"))
    offered.append(String("echo"))

    # 2a. Single matching header accepted
    var h_ok = HeaderMap()
    h_ok.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "chat.v1")
    var r_ok = Response(status=StatusCode.OK, headers=h_ok^, body=Body.empty())
    assert_equal(_validate_selected_protocol(r_ok, offered).value(), "chat.v1")

    # 2b. Duplicate identical Sec-WebSocket-Protocol headers rejected
    var h_dup_same = HeaderMap()
    h_dup_same.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "chat.v1")
    h_dup_same.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "chat.v1")
    var r_dup_same = Response(
        status=StatusCode.OK, headers=h_dup_same^, body=Body.empty()
    )
    var dup_same_rejected = False
    try:
        _ = _validate_selected_protocol(r_dup_same, offered)
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        dup_same_rejected = True
    assert_true(dup_same_rejected)

    # 2c. Duplicate conflicting Sec-WebSocket-Protocol headers rejected
    var h_dup_diff = HeaderMap()
    h_dup_diff.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "chat.v1")
    h_dup_diff.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "echo")
    var r_dup_diff = Response(
        status=StatusCode.OK, headers=h_dup_diff^, body=Body.empty()
    )
    var dup_diff_rejected = False
    try:
        _ = _validate_selected_protocol(r_dup_diff, offered)
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        dup_diff_rejected = True
    assert_true(dup_diff_rejected)

    # 2d. Comma-joined multiple values in single header rejected
    var h_comma = HeaderMap()
    h_comma.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "chat.v1, echo")
    var r_comma = Response(
        status=StatusCode.OK, headers=h_comma^, body=Body.empty()
    )
    var comma_rejected = False
    try:
        _ = _validate_selected_protocol(r_comma, offered)
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        comma_rejected = True
    assert_true(comma_rejected)

    # 2e. Empty Sec-WebSocket-Protocol header rejected
    var h_empty = HeaderMap()
    h_empty.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "   ")
    var r_empty = Response(
        status=StatusCode.OK, headers=h_empty^, body=Body.empty()
    )
    var empty_rejected = False
    try:
        _ = _validate_selected_protocol(r_empty, offered)
    except err:
        assert_equal(err.code, WsErrorCode.HANDSHAKE_FAILED)
        empty_rejected = True
    assert_true(empty_rejected)


def test_ws_message_as_text_slice_and_close_stack_encoding() raises:
    # 1. Zero-copy WsMessage.as_text_slice() matches as_text() & borrows payload
    var empty_msg = WsMessage.text_static("")
    assert_equal(empty_msg.as_text_slice(), "")
    assert_equal(empty_msg.as_text_slice().byte_length(), 0)

    var ascii_msg = WsMessage.text(String("hello websocket slice"))
    var ascii_slice = ascii_msg.as_text_slice()
    assert_equal(ascii_slice, "hello websocket slice")
    assert_equal(String(ascii_slice), ascii_msg.as_text())
    assert_equal(
        Int(ascii_slice.unsafe_ptr()),
        Int(ascii_msg.as_bytes().unsafe_ptr()),
    )

    var utf8_msg = WsMessage.text(String("café 🚀 日本語"))
    var utf8_slice = utf8_msg.as_text_slice()
    assert_equal(utf8_slice, "café 🚀 日本語")
    assert_equal(String(utf8_slice), utf8_msg.as_text())
    assert_equal(
        Int(utf8_slice.unsafe_ptr()),
        Int(utf8_msg.as_bytes().unsafe_ptr()),
    )

    # 2. KIND_CLOSE stack encoding round-trip (empty, code-only, reason, 123B max, >123B rejected)
    var codec = WsFrameCodec(config=WsConfig(), is_server=False)
    var wire = BytesMut(capacity=256)

    WsFrameCodec.encode_message(
        wire, WsMessage.close(WsCloseCode.NO_STATUS_RECEIVED, String()), None
    )
    codec.feed(wire.as_span())
    var cl_empty = codec.next_message().value().copy()
    assert_true(cl_empty.is_close())
    assert_equal(cl_empty.close_code, WsCloseCode.NO_STATUS_RECEIVED)
    assert_equal(cl_empty.close_reason, "")

    wire.clear()
    WsFrameCodec.encode_message(
        wire, WsMessage.close(WsCloseCode.NORMAL, String()), None
    )
    codec.feed(wire.as_span())
    var cl_code_only = codec.next_message().value().copy()
    assert_true(cl_code_only.is_close())
    assert_equal(cl_code_only.close_code, WsCloseCode.NORMAL)
    assert_equal(cl_code_only.close_reason, "")

    var max_reason = String()
    for _ in range(123):
        max_reason += "r"
    wire.clear()
    WsFrameCodec.encode_message(
        wire, WsMessage.close(WsCloseCode.GOING_AWAY, max_reason), None
    )
    codec.feed(wire.as_span())
    var cl_max = codec.next_message().value().copy()
    assert_true(cl_max.is_close())
    assert_equal(cl_max.close_code, WsCloseCode.GOING_AWAY)
    assert_equal(cl_max.close_reason, max_reason)

    var too_long_reason = max_reason + "x"
    var too_long_err = False
    try:
        wire.clear()
        WsFrameCodec.encode_message(
            wire, WsMessage.close(WsCloseCode.NORMAL, too_long_reason), None
        )
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        too_long_err = True
    assert_true(too_long_err)


def test_base64_encode_into_zero_alloc_spi() raises:
    assert_equal(base64_encoded_len(0), 0)
    assert_equal(base64_encoded_len(1), 4)
    assert_equal(base64_encoded_len(2), 4)
    assert_equal(base64_encoded_len(3), 4)
    assert_equal(base64_encoded_len(16), 24)
    assert_equal(base64_encoded_len(20), 28)

    # RFC 4648 §10 test vectors via MutSpan & BytesMut overloads
    var vectors: List[Tuple[String, String]] = [
        (String(""), String("")),
        (String("f"), String("Zg==")),
        (String("fo"), String("Zm8=")),
        (String("foo"), String("Zm9v")),
        (String("foob"), String("Zm9vYg==")),
        (String("fooba"), String("Zm9vYmE=")),
        (String("foobar"), String("Zm9vYmFy")),
        (String("the sample nonce"), String("dGhlIHNhbXBsZSBub25jZQ==")),
    ]
    var stack_buf = Array[UInt8, 64](fill=UInt8(0))
    var bmut = BytesMut(capacity=64)
    for i in range(len(vectors)):
        var src = vectors[i][0]
        var expected = vectors[i][1]
        var n_span = base64_encode_into(src.as_bytes(), Span(stack_buf))
        assert_equal(n_span, expected.byte_length())
        var got_span = StringSpan(
            unsafe_from_utf8=Span(stack_buf).unsafe_subspan(
                offset=0, length=n_span
            )
        )
        assert_equal(got_span, expected)
        assert_equal(base64_encode(src.as_bytes()), expected)

        bmut.clear()
        var n_bmut = base64_encode_into(src.as_bytes(), bmut)
        assert_equal(n_bmut, expected.byte_length())
        assert_equal(
            StringSpan(unsafe_from_utf8=bmut.as_span()),
            expected,
        )

    # Large input (> 256 encoded bytes) exercises heap path of base64_encode + BytesMut/Span parity
    var large = List[UInt8](capacity=300)
    for i in range(300):
        large.append(UInt8((i * 37 + 11) & 0xFF))
    var large_expected = base64_encode(Span(large))
    assert_equal(large_expected.byte_length(), base64_encoded_len(300))
    var large_out = List[UInt8](unsafe_uninit_length=base64_encoded_len(300))
    var n_large = base64_encode_into(Span(large), Span(large_out))
    assert_equal(n_large, 400)
    assert_equal(
        StringSpan(unsafe_from_utf8=Span(large_out)),
        large_expected,
    )
    var dec_large = base64_decode(Span(large_out))
    assert_equal(len(dec_large), len(large))
    for i in range(len(large)):
        assert_equal(dec_large[i], large[i])

    # Destination span too small raises WsError(INVALID_CONFIG)
    var tiny = Array[UInt8, 3](fill=UInt8(0))
    var small_err = False
    try:
        _ = base64_encode_into("f".as_bytes(), Span(tiny))
    except err:
        assert_equal(err.code, WsErrorCode.INVALID_CONFIG)
        small_err = True
    assert_true(small_err)


def test_per_addr_connect_timeout_budget_math() raises:
    assert_false(Bool(_per_addr_connect_timeout(None, 3)))
    assert_equal(
        _per_addr_connect_timeout(Optional(Duration.ms(300)), 1)
        .value()
        .as_ns(),
        Duration.ms(300).as_ns(),
    )
    assert_equal(
        _per_addr_connect_timeout(Optional(Duration.ms(300)), 2)
        .value()
        .as_ns(),
        Duration.ms(150).as_ns(),
    )
    assert_equal(
        _per_addr_connect_timeout(Optional(Duration.ms(300)), 3)
        .value()
        .as_ns(),
        Duration.ms(100).as_ns(),
    )
    # Tiny remaining ns clamps to 1ns (never 0) without exceeding remaining
    assert_equal(
        _per_addr_connect_timeout(Optional(Duration.ns(2)), 5).value().as_ns(),
        UInt64(1),
    )
    # Sequential budget split across 3 addresses consumes exactly total budget
    var total_ns = Duration.ms(300).as_ns()
    var rem_ns = total_ns
    var spent_ns = UInt64(0)
    for i in range(3):
        var slice_dur = _per_addr_connect_timeout(
            Optional(Duration.ns(rem_ns)), 3 - i
        ).value()
        assert_equal(slice_dur.as_ns(), Duration.ms(100).as_ns())
        spent_ns += slice_dur.as_ns()
        rem_ns -= slice_dur.as_ns()
    assert_equal(spent_ns, total_ns)


def test_append_common_ws_headers_protocols_presized() raises:
    # 0 protocols: no Sec-WebSocket-Protocol header
    var h0 = HeaderMap()
    var cfg0 = WsClientConfig()
    _append_common_ws_headers(h0, cfg0)
    if case .some(v0) = h0.get_span(HeaderId.SEC_WEBSOCKET_VERSION):
        assert_equal(String(unsafe_from_utf8=v0), "13")
    else:
        assert_true(False, "expected Sec-WebSocket-Version")
    assert_false(Bool(h0.get_span(HeaderId.SEC_WEBSOCKET_PROTOCOL)))

    # 1 protocol: exact single token without comma
    var h1 = HeaderMap()
    var cfg1 = WsClientConfig()
    cfg1.protocols.append("chat")
    _append_common_ws_headers(h1, cfg1)
    if case .some(p1) = h1.get_span(HeaderId.SEC_WEBSOCKET_PROTOCOL):
        assert_equal(String(unsafe_from_utf8=p1), "chat")
    else:
        assert_true(False, "expected Sec-WebSocket-Protocol for 1 protocol")

    # Multiple protocols: exact pre-sized ", "-joined header
    var h3 = HeaderMap()
    var cfg3 = WsClientConfig()
    cfg3.protocols.append("graphql-transport-ws")
    cfg3.protocols.append("chat.v2")
    cfg3.protocols.append("superchat")
    cfg3.protocols.append("json.v1")
    _append_common_ws_headers(h3, cfg3)
    if case .some(p3) = h3.get_span(HeaderId.SEC_WEBSOCKET_PROTOCOL):
        assert_equal(
            String(unsafe_from_utf8=p3),
            "graphql-transport-ws, chat.v2, superchat, json.v1",
        )
    else:
        assert_true(
            False, "expected Sec-WebSocket-Protocol for multiple protocols"
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
