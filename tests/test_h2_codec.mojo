"""M2 unit tests for `h2_frame` & `h2_codec` (RFC 9113, flow control, CONNECT, 2-phase GOAWAY, CVE-2024-27316 & CVE-2023-44487)."""

from std.collections import Array, List, Span
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno.bytes import Bytes, BytesMut
from perno_http.body import Body
from perno_http.error import H2ErrorCode, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.spi.h2_codec import (
    H2Codec,
    H2Config,
    H2Role,
    H2StepEvent,
    H2StepEventKind,
    H2StreamState,
)
from perno_http.spi.h2_frame import (
    H2_DEFAULT_MAX_FRAME_SIZE,
    H2_FRAME_HEADER_LEN,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2Setting,
    H2SettingId,
    encode_data_frame_header,
    encode_frame_header,
    encode_goaway,
    encode_headers_and_continuations,
    encode_ping,
    encode_rst_stream,
    encode_settings_ack,
    encode_settings_frame,
    encode_window_update,
    parse_data_payload,
    parse_goaway_payload,
    parse_headers_payload,
    parse_ping_payload,
    parse_rst_stream_payload,
    parse_settings_frame,
    parse_window_update_payload,
    validate_priority_frame,
)
from perno_http.spi.hpack import HpackEncoder, HpackPseudoHeaders
from perno_http.spi.simd_scan import H2_CLIENT_PREFACE
from perno_http.status import StatusCode


def _setup_open_server_codec(
    cfg: H2Config = H2Config(),
) raises -> H2Codec:
    var srv = H2Codec(role=H2Role.SERVER, config=cfg)
    var buf = BytesMut(capacity=256)
    buf.extend(H2_CLIENT_PREFACE)
    var empty_settings: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_PUSH, UInt32(0))
    ]
    encode_settings_frame(buf, Span(empty_settings))
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()
    var ctrl = BytesMut()
    assert_true(srv.step(buf, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_RECEIVED)
    return srv^


def test_h2_frame_header_and_payload_codecs() raises:
    # Frame header roundtrip with reserved bit masked
    var bm = BytesMut(capacity=32)
    bm.put_u32_be(UInt32(0x000012 << 8) | UInt32(0x01))  # len=18, type=HEADERS
    bm.push(H2Flags.END_HEADERS | H2Flags.END_STREAM)
    bm.put_u32_be(UInt32(0x8000_0005))  # reserved bit set + stream 5
    var hdr = H2FrameHeader.decode(bm.as_span())
    assert_equal(hdr.length, UInt32(18))
    assert_equal(hdr.frame_type, H2FrameType.HEADERS.code)
    assert_equal(hdr.flags, H2Flags.END_HEADERS | H2Flags.END_STREAM)
    assert_equal(hdr.stream_id, UInt32(5))

    # PADDED DATA frame
    var padded = BytesMut(capacity=16)
    padded.push(UInt8(3))
    padded.extend("hello")
    padded.extend(Span[UInt8, _](Bytes.from_static("xyz").as_span()))
    var unpadded = parse_data_payload(
        H2Flags.PADDED, UInt32(1), padded^.freeze()
    )
    assert_equal(unpadded, Bytes.from_static("hello"))

    # Bad DATA padding (pad_len >= payload_len) -> PROTOCOL_ERROR
    var bad_pad = BytesMut(capacity=4)
    bad_pad.push(UInt8(4))
    bad_pad.extend("abc")
    var got_err = False
    try:
        _ = parse_data_payload(H2Flags.PADDED, UInt32(1), bad_pad^.freeze())
    except err:
        got_err = err.to_h2_error() == H2ErrorCode.PROTOCOL_ERROR
    assert_true(got_err)

    # PADDED + PRIORITY HEADERS frame
    var ph = BytesMut(capacity=16)
    ph.push(UInt8(2))  # pad_len=2
    ph.put_u32_be(UInt32(0))  # stream dep
    ph.push(UInt8(15))  # weight
    ph.extend("hdr")
    ph.extend("pp")
    var frag = parse_headers_payload(
        H2Flags.PADDED | H2Flags.PRIORITY, UInt32(1), ph^.freeze()
    )
    assert_equal(frag, Bytes.from_static("hdr"))

    # SETTINGS validation
    var s_bm = BytesMut()
    var bad_push: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_PUSH, UInt32(2))
    ]
    encode_settings_frame(s_bm, Span(bad_push))
    var s_list = List[H2Setting]()
    got_err = False
    try:
        _ = parse_settings_frame(
            H2Flags.NONE,
            UInt32(0),
            s_bm.as_span().unsafe_subspan(
                offset=H2_FRAME_HEADER_LEN,
                length=len(s_bm) - H2_FRAME_HEADER_LEN,
            ),
            s_list,
        )
    except err:
        got_err = err.to_h2_error() == H2ErrorCode.PROTOCOL_ERROR
    assert_true(got_err)

    # WINDOW_UPDATE increment 0 -> PROTOCOL_ERROR
    var wu = BytesMut()
    encode_window_update(wu, UInt32(0), UInt32(0))
    got_err = False
    try:
        _ = parse_window_update_payload(
            UInt32(0),
            wu.as_span().unsafe_subspan(offset=H2_FRAME_HEADER_LEN, length=4),
        )
    except err:
        got_err = err.to_h2_error() == H2ErrorCode.PROTOCOL_ERROR
    assert_true(got_err)

    # Multi-frame HEADERS + CONTINUATION encoding
    var big = BytesMut(capacity=40000)
    for _ in range(40000):
        big.push(UInt8(0x61))
    var out_f = BytesMut()
    encode_headers_and_continuations(
        out_f, UInt32(1), big.as_span(), end_stream=True, max_frame_size=16384
    )
    var h0 = H2FrameHeader.decode(out_f.as_span())
    assert_equal(h0.frame_type, H2FrameType.HEADERS.code)
    assert_equal(h0.length, UInt32(16384))
    assert_equal(h0.flags, H2Flags.END_STREAM)
    var h1 = H2FrameHeader.decode(
        out_f.as_span().unsafe_subspan(
            offset=H2_FRAME_HEADER_LEN + 16384, length=H2_FRAME_HEADER_LEN
        )
    )
    assert_equal(h1.frame_type, H2FrameType.CONTINUATION.code)
    assert_equal(h1.length, UInt32(16384))
    assert_equal(h1.flags, H2Flags.NONE)
    var h2 = H2FrameHeader.decode(
        out_f.as_span().unsafe_subspan(
            offset=2 * (H2_FRAME_HEADER_LEN + 16384), length=H2_FRAME_HEADER_LEN
        )
    )
    assert_equal(h2.frame_type, H2FrameType.CONTINUATION.code)
    assert_equal(h2.length, UInt32(40000 - 32768))
    assert_equal(h2.flags, H2Flags.END_HEADERS)


def test_h2_client_server_roundtrip_flow_control_and_trailers() raises:
    var cli = H2Codec(role=H2Role.CLIENT)
    var srv = H2Codec(role=H2Role.SERVER)

    var c2s = BytesMut(capacity=2048)
    var s2c = BytesMut(capacity=2048)

    cli.encode_local_initial_settings(c2s, include_client_preface=True)
    srv.encode_local_initial_settings(s2c, include_client_preface=False)

    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()

    # Server processes preface + client initial SETTINGS
    assert_true(srv.step(c2s, 1000, pseudo, hdrs, ev, s2c))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_RECEIVED)

    # Client processes server initial SETTINGS + SETTINGS ACK
    assert_true(cli.step(s2c, 1000, pseudo, hdrs, ev, c2s))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_RECEIVED)
    assert_true(cli.step(s2c, 1000, pseudo, hdrs, ev, c2s))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_ACK)

    # Client opens stream 1 (POST with 40000-byte body triggering auto WINDOW_UPDATE)
    var sid = cli.open_client_stream(end_stream=False)
    assert_equal(sid, UInt32(1))
    var req = (
        Request.builder()
        .method(Method.POST)
        .uri("https://example.com/upload")
        .header(HeaderId.CONTENT_TYPE, "application/octet-stream")
        .header(HeaderId.CONTENT_LENGTH, "40000")
        .build()
    )
    var hblk = BytesMut()
    cli.hpack_encoder.encode_request(
        req, is_https=True, dst=hblk, auto_content_length=False
    )
    encode_headers_and_continuations(c2s, sid, hblk.as_span(), end_stream=False)

    # Send 3 frames of DATA (16384 + 16384 + 7232 = 40000)
    var body_chunk1 = BytesMut(capacity=16384)
    for _ in range(16384):
        body_chunk1.push(UInt8(0x41))
    assert_true(cli.consume_send_window(sid, 16384))
    encode_data_frame_header(c2s, sid, 16384, end_stream=False)
    c2s.extend(body_chunk1.as_span())

    assert_true(cli.consume_send_window(sid, 16384))
    encode_data_frame_header(c2s, sid, 16384, end_stream=False)
    c2s.extend(body_chunk1.as_span())

    var body_chunk3 = BytesMut(capacity=7232)
    for _ in range(7232):
        body_chunk3.push(UInt8(0x42))
    assert_true(cli.consume_send_window(sid, 7232))
    encode_data_frame_header(c2s, sid, 7232, end_stream=True)
    c2s.extend(body_chunk3.as_span())
    cli.mark_local_end_stream(sid)

    # Server processes client's SETTINGS_ACK + HEADERS + 3 DATA frames
    assert_true(srv.step(c2s, 2000, pseudo, hdrs, ev, s2c))
    assert_equal(ev.kind, H2StepEventKind.SETTINGS_ACK)
    assert_true(srv.step(c2s, 2000, pseudo, hdrs, ev, s2c))
    assert_equal(ev.kind, H2StepEventKind.HEADERS)
    assert_equal(pseudo.method.value(), Bytes.from_static("POST"))

    var total_rx = 0
    for _ in range(3):
        assert_true(srv.step(c2s, 2000, pseudo, hdrs, ev, s2c))
        assert_equal(ev.kind, H2StepEventKind.DATA)
        total_rx += len(ev.data)
    assert_equal(total_rx, 40000)
    assert_true(ev.end_stream)
    assert_equal(srv.get_stream_state(sid), H2StreamState.HALF_CLOSED_REMOTE)

    # Auto WINDOW_UPDATEs (32768 >= 65535//2) were emitted into s2c!
    assert_true(len(s2c) > 0)
    while srv.step(c2s, 2000, pseudo, hdrs, ev, s2c):
        pass

    # Server sends 100 Continue -> 200 OK -> DATA("ok") -> Trailers(END_STREAM)
    var r100 = Response.with_status(StatusCode.CONTINUE)
    hblk.clear()
    srv.hpack_encoder.encode_response(r100, hblk, auto_content_length=False)
    encode_headers_and_continuations(s2c, sid, hblk.as_span(), end_stream=False)

    var r200 = Response.ok(Body.from_static("ok"))
    hblk.clear()
    srv.hpack_encoder.encode_response(r200, hblk, auto_content_length=True)
    encode_headers_and_continuations(s2c, sid, hblk.as_span(), end_stream=False)
    encode_data_frame_header(s2c, sid, 2, end_stream=False)
    s2c.extend("ok")

    var tr = HeaderMap()
    tr.append("x-digest", "sha256")
    hblk.clear()
    srv.hpack_encoder.encode_headers_map(tr, hblk)
    encode_headers_and_continuations(s2c, sid, hblk.as_span(), end_stream=True)
    srv.mark_local_end_stream(sid)
    assert_equal(srv.active_stream_count(), 0)

    # Client drains WINDOW_UPDATEs, 100 Continue, 200 OK, DATA, Trailers
    var saw_100 = False
    var saw_200 = False
    var saw_data = False
    var saw_trailers = False
    while cli.step(s2c, 3000, pseudo, hdrs, ev, c2s):
        if ev.kind == H2StepEventKind.HEADERS:
            if ev.is_informational:
                saw_100 = True
                assert_equal(pseudo.status.value(), Bytes.from_static("100"))
            elif ev.is_trailers:
                saw_trailers = True
                assert_true(ev.end_stream)
                assert_equal(
                    hdrs.get("x-digest").value(), Bytes.from_static("sha256")
                )
            else:
                saw_200 = True
                assert_equal(pseudo.status.value(), Bytes.from_static("200"))
        elif ev.kind == H2StepEventKind.DATA:
            saw_data = True
            assert_equal(ev.data, Bytes.from_static("ok"))
    assert_true(saw_100 and saw_200 and saw_data and saw_trailers)
    assert_equal(cli.active_stream_count(), 0)


def test_h2_pseudo_headers_connection_headers_cl_mismatch_and_connect() raises:
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()
    var ctrl = BytesMut()

    # 1. Connection-specific header forbidden -> STREAM_ERROR(PROTOCOL_ERROR)
    var srv = _setup_open_server_codec()
    var enc = HpackEncoder(
        max_table_size=4096, use_huffman=False, use_dynamic_table=False
    )
    var hblk = BytesMut()
    enc.encode_pseudo_span(":method", StringSpan("GET").as_bytes(), hblk)
    enc.encode_pseudo_span(":scheme", StringSpan("https").as_bytes(), hblk)
    enc.encode_pseudo_span(":path", StringSpan("/").as_bytes(), hblk)
    enc.encode_field_static(
        "connection", StringSpan("keep-alive").as_bytes(), hblk
    )
    var wire = BytesMut()
    encode_headers_and_continuations(
        wire, UInt32(1), hblk.as_span(), end_stream=True
    )
    assert_true(srv.step(wire, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # 2. Content-Length mismatch -> RST_STREAM(PROTOCOL_ERROR)
    hblk.clear()
    wire.clear()
    ctrl.clear()
    enc.encode_pseudo_span(":method", StringSpan("POST").as_bytes(), hblk)
    enc.encode_pseudo_span(":scheme", StringSpan("https").as_bytes(), hblk)
    enc.encode_pseudo_span(":path", StringSpan("/").as_bytes(), hblk)
    enc.encode_field_static("content-length", StringSpan("10").as_bytes(), hblk)
    encode_headers_and_continuations(
        wire, UInt32(3), hblk.as_span(), end_stream=False
    )
    encode_data_frame_header(wire, UInt32(3), 3, end_stream=True)
    wire.extend("abc")
    assert_true(srv.step(wire, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.HEADERS)
    assert_true(srv.step(wire, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # 3. RFC 9113 §8.5 H2 CONNECT (valid without :scheme/:path; invalid with :scheme)
    hblk.clear()
    wire.clear()
    ctrl.clear()
    enc.encode_pseudo_span(":method", StringSpan("CONNECT").as_bytes(), hblk)
    enc.encode_pseudo_span(
        ":authority", StringSpan("tunnel.example:443").as_bytes(), hblk
    )
    encode_headers_and_continuations(
        wire, UInt32(5), hblk.as_span(), end_stream=False
    )
    assert_true(srv.step(wire, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.HEADERS)
    assert_true(ev.is_connect)
    assert_equal(
        pseudo.authority.value(), Bytes.from_static("tunnel.example:443")
    )

    hblk.clear()
    wire.clear()
    enc.encode_pseudo_span(":method", StringSpan("CONNECT").as_bytes(), hblk)
    enc.encode_pseudo_span(
        ":authority", StringSpan("tunnel.example:443").as_bytes(), hblk
    )
    enc.encode_pseudo_span(":scheme", StringSpan("https").as_bytes(), hblk)
    encode_headers_and_continuations(
        wire, UInt32(7), hblk.as_span(), end_stream=False
    )
    assert_true(srv.step(wire, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # 4. PUSH_PROMISE rejected (SETTINGS_ENABLE_PUSH=0) -> CONNECTION_ERROR(PROTOCOL_ERROR)
    var pp_wire = BytesMut()
    encode_frame_header(
        pp_wire,
        6,
        H2FrameType.PUSH_PROMISE.code,
        H2Flags.END_HEADERS,
        UInt32(5),
    )
    pp_wire.put_u32_be(UInt32(2))
    pp_wire.put_u16_be(UInt16(0x8286))
    assert_true(srv.step(pp_wire, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.CONNECTION_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)


def test_h2_two_phase_goaway_and_cve_defenses() raises:
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()
    var ctrl = BytesMut()

    # 1. Two-phase GOAWAY graceful shutdown
    var srv = _setup_open_server_codec()
    var enc = HpackEncoder(
        max_table_size=4096, use_huffman=False, use_dynamic_table=False
    )
    var hblk = BytesMut()
    enc.encode_pseudo_span(":method", StringSpan("GET").as_bytes(), hblk)
    enc.encode_pseudo_span(":scheme", StringSpan("https").as_bytes(), hblk)
    enc.encode_pseudo_span(":path", StringSpan("/").as_bytes(), hblk)

    srv.initiate_graceful_shutdown(1000, ctrl, ping_opaque=UInt64(0x11223344))
    assert_equal(srv.shutdown_phase, UInt8(1))
    var g1 = parse_goaway_payload(
        UInt32(0),
        Bytes.copy_from(
            ctrl.as_span().unsafe_subspan(
                offset=H2_FRAME_HEADER_LEN, length=17 - H2_FRAME_HEADER_LEN
            )
        ),
    )
    assert_equal(g1.last_stream_id, UInt32(0x7FFF_FFFF))
    assert_equal(g1.error_code, H2ErrorCode.NO_ERROR)
    ctrl.clear()

    # In-flight stream 1 arriving during Phase 1 is STILL accepted!
    var wire = BytesMut()
    encode_headers_and_continuations(
        wire, UInt32(1), hblk.as_span(), end_stream=True
    )
    assert_true(srv.step(wire, 2000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.HEADERS)

    # Peer ACKs shutdown PING -> triggers Phase 2 GOAWAY(last_stream_id=1)
    encode_ping(wire, UInt64(0x11223344), ack=True)
    assert_true(srv.step(wire, 3000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.PING_ACK)
    assert_equal(srv.shutdown_phase, UInt8(2))
    var g2 = parse_goaway_payload(
        UInt32(0),
        Bytes.copy_from(
            ctrl.as_span().unsafe_subspan(
                offset=H2_FRAME_HEADER_LEN,
                length=len(ctrl) - H2_FRAME_HEADER_LEN,
            )
        ),
    )
    assert_equal(g2.last_stream_id, UInt32(1))
    ctrl.clear()

    # Stream 3 arriving after Phase 2 is refused with RST_STREAM(REFUSED_STREAM)
    encode_headers_and_continuations(
        wire, UInt32(3), hblk.as_span(), end_stream=True
    )
    assert_true(srv.step(wire, 4000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.STREAM_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.REFUSED_STREAM)

    # 2. CVE-2024-27316: excessive CONTINUATION frames -> ENHANCE_YOUR_CALM + GOAWAY
    var cfg_cont = H2Config()
    cfg_cont.max_continuation_frames = 3
    var srv_c = _setup_open_server_codec(cfg_cont)
    var cwire = BytesMut()
    encode_frame_header(
        cwire, 2, H2FrameType.HEADERS.code, H2Flags.END_STREAM, UInt32(1)
    )
    cwire.put_u16_be(UInt16(0x8286))
    for _ in range(4):
        encode_frame_header(
            cwire, 1, H2FrameType.CONTINUATION.code, H2Flags.NONE, UInt32(1)
        )
        cwire.push(UInt8(0x84))
    ctrl.clear()
    var hit_calm = False
    while srv_c.step(cwire, 1000, pseudo, hdrs, ev, ctrl):
        if ev.kind == H2StepEventKind.CONNECTION_ERROR:
            assert_equal(ev.error_code, H2ErrorCode.ENHANCE_YOUR_CALM)
            hit_calm = True
            break
    assert_true(hit_calm)

    # 3. CVE-2023-44487: rapid RST_STREAM flood -> ENHANCE_YOUR_CALM + GOAWAY
    var cfg_rst = H2Config()
    cfg_rst.max_rst_streams_per_window = 5
    cfg_rst.flood_window_ns = 1_000_000_000
    var srv_r = _setup_open_server_codec(cfg_rst)
    var rwire = BytesMut()
    for i in range(6):
        var sid = UInt32(i * 2 + 1)
        encode_headers_and_continuations(
            rwire, sid, hblk.as_span(), end_stream=True
        )
        encode_rst_stream(rwire, sid, H2ErrorCode.CANCEL)
    ctrl.clear()
    hit_calm = False
    while srv_r.step(rwire, 1000, pseudo, hdrs, ev, ctrl):
        if ev.kind == H2StepEventKind.CONNECTION_ERROR:
            assert_equal(ev.error_code, H2ErrorCode.ENHANCE_YOUR_CALM)
            hit_calm = True
            break
    assert_true(hit_calm)

    # 4. PING & zero-len non-END_STREAM DATA floods -> ENHANCE_YOUR_CALM
    var cfg_flood = H2Config()
    cfg_flood.max_pings_per_window = 3
    cfg_flood.max_empty_data_frames_per_window = 3
    var srv_f = _setup_open_server_codec(cfg_flood)
    var fwire = BytesMut()
    for i in range(4):
        encode_ping(fwire, UInt64(i), ack=False)
    ctrl.clear()
    hit_calm = False
    while srv_f.step(fwire, 1000, pseudo, hdrs, ev, ctrl):
        if ev.kind == H2StepEventKind.CONNECTION_ERROR:
            assert_equal(ev.error_code, H2ErrorCode.ENHANCE_YOUR_CALM)
            hit_calm = True
            break
    assert_true(hit_calm)

    var srv_d = _setup_open_server_codec(cfg_flood)
    var dwire = BytesMut()
    encode_headers_and_continuations(
        dwire, UInt32(1), hblk.as_span(), end_stream=False
    )
    for _ in range(4):
        encode_data_frame_header(dwire, UInt32(1), 0, end_stream=False)
    ctrl.clear()
    hit_calm = False
    while srv_d.step(dwire, 1000, pseudo, hdrs, ev, ctrl):
        if ev.kind == H2StepEventKind.CONNECTION_ERROR:
            assert_equal(ev.error_code, H2ErrorCode.ENHANCE_YOUR_CALM)
            hit_calm = True
            break
    assert_true(hit_calm)


def test_h2_client_rejects_enable_push_1_and_server_rejects_idle_even_stream() raises:
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()
    var ctrl = BytesMut()

    # 1. RFC 9113 §6.5.2: Client MUST reject SETTINGS_ENABLE_PUSH=1 with PROTOCOL_ERROR
    var cli = H2Codec(role=H2Role.CLIENT)
    var cbuf = BytesMut()
    var bad_push: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_PUSH, UInt32(1))
    ]
    encode_settings_frame(cbuf, Span(bad_push))
    assert_true(cli.step(cbuf, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.CONNECTION_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    # 2. RFC 9113 §5.1: Server MUST reject WINDOW_UPDATE/RST_STREAM on idle even stream 2
    var srv_wu = _setup_open_server_codec()
    var wbuf = BytesMut()
    ctrl.clear()
    encode_window_update(wbuf, UInt32(2), UInt32(10))
    assert_true(srv_wu.step(wbuf, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.CONNECTION_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)

    var srv_rst = _setup_open_server_codec()
    var rbuf = BytesMut()
    ctrl.clear()
    encode_rst_stream(rbuf, UInt32(2), H2ErrorCode.CANCEL)
    assert_true(srv_rst.step(rbuf, 1000, pseudo, hdrs, ev, ctrl))
    assert_equal(ev.kind, H2StepEventKind.CONNECTION_ERROR)
    assert_equal(ev.error_code, H2ErrorCode.PROTOCOL_ERROR)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
