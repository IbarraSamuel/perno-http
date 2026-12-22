"""SIMD HTTP/1.1, HPACK (RFC 7541), and HTTP/2 (RFC 9113) parser microbenchmarks.

Measures GB/s and ops/s across `H1Parser`, SIMD scanners, `HpackEncoder` /
`HpackDecoder`, Huffman decoding, `H2FrameHeader.decode`, and `H2Codec.step`,
recycling `BytesMut` and `HeaderMap` with zero steady-state allocations.
"""

from std.benchmark import keep
from std.collections import Array, Span
from std.time import perf_counter_ns

from perno.bytes import Bytes, BytesMut
from perno_http import HeaderId, HeaderMap, Method, Request, Uri
from perno_http.spi import (
    H2_CLIENT_PREFACE,
    H1Parser,
    H2Codec,
    H2Config,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2Role,
    H2Setting,
    H2SettingId,
    H2StepEvent,
    HpackDecoder,
    HpackEncoder,
    HpackPseudoHeaders,
    encode_frame_header,
    encode_settings_frame,
    find_crlf_crlf,
    hpack_huffman_decode,
    hpack_huffman_encode,
    scan_header_name_end,
)


comptime SHORT_GET_REQ: StaticString = (
    "GET /hello/world?id=42 HTTP/1.1\r\n"
    "Host: api.example.com\r\n"
    "User-Agent: perno-bench/1.0\r\n"
    "Accept: application/json\r\n"
    "\r\n"
)

# Standard 10-header HTTP/1.1 request payload (matching httparse / picohttpparser)
comptime FULL_GET_REQ: StaticString = (
    "GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg"
    " HTTP/1.1\r\nHost: www.kittyhell.com\r\nUser-Agent: Mozilla/5.0"
    " (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401"
    " Firefox/3.6.3 Pathtraq/0.9\r\nAccept:"
    " text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language:"
    " ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding:"
    " gzip,deflate\r\nAccept-Charset:"
    " Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection:"
    " keep-alive\r\nCookie: wp_test_cookie=WP+Cookie+check;"
    " session_id=0123456789abcdef0123456789abcdef\r\n\r\n"
)


def _print_result(
    label: StaticString,
    payload_bytes: Int,
    iters: Int,
    elapsed_ns: UInt64,
):
    var total_bytes = Float64(payload_bytes) * Float64(iters)
    var secs = Float64(elapsed_ns) / 1e9
    var gbps = total_bytes / (secs * 1e9)
    var mrps = (Float64(iters) / secs) / 1e6
    var ns_per_op = Float64(elapsed_ns) / Float64(iters)
    print(
        "PARSER_BENCH ",
        label,
        " bytes=",
        payload_bytes,
        " iters=",
        iters,
        " elapsed_s=",
        secs,
        " ns_per_req=",
        ns_per_op,
        " m_reqs_s=",
        mrps,
        " gbps=",
        gbps,
    )


def _bench_h1_parse(
    label: StaticString, payload: StaticString, warmup: Int, iters: Int
) raises:
    var raw = payload.as_bytes()
    var plen = len(raw)
    var buf = BytesMut(capacity=plen + 64)
    var parser = H1Parser()
    var hdrs = HeaderMap()

    for _ in range(warmup):
        buf.clear()
        buf.extend(raw)
        hdrs.clear()
        parser.reset_for_request()
        var h = parser.parse_head(buf, hdrs)
        keep(h)

    var t0 = UInt64(perf_counter_ns())
    for _ in range(iters):
        buf.clear()
        buf.extend(raw)
        hdrs.clear()
        parser.reset_for_request()
        var h = parser.parse_head(buf, hdrs)
        keep(h)
    var t1 = UInt64(perf_counter_ns())
    _print_result(label, plen, iters, t1 - t0)


def _bench_h1_pipelined_16(warmup: Int, iters: Int) raises:
    var raw = SHORT_GET_REQ.as_bytes()
    var plen = len(raw)
    var batch_bytes = plen * 16
    var buf = BytesMut(capacity=batch_bytes + 128)
    var parser = H1Parser()
    var hdrs = HeaderMap()

    for _ in range(warmup):
        buf.clear()
        for _ in range(16):
            buf.extend(raw)
        for _ in range(16):
            hdrs.clear()
            parser.reset_for_request()
            var h = parser.parse_head(buf, hdrs)
            keep(h)

    var t0 = UInt64(perf_counter_ns())
    for _ in range(iters):
        buf.clear()
        for _ in range(16):
            buf.extend(raw)
        for _ in range(16):
            hdrs.clear()
            parser.reset_for_request()
            var h = parser.parse_head(buf, hdrs)
            keep(h)
    var t1 = UInt64(perf_counter_ns())
    _print_result("perno_h1_pipelined_16x", batch_bytes, iters, t1 - t0)


def _bench_simd_scan(warmup: Int, iters: Int):
    var raw = FULL_GET_REQ.as_bytes()
    var plen = len(raw)
    var hdr_line = "Content-Type: application/json".as_bytes()

    for _ in range(warmup):
        keep(find_crlf_crlf(raw))
        keep(scan_header_name_end(hdr_line))

    var t0 = UInt64(perf_counter_ns())
    for _ in range(iters):
        keep(find_crlf_crlf(raw))
    var t1 = UInt64(perf_counter_ns())
    _print_result("perno_simd_find_crlf_crlf", plen, iters, t1 - t0)


def _bench_hpack_encode_decode(warmup: Int, iters: Int) raises:
    var uri = Uri.parse(
        Bytes.from_static("https://api.example.com/v1/items?page=2&limit=50")
    )
    var req = Request(method=Method.GET, uri=uri^)
    req.headers.append_validated(
        HeaderId.USER_AGENT, Bytes(), Bytes.from_static("perno-bench/1.0")
    )
    req.headers.append_validated(
        HeaderId.ACCEPT, Bytes(), Bytes.from_static("application/json")
    )
    req.headers.append_validated(
        HeaderId.ACCEPT_ENCODING,
        Bytes(),
        Bytes.from_static("zstd, br, gzip"),
    )

    var enc = HpackEncoder(
        max_table_size=4096, use_huffman=True, use_dynamic_table=True
    )
    var dec = HpackDecoder(max_table_size=4096, max_header_list_size=65536)
    var block = BytesMut(capacity=512)
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()

    # Warm dynamic table with steady-state indexed headers
    for _ in range(warmup):
        block.clear()
        enc.encode_request(req, True, block)
        hdrs.clear()
        dec.decode_into(block.as_span(), pseudo, hdrs, validate_h2_rules=True)
        keep(len(hdrs))

    var encoded_len = len(block)
    var t0 = UInt64(perf_counter_ns())
    for _ in range(iters):
        block.clear()
        enc.encode_request(req, True, block)
        keep(len(block))
    var t1 = UInt64(perf_counter_ns())
    _print_result("perno_hpack_encode_req", encoded_len, iters, t1 - t0)

    var fixed_block = Bytes.copy_from(block.as_span())
    var fsp = fixed_block.as_span()
    var t2 = UInt64(perf_counter_ns())
    for _ in range(iters):
        hdrs.clear()
        dec.decode_into(fsp, pseudo, hdrs, validate_h2_rules=True)
        keep(len(hdrs))
    var t3 = UInt64(perf_counter_ns())
    _print_result("perno_hpack_decode_indexed", len(fsp), iters, t3 - t2)


def _bench_hpack_huffman_decode(warmup: Int, iters: Int) raises:
    var sample = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
        " Chrome/130.0.0.0 Safari/537.36"
    ).as_bytes()
    var encoded = BytesMut(capacity=256)
    hpack_huffman_encode(sample, encoded)
    var enc_bytes = encoded^.freeze()
    var esp = enc_bytes.as_span()
    var out = BytesMut(capacity=256)

    for _ in range(warmup):
        out.clear()
        hpack_huffman_decode(esp, out)
        keep(len(out))

    var t0 = UInt64(perf_counter_ns())
    for _ in range(iters):
        out.clear()
        hpack_huffman_decode(esp, out)
        keep(len(out))
    var t1 = UInt64(perf_counter_ns())
    _print_result("perno_hpack_huffman_decode", len(sample), iters, t1 - t0)


def _bench_h2_frame_header_and_codec(warmup: Int, iters: Int) raises:
    # 1. Raw 9-byte H2FrameHeader.decode throughput
    var raw_hdr = BytesMut(capacity=16)
    encode_frame_header(
        raw_hdr,
        16384,
        H2FrameType.DATA.code,
        H2Flags.END_STREAM,
        UInt32(1),
    )
    var hdr_bytes = raw_hdr^.freeze()
    var hsp = hdr_bytes.as_span()

    for _ in range(warmup):
        var h = H2FrameHeader.decode(hsp)
        keep(h.length)

    var t0 = UInt64(perf_counter_ns())
    for _ in range(iters * 4):
        var h = H2FrameHeader.decode(hsp)
        keep(h.length)
    var t1 = UInt64(perf_counter_ns())
    _print_result("perno_h2_frame_header_decode", 9, iters * 4, t1 - t0)

    # 2. H2Codec.step() full HEADERS frame + HPACK decode on open server codec
    var cfg = H2Config()
    cfg.max_concurrent_streams = 128
    var srv = H2Codec(role=H2Role.SERVER, config=cfg)
    var init_buf = BytesMut(capacity=128)
    init_buf.extend(H2_CLIENT_PREFACE)
    var empty_settings: Array[H2Setting, 1] = [
        H2Setting(H2SettingId.ENABLE_PUSH, UInt32(0))
    ]
    encode_settings_frame(init_buf, Span(empty_settings))
    var pseudo = HpackPseudoHeaders()
    var hdrs = HeaderMap()
    var ev = H2StepEvent()
    var ctrl = BytesMut(capacity=256)
    _ = srv.step(init_buf, 1000, pseudo, hdrs, ev, ctrl)

    var enc = HpackEncoder(
        max_table_size=4096, use_huffman=True, use_dynamic_table=False
    )
    var req = Request(
        method=Method.GET,
        uri=Uri.parse(Bytes.from_static("https://api.example.com/hello")),
    )
    req.headers.append_validated(
        HeaderId.ACCEPT, Bytes(), Bytes.from_static("application/json")
    )
    var hblock = BytesMut(capacity=128)
    enc.encode_request(req, True, hblock)
    var hblock_bytes = hblock^.freeze()
    var frame_len = 9 + len(hblock_bytes)
    var frame_buf = BytesMut(capacity=frame_len + 32)
    var sid: UInt32 = 1

    for _ in range(warmup):
        frame_buf.clear()
        encode_frame_header(
            frame_buf,
            len(hblock_bytes),
            H2FrameType.HEADERS.code,
            H2Flags.END_HEADERS | H2Flags.END_STREAM,
            sid,
        )
        frame_buf.extend(hblock_bytes.as_span())
        hdrs.clear()
        ctrl.clear()
        _ = srv.step(frame_buf, 1000, pseudo, hdrs, ev, ctrl)
        srv.mark_local_end_stream(sid)
        sid += 2
        keep(len(hdrs))

    var step_iters = iters // 2
    var t2 = UInt64(perf_counter_ns())
    for _ in range(step_iters):
        frame_buf.clear()
        encode_frame_header(
            frame_buf,
            len(hblock_bytes),
            H2FrameType.HEADERS.code,
            H2Flags.END_HEADERS | H2Flags.END_STREAM,
            sid,
        )
        frame_buf.extend(hblock_bytes.as_span())
        hdrs.clear()
        ctrl.clear()
        _ = srv.step(frame_buf, 1000, pseudo, hdrs, ev, ctrl)
        srv.mark_local_end_stream(sid)
        sid += 2
        keep(len(hdrs))
    var t3 = UInt64(perf_counter_ns())
    _print_result("perno_h2_codec_headers_step", frame_len, step_iters, t3 - t2)


def main() raises:
    _bench_h1_parse("perno_h1_short_get", SHORT_GET_REQ, 10_000, 1_000_000)
    _bench_h1_parse("perno_h1_full_10hdr_get", FULL_GET_REQ, 10_000, 500_000)
    _bench_h1_pipelined_16(2_000, 100_000)
    _bench_simd_scan(10_000, 2_000_000)
    _bench_hpack_encode_decode(5_000, 500_000)
    _bench_hpack_huffman_decode(5_000, 1_000_000)
    _bench_h2_frame_header_and_codec(2_000, 500_000)
