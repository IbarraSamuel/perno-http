"""M2 unit, exhaustive chunk-split, unaligned-tail, smuggling & alloc_spy==0 tests for `simd_scan` and `h1_codec`."""

from std.collections import Array, List, Span
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno.bytes import Bytes, BytesMut
from perno_http.body import (
    Body,
    BodyEvent,
    BodyStream,
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
)
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.spi.h1_codec import H1Encoder, H1Head, H1Limits, H1Parser
from perno_http.spi.simd_scan import (
    H2_CLIENT_PREFACE,
    SIMD_WIDTH,
    PrefaceMatch,
    ascii_eq_ignore_case_simd,
    ascii_tolower_inplace_simd,
    ascii_tolower_simd,
    find_byte,
    find_cr_or_lf,
    find_crlf,
    find_crlf_crlf,
    is_h2_preface_prefix,
    scan_header_name_end,
    validate_header_name_simd,
    validate_header_value_simd,
)
from perno_http.wire import is_http_tchar
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_http.version import Version
from tests.support.alloc_spy_guard import AllocSpy


def test_simd_unaligned_offsets_and_lengths_1_to_64() raises:
    assert_true(SIMD_WIDTH >= 16)

    # Backing buffer large enough for offset 0..31 + len 1..64 + guard bytes
    var backing = Array[UInt8, 128](fill=UInt8(ord("a")))
    var dst_backing = Array[UInt8, 128](fill=UInt8(0))

    for off in range(32):
        for length in range(1, 65):
            # Reset slice region to 'a'
            for k in range(length):
                backing[off + k] = UInt8(ord("a"))

            var sp = Span(backing).unsafe_subspan(offset=off, length=length)
            assert_equal(find_crlf(sp), -1)
            assert_equal(find_crlf_crlf(sp), -1)
            assert_true(validate_header_value_simd(sp))

            # scan_header_name_end with no ':'
            var s_no = scan_header_name_end(sp)
            assert_equal(s_no[0], -1)
            assert_true(s_no[1])

            # Test find_crlf at end when length >= 2
            if length >= 2:
                backing[off + length - 2] = UInt8(13)
                backing[off + length - 1] = UInt8(10)
                assert_equal(find_crlf(sp), length - 2)
                assert_false(validate_header_value_simd(sp))
                backing[off + length - 2] = UInt8(ord("a"))
                backing[off + length - 1] = UInt8(ord("a"))

            # Test find_crlf_crlf at end when length >= 4
            if length >= 4:
                backing[off + length - 4] = UInt8(13)
                backing[off + length - 3] = UInt8(10)
                backing[off + length - 2] = UInt8(13)
                backing[off + length - 1] = UInt8(10)
                assert_equal(find_crlf_crlf(sp), length - 4)
                backing[off + length - 4] = UInt8(ord("a"))
                backing[off + length - 3] = UInt8(ord("a"))
                backing[off + length - 2] = UInt8(ord("a"))
                backing[off + length - 1] = UInt8(ord("a"))

            # Test scan_header_name_end with ':' at last byte
            backing[off + length - 1] = UInt8(ord(":"))
            var s_colon = scan_header_name_end(sp)
            assert_equal(s_colon[0], length - 1)
            assert_equal(s_colon[1], length > 1)
            if length >= 3:
                # Space before ':' must fail validation
                backing[off + length - 2] = UInt8(ord(" "))
                var s_sp = scan_header_name_end(sp)
                assert_equal(s_sp[0], length - 1)
                assert_false(s_sp[1])
                backing[off + length - 2] = UInt8(ord("a"))
            backing[off + length - 1] = UInt8(ord("a"))

            # Test ascii_tolower_simd & ascii_eq_ignore_case_simd
            for k in range(length):
                backing[off + k] = UInt8(ord("A")) + UInt8(k % 26)
            var dst_sp = Span(dst_backing).unsafe_subspan(
                offset=off, length=length
            )
            ascii_tolower_simd(dst_sp, sp)
            assert_true(
                ascii_eq_ignore_case_simd(
                    sp,
                    Span(dst_backing).unsafe_subspan(offset=off, length=length),
                )
            )
            for k in range(length):
                assert_equal(
                    dst_backing[off + k], UInt8(ord("a")) + UInt8(k % 26)
                )

            # Inplace tolower
            ascii_tolower_inplace_simd(
                Span(backing).unsafe_subspan(offset=off, length=length)
            )
            for k in range(length):
                assert_equal(backing[off + k], UInt8(ord("a")) + UInt8(k % 26))

    # H2 preface incremental prefix check
    var pref = H2_CLIENT_PREFACE.as_bytes()
    for i in range(len(pref)):
        var sub = pref.unsafe_subspan(offset=0, length=i)
        assert_equal(is_h2_preface_prefix(sub), PrefaceMatch.NEED_MORE)
    assert_equal(is_h2_preface_prefix(pref), PrefaceMatch.MATCHED)
    var bad_pref = StringSpan("GET / HTTP/1.1\r\n\r\n").as_bytes()
    assert_equal(is_h2_preface_prefix(bad_pref), PrefaceMatch.MISMATCH)


def test_h1_arbitrary_chunk_splits_1byte_and_every_offset() raises:
    var raw_req = StringSpan(
        "POST /submit/item?v=1 HTTP/1.1\r\n"
        "Host: api.example.com\r\n"
        "X-Custom-Header: val-123\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "5;ext=1\r\n"
        "hello\r\n"
        "6\r\n"
        " world\r\n"
        "0\r\n"
        "X-Checksum: deadbeef\r\n"
        "\r\n"
    ).as_bytes()

    var n = len(raw_req)

    # 1. Test 1-byte-at-a-time feed
    var parser = H1Parser()
    var buf = BytesMut(capacity=512)
    var hdrs = HeaderMap()
    var head_opt: Optional[H1Head] = None
    var body_out = BytesMut()
    var got_trailers = Optional[HeaderMap](None)

    for i in range(n):
        buf.push(raw_req[i])
        if not head_opt:
            head_opt = parser.parse_head(buf, hdrs, is_eof=False)
        if head_opt:
            while True:
                var ev: Optional[BodyEvent] = None
                var rc = parser.step_body(buf, False, ev)
                if rc == H1_STEP_NEED_MORE:
                    break
                if rc == H1_STEP_EVENT:
                    var e = ev.unsafe_take()
                    if e.is_data():
                        body_out.extend(e.take_data())
                    elif e.is_trailers():
                        got_trailers = Optional(e.take_trailers())
                elif rc == H1_STEP_EOF:
                    break

    assert_true(Bool(head_opt))
    assert_equal(head_opt.value().method, Method.POST)
    assert_equal(
        head_opt.value().uri.path_and_query(),
        Bytes.from_static("/submit/item?v=1"),
    )
    assert_true(head_opt.value().is_chunked)
    assert_true(parser.is_done())
    assert_equal(body_out^.freeze(), Bytes.from_static("hello world"))
    assert_equal(
        got_trailers.value().get("x-checksum").value(),
        Bytes.from_static("deadbeef"),
    )

    # 2. Exhaustively split at every byte offset 0..n
    for split_pos in range(n + 1):
        var p2 = H1Parser()
        var b2 = BytesMut(capacity=512)
        var h2 = HeaderMap()
        b2.extend(raw_req.unsafe_subspan(offset=0, length=split_pos))
        var ho = p2.parse_head(b2, h2, is_eof=False)
        var out2 = BytesMut()
        if ho:
            while True:
                var ev: Optional[BodyEvent] = None
                var rc = p2.step_body(b2, False, ev)
                if rc == H1_STEP_NEED_MORE or rc == H1_STEP_EOF:
                    break
                if rc == H1_STEP_EVENT:
                    var e = ev.unsafe_take()
                    if e.is_data():
                        out2.extend(e.take_data())

        b2.extend(
            raw_req.unsafe_subspan(offset=split_pos, length=n - split_pos)
        )
        if not ho:
            ho = p2.parse_head(b2, h2, is_eof=True)
        assert_true(Bool(ho))
        while not p2.is_done():
            var ev: Optional[BodyEvent] = None
            var rc = p2.step_body(b2, True, ev)
            if rc == H1_STEP_EOF:
                break
            if rc == H1_STEP_EVENT:
                var e = ev.unsafe_take()
                if e.is_data():
                    out2.extend(e.take_data())
            else:
                break
        assert_true(p2.is_done())
        assert_equal(out2^.freeze(), Bytes.from_static("hello world"))


def _expect_parse_err(raw: StringSpan, expected_code: HttpErrorCode) raises:
    var p = H1Parser()
    var b = BytesMut(capacity=raw.byte_length() + 16)
    b.extend(raw)
    var h = HeaderMap()
    var raised = False
    try:
        _ = p.parse_head(b, h, is_eof=True)
    except err:
        raised = True
        assert_equal(err.code, expected_code)
    assert_true(raised)


def test_h1_smuggling_and_security_defenses() raises:
    # 1. strict_crlf rejects bare LF and bare CR
    _expect_parse_err(
        "GET / HTTP/1.1\nHost: a\n\n", HttpErrorCode.PROTOCOL_ERROR
    )
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\r\nX: y\n\r\n", HttpErrorCode.PROTOCOL_ERROR
    )
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\rX: y\r\n\r\n", HttpErrorCode.PROTOCOL_ERROR
    )

    # 2. Rejects obs-fold
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n",
        HttpErrorCode.INVALID_HEADER_NAME,
    )
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\r\n\tfold\r\n\r\n",
        HttpErrorCode.INVALID_HEADER_NAME,
    )

    # 3. Rejects space before ':'
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        HttpErrorCode.INVALID_HEADER_NAME,
    )

    # 4. Rejects NUL & CTL bytes in header value
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Nul: a\0b\r\n\r\n",
        HttpErrorCode.INVALID_HEADER_VALUE,
    )
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Ctl: a\x07b\r\n\r\n",
        HttpErrorCode.INVALID_HEADER_VALUE,
    )

    # 5. Rejects Content-Length + Transfer-Encoding (SMUGGLING_CL_TE -> 400)
    _expect_parse_err(
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length:"
            " 5\r\nTransfer-Encoding: chunked\r\n\r\n"
        ),
        HttpErrorCode.SMUGGLING_CL_TE,
    )

    # 6. Conflicting & malformed Content-Length (400)
    _expect_parse_err(
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length:"
            " 6\r\n\r\n"
        ),
        HttpErrorCode.CONFLICTING_CONTENT_LENGTH,
    )
    _expect_parse_err(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 6\r\n\r\n",
        HttpErrorCode.CONFLICTING_CONTENT_LENGTH,
    )
    _expect_parse_err(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
        HttpErrorCode.INVALID_CONTENT_LENGTH,
    )
    _expect_parse_err(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5abc\r\n\r\n",
        HttpErrorCode.INVALID_CONTENT_LENGTH,
    )

    # Identical duplicate Content-Length is accepted per RFC 9112 §6.3
    var p_dup_cl = H1Parser()
    var b_dup = BytesMut(capacity=128)
    b_dup.extend(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length:"
        " 4\r\n\r\nbody"
    )
    var h_dup = HeaderMap()
    var hd = p_dup_cl.parse_head(b_dup, h_dup, is_eof=False).value().copy()
    assert_equal(hd.content_length.value(), 4)

    # 7. Transfer-Encoding codings: reject gzip/deflate/compress/duplicate chunked
    _expect_parse_err(
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
        HttpErrorCode.UNSUPPORTED_TRANSFER_ENCODING,
    )
    _expect_parse_err(
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: deflate\r\n\r\n",
        HttpErrorCode.UNSUPPORTED_TRANSFER_ENCODING,
    )
    _expect_parse_err(
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: compress\r\n\r\n",
        HttpErrorCode.UNSUPPORTED_TRANSFER_ENCODING,
    )
    _expect_parse_err(
        (
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked,"
            " chunked\r\n\r\n"
        ),
        HttpErrorCode.PROTOCOL_ERROR,
    )

    # Content-Encoding / Accept-Encoding / Vary / ETag pass untouched!
    var p_ce = H1Parser()
    var b_ce = BytesMut(capacity=256)
    b_ce.extend(
        "GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip, br\r\n"
        'Content-Encoding: gzip\r\nVary: Accept-Encoding\r\nETag: "v1"\r\n\r\n'
    )
    var h_ce = HeaderMap()
    _ = p_ce.parse_head(b_ce, h_ce, is_eof=False)
    assert_equal(
        h_ce.get(HeaderId.ACCEPT_ENCODING).value(),
        Bytes.from_static("gzip, br"),
    )
    assert_equal(
        h_ce.get(HeaderId.CONTENT_ENCODING).value(), Bytes.from_static("gzip")
    )
    assert_equal(
        h_ce.get(HeaderId.VARY).value(), Bytes.from_static("Accept-Encoding")
    )
    assert_equal(h_ce.get(HeaderId.ETAG).value(), Bytes.from_static('"v1"'))

    # 8. Missing/duplicate Host in HTTP/1.1
    _expect_parse_err(
        "GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n", HttpErrorCode.PROTOCOL_ERROR
    )
    _expect_parse_err(
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        HttpErrorCode.PROTOCOL_ERROR,
    )

    # 9. Expect: 100-continue vs unsupported Expect -> 417
    var p_exp = H1Parser()
    var b_exp = BytesMut(capacity=128)
    b_exp.extend(
        "POST /up HTTP/1.1\r\nHost: a\r\nExpect:"
        " 100-continue\r\nContent-Length: 3\r\n\r\nabc"
    )
    var h_exp = HeaderMap()
    var h_ex = p_exp.parse_head(b_exp, h_exp, is_eof=False).value().copy()
    assert_true(h_ex.expect_100_continue)
    _expect_parse_err(
        "POST /up HTTP/1.1\r\nHost: a\r\nExpect: 418-teapot\r\n\r\n",
        HttpErrorCode.EXPECTATION_FAILED,
    )

    # 10. Limits: 414 URI_TOO_LONG, 431 HEADER_TOO_LARGE, 431 TOO_MANY_HEADERS
    var lim = H1Limits()
    lim.max_request_line_bytes = 20
    lim.max_header_bytes = 32
    lim.max_header_count = 2
    var p_lim = H1Parser(lim, is_request=True)
    var b_lim = BytesMut(capacity=128)
    b_lim.extend("GET /very-long-path-exceeds-20 HTTP/1.1\r\nHost: a\r\n\r\n")
    var h_lim = HeaderMap()
    var got_414 = False
    try:
        _ = p_lim.parse_head(b_lim, h_lim, is_eof=False)
    except err:
        got_414 = err.code == HttpErrorCode.URI_TOO_LONG
    assert_true(got_414)

    p_lim.reset_for_request()
    b_lim.clear()
    h_lim.clear()
    b_lim.extend(
        "GET /a HTTP/1.1\r\nHost: localhost\r\nX-Long: 1234567890123456\r\n\r\n"
    )
    var got_431 = False
    try:
        _ = p_lim.parse_head(b_lim, h_lim, is_eof=False)
    except err:
        got_431 = err.code == HttpErrorCode.HEADER_TOO_LARGE
    assert_true(got_431)

    p_lim.reset_for_request()
    p_lim.limits.max_header_bytes = 1024
    b_lim.clear()
    h_lim.clear()
    b_lim.extend("GET /a HTTP/1.1\r\nHost: a\r\nX-1: 1\r\nX-2: 2\r\n\r\n")
    var got_too_many = False
    try:
        _ = p_lim.parse_head(b_lim, h_lim, is_eof=False)
    except err:
        got_too_many = err.code == HttpErrorCode.TOO_MANY_HEADERS
    assert_true(got_too_many)


def test_h1_response_head_omission_and_encoder_roundtrip() raises:
    # HEAD response preserves Content-Length but parser omits body
    var wbuf = ConnWriteBuf(scratch_size=1024, chain_capacity=8)
    var resp = Response.text("hello world", StatusCode.OK)
    var date_val = StringSpan("Mon, 07 Dec 2026 00:00:00 GMT").as_bytes()
    H1Encoder.encode_response(
        wbuf, resp, is_head_request=True, date_value=Optional(date_val)
    )
    var wire = wbuf.chain.to_bytes()
    wbuf.reset_after_write()

    var rp = H1Parser()
    rp.reset_for_response(request_was_head=True)
    var rbuf = BytesMut(capacity=512)
    rbuf.extend(wire)
    var rh = HeaderMap()
    var rhead = rp.parse_head(rbuf, rh, is_eof=False).value().copy()
    assert_equal(rhead.status, StatusCode.OK)
    assert_equal(rhead.content_length.value(), 11)
    assert_false(rhead.has_body)
    assert_equal(rh.get(HeaderId.DATE).value(), Bytes.copy_from(date_val))
    var ev: Optional[BodyEvent] = None
    assert_equal(rp.step_body(rbuf, False, ev), H1_STEP_EOF)

    # Full request roundtrip
    var req = (
        Request.builder()
        .method(Method.POST)
        .uri("http://example.com/items?a=1")
        .header(HeaderId.CONTENT_TYPE, "text/plain")
        .body("payload")
        .build()
    )
    H1Encoder.encode_request(wbuf, req)
    var req_wire = wbuf.chain.to_bytes()
    wbuf.reset_after_write()

    var qp = H1Parser()
    var qbuf = BytesMut(capacity=512)
    qbuf.extend(req_wire)
    var qh = HeaderMap()
    var qhead = qp.parse_head(qbuf, qh, is_eof=False).value().copy()
    assert_equal(qhead.method, Method.POST)
    assert_equal(qhead.uri.path_and_query(), Bytes.from_static("/items?a=1"))
    assert_equal(
        qh.get(HeaderId.HOST).value(), Bytes.from_static("example.com")
    )
    assert_equal(qhead.content_length.value(), 7)
    var qev: Optional[BodyEvent] = None
    assert_equal(qp.step_body(qbuf, False, qev), H1_STEP_EVENT)
    var qev_val = qev.unsafe_take()
    assert_equal(qev_val.take_data(), Bytes.from_static("payload"))
    assert_equal(qp.step_body(qbuf, False, qev), H1_STEP_EOF)


def test_h1_alloc_spy_zero_steady_state() raises:
    var spy = AllocSpy()
    var rslab = ConnReadSlab(slab_size=4096, min_read_chunk=512)
    var wbuf = ConnWriteBuf(scratch_size=1024, chain_capacity=8)
    var parser = H1Parser()
    var hdrs = HeaderMap()
    var raw = StringSpan(
        "GET /api/ping HTTP/1.1\r\nhost: localhost\r\nuser-agent: bench\r\n\r\n"
    ).as_bytes()
    var resp_body = Bytes.from_static("pong")
    var date_val = StringSpan("Mon, 07 Dec 2026 00:00:00 GMT").as_bytes()

    # Warmup
    for _ in range(30):
        parser.reset_for_request()
        hdrs.clear()
        rslab.prepare_read()
        var wsp = rslab.writable_span()
        for k in range(len(raw)):
            wsp[k] = raw[k]
        rslab.commit_read(len(raw))
        var hd = parser.parse_head(rslab, hdrs, is_eof=False).value().copy()
        var req = Request(
            method=hd.method.copy(),
            uri=hd.uri.copy(),
            version=hd.version,
            headers=hdrs^,
        )
        req.headers.clear()
        hdrs = HeaderMap()
        _ = req^
        _ = hd^

        var resp = Response.ok(Body.full(resp_body.copy()))
        H1Encoder.encode_response(
            wbuf, resp, is_head_request=False, date_value=Optional(date_val)
        )
        wbuf.reset_after_write()

    if spy.active:
        spy.reset()

    for _ in range(500):
        parser.reset_for_request()
        hdrs.clear()
        rslab.prepare_read()
        var wsp = rslab.writable_span()
        for k in range(len(raw)):
            wsp[k] = raw[k]
        rslab.commit_read(len(raw))
        var hd = parser.parse_head(rslab, hdrs, is_eof=False).value().copy()
        var req = Request(
            method=hd.method.copy(),
            uri=hd.uri.copy(),
            version=hd.version,
            headers=hdrs^,
        )
        req.headers.clear()
        hdrs = HeaderMap()
        _ = req^
        _ = hd^

        var resp = Response.ok(Body.full(resp_body.copy()))
        H1Encoder.encode_response(
            wbuf, resp, is_head_request=False, date_value=Optional(date_val)
        )
        wbuf.reset_after_write()

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        var delta = spy.live_delta()
        if cnt != 0 or tcnt != 0 or delta > 0:
            spy.dump_recent()
        assert_equal(
            cnt, UInt64(0), "H1 parse+encode steady state alloc_spy == 0"
        )
        assert_equal(tcnt, UInt64(0))
        assert_true(delta <= Int64(0))


def test_h1_split_trailers_across_reads_in_parser() raises:
    var p = H1Parser()
    p.reset_for_response(request_was_head=False)
    var buf = BytesMut(capacity=256)
    var hdrs = HeaderMap()

    buf.extend(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding:"
        " chunked\r\n\r\n5\r\nhello\r\n0\r\nX-First: 1\r\n"
    )
    var hd = p.parse_head(buf, hdrs, is_eof=False)
    assert_true(Bool(hd))

    var ev: Optional[BodyEvent] = None
    assert_equal(p.step_body(buf, False, ev), H1_STEP_EVENT)
    var e1 = ev.unsafe_take()
    assert_true(e1.is_data())
    assert_equal(e1.take_data(), Bytes.from_static("hello"))

    # Second trailer line has not arrived yet -> MUST return NEED_MORE without
    # emitting partial trailers!
    assert_equal(p.step_body(buf, False, ev), H1_STEP_NEED_MORE)
    assert_false(Bool(ev))

    # Deliver second trailer line + terminator
    buf.extend("X-Second: 2\r\n\r\n")
    assert_equal(p.step_body(buf, False, ev), H1_STEP_EVENT)
    var e2 = ev.unsafe_take()
    assert_true(e2.is_trailers())
    var tr = e2.take_trailers()
    assert_equal(tr.get("x-first").value(), Bytes.from_static("1"))
    assert_equal(tr.get("x-second").value(), Bytes.from_static("2"))

    assert_equal(p.step_body(buf, False, ev), H1_STEP_EOF)


def _ref_is_tchar(b: UInt8) -> Bool:
    if (
        (b >= UInt8(ord("a")) and b <= UInt8(ord("z")))
        or (b >= UInt8(ord("A")) and b <= UInt8(ord("Z")))
        or (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
    ):
        return True
    return (
        b == UInt8(ord("!"))
        or b == UInt8(ord("#"))
        or b == UInt8(ord("$"))
        or b == UInt8(ord("%"))
        or b == UInt8(ord("&"))
        or b == UInt8(ord("'"))
        or b == UInt8(ord("*"))
        or b == UInt8(ord("+"))
        or b == UInt8(ord("-"))
        or b == UInt8(ord("."))
        or b == UInt8(ord("^"))
        or b == UInt8(ord("_"))
        or b == UInt8(ord("`"))
        or b == UInt8(ord("|"))
        or b == UInt8(ord("~"))
    )


def test_simd_tchar_exhaustive_and_find_cr_or_lf() raises:
    # Exhaustive 0..255 parity for both SIMD validate_header_name_simd and is_http_tchar
    for v in range(256):
        var b = UInt8(v)
        var expected = _ref_is_tchar(b)
        assert_equal(is_http_tchar(b), expected)
        # Test at both scalar length 1 and SIMD vector length 33
        var one = Array[UInt8, 1](fill=b)
        assert_equal(validate_header_name_simd(Span(one)), expected)
        var wide = Array[UInt8, 33](fill=UInt8(ord("x")))
        wide[19] = b
        assert_equal(validate_header_name_simd(Span(wide)), expected)

    # find_cr_or_lf across SIMD widths
    var buf = Array[UInt8, 48](fill=UInt8(ord("a")))
    assert_equal(find_cr_or_lf(Span(buf)), -1)
    for pos in range(48):
        buf[pos] = UInt8(0x0D)
        assert_equal(find_cr_or_lf(Span(buf)), pos)
        buf[pos] = UInt8(0x0A)
        assert_equal(find_cr_or_lf(Span(buf)), pos)
        buf[pos] = UInt8(ord("a"))


def test_h1_host_validation_absolute_uri_mismatch_and_http10_te_rejection() raises:
    var bad_hosts = List[StaticString]()
    bad_hosts.append("GET / HTTP/1.1\r\nHost: bad host\r\n\r\n")
    bad_hosts.append("GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n")
    bad_hosts.append("GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n")
    bad_hosts.append("GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n")
    bad_hosts.append("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n")
    bad_hosts.append(
        "GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n"
    )
    bad_hosts.append(
        "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    )
    for i in range(len(bad_hosts)):
        var p = H1Parser()
        var bm = BytesMut(capacity=128)
        bm.extend(bad_hosts[i])
        var hdrs = HeaderMap()
        var got_err = False
        try:
            _ = p.parse_head(bm, hdrs, is_eof=False)
        except err:
            got_err = err.http_status_u16() == UInt16(400)
        assert_true(got_err)

    # Valid IPv6 Host and matching case-insensitive absolute URI + Host
    var p_ok = H1Parser()
    var bm_ok = BytesMut(capacity=128)
    bm_ok.extend(
        "GET http://a.example/x HTTP/1.1\r\nHost: A.EXAMPLE:80\r\n\r\n"
    )
    var h_ok = HeaderMap()
    assert_true(Bool(p_ok.parse_head(bm_ok, h_ok, is_eof=False)))

    var p_v6 = H1Parser()
    var bm_v6 = BytesMut(capacity=128)
    bm_v6.extend("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n")
    var h_v6 = HeaderMap()
    assert_true(Bool(p_v6.parse_head(bm_v6, h_v6, is_eof=False)))

    # HTTP/1.0 streaming response suppresses Transfer-Encoding: chunked
    var scratch = BytesMut(capacity=512)
    var chunks = List[Bytes]()
    chunks.append(Bytes.from_static("raw"))
    var resp10 = Response(
        status=StatusCode.OK,
        version=Version.HTTP_1_0,
        body=Body.stream(BodyStream.from_chunks(chunks^)),
    )
    H1Encoder.encode_response_head(
        scratch,
        resp10,
        is_head_request=False,
        force_close=True,
    )
    var wire10 = String(from_utf8_lossy=scratch.as_span())
    assert_false(Bool(wire10.find("transfer-encoding")))
    assert_true(Bool(wire10.find("connection: close")))


def test_h1_parse_head_batched_refcount_slab_reclaim_and_gt32_headers() raises:
    # 1. Pipelined 2-request slab parsed via BytesMut.split_to_batch, reclaiming
    # the exact same backing block once Request/HeaderMap drop (500 rounds).
    var slab = ConnReadSlab(slab_size=16384, min_read_chunk=1024)
    var base_addr = Int(slab.buf.unsafe_ptr())
    var p = H1Parser()
    var hdrs = HeaderMap()
    var req_pair = String(
        "GET /one?x=1 HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "User-Agent: perno-bench\r\n"
        "Accept: application/json\r\n"
        "X-Custom-One: alpha\r\n"
        "\r\n"
        "GET /two HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n"
    )
    for _ in range(500):
        slab.prepare_read(req_pair.byte_length())
        slab.buf.extend(req_pair)
        p.reset_for_request()
        hdrs.clear()
        var h1_opt = p.parse_head(slab, hdrs, is_eof=False)
        assert_true(Bool(h1_opt))
        var h1 = h1_opt.unsafe_take()
        assert_equal(h1.uri.path(), Bytes.from_static("/one"))
        assert_equal(
            hdrs.get(HeaderId.HOST).value(), Bytes.from_static("example.com")
        )
        assert_equal(
            hdrs.get("x-custom-one").value(), Bytes.from_static("alpha")
        )
        _ = h1^
        hdrs.clear()

        p.reset_for_request()
        var h2_opt = p.parse_head(slab, hdrs, is_eof=False)
        assert_true(Bool(h2_opt))
        var h2 = h2_opt.unsafe_take()
        assert_equal(h2.uri.path(), Bytes.from_static("/two"))
        _ = h2^
        hdrs.clear()
        p.reset_for_request()

        assert_equal(slab.readable_len(), 0)
        assert_true(slab.buf.reclaim_if_unique())
        assert_equal(Int(slab.buf.unsafe_ptr()), base_addr)

    # 2. >32 headers (48 headers > _DEFAULT_BATCH_SLICES=32) falls back cleanly
    # and still releases all refs back to unique ownership once dropped.
    var many = String("GET /many HTTP/1.1\r\nHost: many.test\r\n")
    for i in range(47):
        many += String("X-H-", i, ": val-", i, "\r\n")
    many += "\r\n"
    slab.buf.extend(many)
    p.reset_for_request()
    hdrs.clear()
    var hm_opt = p.parse_head(slab, hdrs, is_eof=False)
    assert_true(Bool(hm_opt))
    var hm = hm_opt.unsafe_take()
    assert_equal(len(hdrs), 48)
    assert_equal(hdrs.get("x-h-0").value(), Bytes.from_static("val-0"))
    assert_equal(hdrs.get("x-h-46").value(), Bytes.from_static("val-46"))
    _ = hm^
    hdrs.clear()
    p.reset_for_request()
    assert_true(slab.buf.reclaim_if_unique())

    # 3. 0-header HTTP/1.0 request through batched path
    slab.buf.extend("GET /zero HTTP/1.0\r\n\r\n")
    p.reset_for_request()
    hdrs.clear()
    var hz_opt = p.parse_head(slab, hdrs, is_eof=False)
    assert_true(Bool(hz_opt))
    assert_equal(len(hdrs), 0)
    assert_equal(hz_opt.unsafe_take().uri.path(), Bytes.from_static("/zero"))
    p.reset_for_request()
    assert_true(slab.buf.reclaim_if_unique())

    # 4. strict_crlf=False with bare LF terminator + body containing CRLFCRLF
    # must NOT over-consume the body via the strict_crlf batched fast path.
    var lax_lim = H1Limits()
    lax_lim.strict_crlf = False
    var p_lax = H1Parser(limits=lax_lim, is_request=True)
    var bm_lax = BytesMut(capacity=256)
    bm_lax.extend(
        "POST /lax HTTP/1.1\nHost: a\nContent-Length: 8\n\nabcd\r\n\r\n"
    )
    var h_lax = HeaderMap()
    var hl_opt = p_lax.parse_head(bm_lax, h_lax, is_eof=False)
    assert_true(Bool(hl_opt))
    assert_equal(len(bm_lax), 8)
    assert_equal(String(from_utf8_lossy=bm_lax.as_span()), "abcd\r\n\r\n")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
