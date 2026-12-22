"""Comprehensive M1 unit & `alloc_spy == 0` tests for `perno_http` core primitives."""

from std.collections import Array, List, Span
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys import size_of
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno import (
    Duration,
    FiberIo,
    IoError,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Send, SimProactor
from perno_tls import MaybeTlsStream, TlsError
from perno_http.body import (
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
    TRY_CHUNK_DATA,
    TRY_CHUNK_EOF,
    TRY_CHUNK_WOULD_BLOCK,
    Body,
    BodyChannel,
    BodyEvent,
    BodySender,
    BodyStream,
    H2BodySlot,
)
from perno_http.connection_info import ArcConnectionInfo, ConnectionInfo
from perno_http.date_cache import (
    IMF_FIXDATE_LEN,
    format_imf_fixdate,
    parse_http_date,
)
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.extensions import Extensions, _ExtensionsUpgradeCapture
from perno_http.headers import HeaderEntry, HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request, RequestBuilder
from perno_http.response import Response, ResponseBuilder
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.status import StatusCode
from perno_http.uri import Uri, parse_query_pairs, percent_decode_span
from perno_http.version import Version
from perno_http.wire import (
    ByteRangeSpec,
    Cookie,
    SameSite,
    etag_strong_eq,
    etag_weak_eq,
    format_content_range,
    format_unsatisfied_content_range,
    if_match_matches,
    if_none_match_matches,
    if_range_matches,
    parse_accept_encoding,
    parse_byte_range,
    parse_content_encoding_tokens,
    parse_cookie_header,
    parse_media_type,
    select_accept_encoding,
    weaken_etag,
)
from tests.support.alloc_spy_guard import AllocSpy


def test_error_and_version_method_status() raises:
    var e1 = HttpError.from_io_error(IoError.TIMED_OUT, "read timeout")
    assert_equal(e1.code, HttpErrorCode.TIMEOUT)
    assert_true(e1.is_timeout())
    assert_true(e1.is_transient())

    var e2 = HttpError.from_tls_error(TlsError.HANDSHAKE_FAILED, "tls fail")
    assert_equal(e2.code, HttpErrorCode.TLS)

    var e3 = HttpError.from_h2_error(
        H2ErrorCode.ENHANCE_YOUR_CALM, "rapid reset"
    )
    assert_equal(e3.code, HttpErrorCode.ENHANCE_YOUR_CALM)
    assert_equal(e3.to_h2_error(), H2ErrorCode.ENHANCE_YOUR_CALM)

    assert_equal(
        HttpError.simple(HttpErrorCode.SMUGGLING_CL_TE).http_status_u16(),
        UInt16(400),
    )
    assert_equal(
        HttpError.simple(
            HttpErrorCode.UNSUPPORTED_TRANSFER_ENCODING
        ).http_status_u16(),
        UInt16(501),
    )

    assert_equal(Version.HTTP_1_0.as_static_string(), "HTTP/1.0")
    assert_equal(Version.HTTP_1_1.as_static_string(), "HTTP/1.1")
    assert_equal(Version.HTTP_2_0.as_static_string(), "HTTP/2.0")
    assert_true(Version.HTTP_1_1.is_http1())
    assert_true(Version.HTTP_2_0.is_http2())

    var m_get = Method.from_static("GET")
    assert_equal(m_get, Method.GET)
    assert_true(m_get.is_safe())
    assert_true(m_get.is_idempotent())
    assert_false(m_get.may_have_body())

    var m_custom = Method.from_static("MKCOL")
    assert_equal(m_custom.as_bytes(), Bytes.from_static("MKCOL"))
    assert_true(m_custom.may_have_body())

    with assert_raises():
        _ = Method.from_static("BAD METHOD")
    with assert_raises():
        _ = Method.from_static("")

    assert_equal(StatusCode.OK.as_u16(), UInt16(200))
    assert_equal(StatusCode.OK.reason_phrase(), "OK")
    assert_true(StatusCode.NO_CONTENT.must_omit_body())
    assert_true(StatusCode.NOT_MODIFIED.must_omit_body())
    assert_true(StatusCode.CONTINUE.must_omit_body())
    assert_false(StatusCode.OK.must_omit_body())
    with assert_raises():
        _ = StatusCode.from_u16(99)
    with assert_raises():
        _ = StatusCode.from_u16(600)


def test_uri_parsing_and_resolution() raises:
    var u1 = Uri.from_static("/api/v1/items?page=2&limit=10")
    assert_true(u1.is_origin())
    assert_equal(u1.path(), Bytes.from_static("/api/v1/items"))
    assert_equal(u1.query().value(), Bytes.from_static("page=2&limit=10"))
    assert_equal(
        u1.path_and_query(), Bytes.from_static("/api/v1/items?page=2&limit=10")
    )

    var u2 = Uri.from_static("https://Example.COM:8443/hello%20world?x=1")
    assert_true(u2.is_absolute())
    assert_true(u2.is_https())
    assert_equal(u2.normalized_host(), "example.com")
    assert_equal(u2.port().value(), UInt16(8443))
    assert_equal(u2.effective_port().value(), UInt16(8443))
    assert_equal(u2.path(), Bytes.from_static("/hello%20world"))
    assert_equal(u2.query().value(), Bytes.from_static("x=1"))

    var u3 = Uri.from_static("http://[::1]/status")
    assert_true(u3.is_http())
    assert_equal(u3.normalized_host(), "::1")
    assert_equal(u3.effective_port().value(), UInt16(80))
    assert_equal(u3.path(), Bytes.from_static("/status"))

    var u4 = Uri.from_static("example.com:443")
    assert_true(u4.is_authority())
    assert_equal(u4.host(), Bytes.from_static("example.com"))
    assert_equal(u4.port().value(), UInt16(443))

    var u5 = Uri.from_static("*")
    assert_true(u5.is_asterisk())

    # Rejects fragment in wire target, bad percent encoding, whitespace/CTLs
    with assert_raises():
        _ = Uri.from_static("/path#frag")
    with assert_raises():
        _ = Uri.from_static("/bad%2Gescape")
    with assert_raises():
        _ = Uri.from_static("/bad space")

    # RFC 3986 redirect resolution
    var base = Uri.from_static("https://api.example.com/v1/users/42?a=1")
    var r1 = base.resolve(StringSpan("/v2/login").as_bytes())
    assert_equal(
        r1.raw(), Bytes.from_static("https://api.example.com/v2/login")
    )

    var r2 = base.resolve(StringSpan("//cdn.example.com/img.png").as_bytes())
    assert_equal(r2.raw(), Bytes.from_static("https://cdn.example.com/img.png"))

    var r3 = base.resolve(StringSpan("profile?tab=bio").as_bytes())
    assert_equal(
        r3.raw(),
        Bytes.from_static("https://api.example.com/v1/users/profile?tab=bio"),
    )

    var r4 = base.resolve(StringSpan("?b=2#ignored").as_bytes())
    assert_equal(
        r4.raw(), Bytes.from_static("https://api.example.com/v1/users/42?b=2")
    )

    # RFC 3986 Section 5.2.4 remove_dot_segments regression cases
    var dot_base = Uri.from_static("http://127.0.0.1:8080/a/b/c")
    assert_equal(
        dot_base.resolve(StringSpan("../d/target?x=1").as_bytes()).raw(),
        Bytes.from_static("http://127.0.0.1:8080/a/d/target?x=1"),
    )
    assert_equal(
        dot_base.resolve(StringSpan("../../d").as_bytes()).raw(),
        Bytes.from_static("http://127.0.0.1:8080/d"),
    )
    assert_equal(
        dot_base.resolve(StringSpan("./sub/./leaf").as_bytes()).raw(),
        Bytes.from_static("http://127.0.0.1:8080/a/b/sub/leaf"),
    )
    assert_equal(
        dot_base.resolve(StringSpan("/x/y/../z/.").as_bytes()).raw(),
        Bytes.from_static("http://127.0.0.1:8080/x/z/"),
    )
    assert_equal(
        dot_base.resolve(StringSpan("/a/b/..").as_bytes()).raw(),
        Bytes.from_static("http://127.0.0.1:8080/a/"),
    )
    assert_equal(
        dot_base.resolve(StringSpan("/../../../top").as_bytes()).raw(),
        Bytes.from_static("http://127.0.0.1:8080/top"),
    )
    assert_equal(
        dot_base.resolve(
            StringSpan("https://other.test/a/b/c/./../../g").as_bytes()
        ).raw(),
        Bytes.from_static("https://other.test/a/g"),
    )


def test_headers_inline_spill_multivalue_and_clear() raises:
    var hm = HeaderMap()
    hm.append("Host", "example.com")
    hm.append("Set-Cookie", "a=1; Path=/")
    hm.append("set-cookie", "b=2; HttpOnly")
    hm.append("X-Custom-Header", "val1")

    assert_equal(len(hm), 4)
    assert_equal(hm[0].id, HeaderId.HOST)
    # Standard interned headers MUST leave `name` empty (`Bytes()`)
    assert_true(hm[0].name.is_empty())
    assert_equal(hm[0].name_bytes(), Bytes.from_static("host"))

    assert_equal(hm.get("HOST").value(), Bytes.from_static("example.com"))
    assert_equal(hm.get("x-custom-header").value(), Bytes.from_static("val1"))

    # Multi-value preservation (never comma-folding Set-Cookie)
    var cookies = List[Bytes]()
    hm.get_all_into(HeaderId.SET_COOKIE, cookies)
    assert_equal(len(cookies), 2)
    assert_equal(cookies[0], Bytes.from_static("a=1; Path=/"))
    assert_equal(cookies[1], Bytes.from_static("b=2; HttpOnly"))

    # Insert replaces all matching entries
    hm.insert(HeaderId.SET_COOKIE, "c=3")
    cookies.clear()
    hm.get_all_into(HeaderId.SET_COOKIE, cookies)
    assert_equal(len(cookies), 1)
    assert_equal(cookies[0], Bytes.from_static("c=3"))

    # Spill past 16 inline slots into overflow
    for _ in range(20):
        hm.append("x-extra", "v")
    assert_equal(len(hm), 23)
    assert_equal(hm.remove("x-extra"), 20)
    assert_equal(len(hm), 3)

    # Validation rejects CRLF, NUL, and bad names
    with assert_raises():
        hm.append("Bad Name", "ok")
    with assert_raises():
        hm.append("X-Test", "bad\r\nInjected: 1")
    with assert_raises():
        hm.append("X-Test", "bad\0null")

    # Clear releases slab refcounts in `_inline` slots!
    var backing = BytesMut(capacity=256)
    backing.extend("slab-header-val")
    var slice = backing.split().freeze()
    assert_equal(slice.ref_count(), 2)
    hm.clear()
    hm.append(HeaderId.USER_AGENT, slice.copy())
    assert_equal(slice.ref_count(), 3)
    hm.clear()
    # Backing `BytesMut` + `slice` = 2; `hm._inline` no longer holds any ref!
    assert_equal(slice.ref_count(), 2)
    _ = slice^
    # Now `backing` is sole owner (`refcount == 1`): reserve reclaims in-place!
    backing.reserve(256)
    assert_equal(backing.capacity(), 256)


struct _ExtA(Deinitable, Movable, Send):
    var value: Int
    var drops: Optional[MutPointer[Int, MutUnsafeUntrackedOrigin]]

    def __init__(
        out self,
        value: Int,
        drops: Optional[MutPointer[Int, MutUnsafeUntrackedOrigin]] = None,
    ):
        self.value = value
        self.drops = drops

    def __deinit__(deinit self):
        if case .some(p) = self.drops:
            p[] += 1


struct _ExtB(Deinitable, Movable, Send):
    """Identical field layout to `_ExtA` to verify no LLVM ICF key collision."""

    var value: Int
    var drops: Optional[MutPointer[Int, MutUnsafeUntrackedOrigin]]

    def __init__(
        out self,
        value: Int,
        drops: Optional[MutPointer[Int, MutUnsafeUntrackedOrigin]] = None,
    ):
        self.value = value
        self.drops = drops

    def __deinit__(deinit self):
        if case .some(p) = self.drops:
            p[] += 10


def test_extensions_size_icf_and_destructors() raises:
    comptime assert size_of[Extensions]() == 8, "Extensions must be 8 bytes"
    comptime assert conforms_to(Extensions, Send), "Extensions must be Send"
    comptime assert conforms_to(
        ArcConnectionInfo, Send
    ), "ArcConnectionInfo must be Send"

    var drop_count = 0
    var dp = Pointer(to=drop_count).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    var exts = Extensions()
    assert_true(exts.is_empty())

    _ = exts.insert(_ExtA(10, Optional(dp)))
    _ = exts.insert(_ExtB(20, Optional(dp)))
    assert_equal(exts.len(), 2)
    assert_equal(exts.get[_ExtA]().value()[].value, 10)
    assert_equal(exts.get[_ExtB]().value()[].value, 20)

    if case .some(mut_a) = exts.get_mut[_ExtA]():
        mut_a[].value = 99
    assert_equal(exts.get[_ExtA]().value()[].value, 99)

    var prev = exts.insert(_ExtA(100, Optional(dp)))
    assert_equal(prev.value().value, 99)
    _ = prev^
    assert_equal(drop_count, 1)

    var rem = exts.remove[_ExtA]()
    assert_equal(rem.value().value, 100)
    _ = rem^
    assert_equal(drop_count, 2)

    # Dropping `exts` runs `_ExtB.__deinit__` (+10)
    _ = exts^
    assert_equal(drop_count, 12)


def test_body_and_linear_body() raises:
    def _sim_body(mut io: FiberIo[SimProactor]) raises -> Int:
        # 1. Static / Full / LinearBody
        var b1 = Body.from_static("hello")
        assert_equal(b1.known_len().value(), 5)
        var collected = b1^.into_linear().collect(io)
        assert_equal(collected, Bytes.from_static("hello"))

        # 2. In-memory BodyStream with trailers
        var chunks = List[Bytes]()
        chunks.append(Bytes.from_static("part1-"))
        chunks.append(Bytes.from_static("part2"))
        var tr = HeaderMap()
        tr.append("x-checksum", "abc123")
        var bs = BodyStream.from_chunks(chunks^, Optional(tr^))
        var c1 = bs.next_chunk(io).value().copy()
        var c2 = bs.next_chunk(io).value().copy()
        assert_equal(c1, Bytes.from_static("part1-"))
        assert_equal(c2, Bytes.from_static("part2"))
        assert_false(Bool(bs.next_chunk(io)))
        assert_equal(
            bs.trailers().value()[].get("x-checksum").value(),
            Bytes.from_static("abc123"),
        )

        # 3. Mode A H2BodySlot channel + consume + abort hooks
        var consumed_total = 0
        var aborted_called = False

        def _on_consume(
            ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], n: Int
        ):
            ctx.unsafe_bitcast[Int]()[] += n

        def _on_abort(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
            ctx.unsafe_bitcast[Bool]()[] = True

        var slot = H2BodySlot.allocate(
            capacity=4,
            ctx=Pointer(to=consumed_total)
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            .unsafe_bitcast[NoneType](),
            on_consume_fn=_on_consume,
            on_abort_fn=None,
        )
        _ = slot[].channel.try_send(BodyEvent.data(Bytes.from_static("h2data")))
        var tr1 = HeaderMap()
        tr1.append("x-tr-1", "v1")
        var tr2 = HeaderMap()
        tr2.append("x-tr-2", "v2")
        _ = slot[].channel.try_send(BodyEvent.trailers(tr1^))
        _ = slot[].channel.try_send(BodyEvent.trailers(tr2^))
        _ = slot[].channel.try_send(BodyEvent.end())
        var h2_stream = BodyStream.from_h2_slot(slot, retain=False)
        var got_h2 = h2_stream.next_chunk(io).value().copy()
        assert_equal(got_h2, Bytes.from_static("h2data"))
        assert_false(Bool(h2_stream.next_chunk(io)))
        assert_equal(consumed_total, 6)
        assert_equal(
            h2_stream.trailers().value()[].get("x-tr-1").value(),
            Bytes.from_static("v1"),
        )
        assert_equal(
            h2_stream.trailers().value()[].get("x-tr-2").value(),
            Bytes.from_static("v2"),
        )

        # Unread abort fires on drop
        var slot2 = H2BodySlot.allocate(
            capacity=4,
            ctx=Pointer(to=aborted_called)
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            .unsafe_bitcast[NoneType](),
            on_consume_fn=None,
            on_abort_fn=_on_abort,
        )
        var unread_h2 = BodyStream.from_h2_slot(slot2, retain=False)
        _ = unread_h2^
        assert_true(aborted_called)

        # LinearBody drain
        var chunks2 = List[Bytes]()
        chunks2.append(Bytes.from_static("1234"))
        chunks2.append(Bytes.from_static("5678"))
        var lb = Body.stream(BodyStream.from_chunks(chunks2^)).into_linear()
        assert_true(lb^.drain(io, max_bytes=16))
        return 1

    var res = sim_run(_sim_body)
    assert_equal(res.value, 1)


def _mock_h1_step(
    state: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    slab: MutPointer[ConnReadSlab, MutUnsafeUntrackedOrigin],
    hit_eof: Bool,
    mut out_ev: Optional[BodyEvent],
) -> Int32:
    _ = hit_eof
    var phase_ptr = state.unsafe_bitcast[Int]()
    var phase = phase_ptr[]
    if phase == 0:
        phase_ptr[] = 1
        out_ev = Optional(BodyEvent.data(slab[].split_to(6)))
        return H1_STEP_EVENT
    if phase == 1:
        phase_ptr[] = 2
        out_ev = Optional(BodyEvent.data(slab[].split_to(6)))
        return H1_STEP_EVENT
    if phase == 2:
        phase_ptr[] = 3
        var tr = HeaderMap()
        tr.append_validated(
            HeaderId.CUSTOM,
            Bytes.from_static("x-h1-tr"),
            Bytes.from_static("ok"),
        )
        out_ev = Optional(BodyEvent.trailers(tr^))
        return H1_STEP_EVENT
    if phase == 3:
        phase_ptr[] = 4
        var tr2 = HeaderMap()
        tr2.append_validated(
            HeaderId.CUSTOM,
            Bytes.from_static("x-h1-tr-2"),
            Bytes.from_static("ok2"),
        )
        out_ev = Optional(BodyEvent.trailers(tr2^))
        return H1_STEP_EVENT
    if phase == 4:
        phase_ptr[] = 5
        out_ev = Optional(BodyEvent.end())
        return H1_STEP_EVENT
    return H1_STEP_EOF


def test_h1_body_step_fn_mut_event() raises:
    def _sim_h1(mut io: FiberIo[SimProactor]) raises -> Int:
        var dummy_stream = MaybeTlsStream[TcpStream].plain(TcpStream(-1))
        var stream_ptr = Pointer(to=dummy_stream).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        # 1. Mode B (H1ServerStream)
        var srv_slab = ConnReadSlab(slab_size=256, min_read_chunk=64)
        srv_slab.prepare_read()
        var sp = srv_slab.writable_span()
        var payload = StringSpan("hello-world!").as_bytes()
        for i in range(len(payload)):
            sp[i] = payload[i]
        srv_slab.commit_read(len(payload))
        var srv_phase = 0
        var srv_aborted = False

        def _srv_abort(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
            _ = ctx

        var srv_bs = BodyStream.from_h1_server(
            stream_ptr,
            Pointer(to=srv_slab).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=srv_phase)
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            .unsafe_bitcast[NoneType](),
            _mock_h1_step,
            abort_fn=_srv_abort,
        )
        assert_equal(
            srv_bs.next_chunk(io).value().copy(), Bytes.from_static("hello-")
        )
        assert_equal(
            srv_bs.next_chunk(io).value().copy(), Bytes.from_static("world!")
        )
        assert_false(Bool(srv_bs.next_chunk(io)))
        assert_equal(
            srv_bs.trailers().value()[].get("x-h1-tr").value(),
            Bytes.from_static("ok"),
        )
        assert_equal(
            srv_bs.trailers().value()[].get("x-h1-tr-2").value(),
            Bytes.from_static("ok2"),
        )
        assert_false(srv_aborted)
        _ = srv_phase
        _ = srv_slab^

        # 2. Mode C (H1ClientStream) with on_eof + on_drop hooks
        var cli_slab = ConnReadSlab(slab_size=256, min_read_chunk=64)
        cli_slab.prepare_read()
        var csp = cli_slab.writable_span()
        for i in range(len(payload)):
            csp[i] = payload[i]
        cli_slab.commit_read(len(payload))
        var cli_state: List[Int] = [0, 0, 0]  # [phase, eof_calls, drop_calls]

        def _cli_eof(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
            ctx.unsafe_bitcast[Int]()[unsafe_offset=1] += 1

        def _cli_drop(
            ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], was_eof: Bool
        ):
            if was_eof:
                ctx.unsafe_bitcast[Int]()[unsafe_offset=2] += 1

        var cli_bs = BodyStream.from_h1_client(
            stream_ptr,
            Pointer(to=cli_slab).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            cli_state.unsafe_ptr()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            .unsafe_bitcast[NoneType](),
            _mock_h1_step,
            on_eof_fn=_cli_eof,
            on_drop_fn=_cli_drop,
        )
        var collected = cli_bs.collect_bytes(io)
        assert_equal(collected, Bytes.from_static("hello-world!"))
        assert_equal(cli_state[1], 1)
        _ = cli_bs^
        assert_equal(cli_state[2], 1)
        _ = cli_slab^
        _ = dummy_stream^
        return 1

    var res = sim_run(_sim_h1)
    assert_equal(res.value, 1)


def test_request_response_builders_and_connection_info() raises:
    var ci = ArcConnectionInfo.create(
        SockAddr.loopback(12345), SockAddr.loopback(8080)
    )
    assert_false(ci.is_tls())

    var req = (
        Request.builder()
        .method(Method.POST)
        .uri("/submit?ok=1")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body('{"a":1}')
        .connection_info(ci.copy())
        .build()
    )
    assert_equal(req.method, Method.POST)
    assert_equal(
        req.header(HeaderId.CONTENT_TYPE).value(),
        Bytes.from_static("application/json"),
    )
    assert_true(Bool(req.connection_info))

    var resp = (
        Response.builder()
        .status(StatusCode.CREATED)
        .header("X-Id", "42")
        .body("created")
        .build()
    )
    assert_equal(resp.status, StatusCode.CREATED)
    assert_equal(resp.header("x-id").value(), Bytes.from_static("42"))


def test_alloc_spy_slab_recycle_and_zero_alloc_steady_state() raises:
    var spy = AllocSpy()

    # Empty Extensions performs 0 heap allocations
    if spy.active:
        spy.reset()
    var empty_exts = Extensions()
    assert_true(empty_exts.is_empty())
    _ = empty_exts^
    if spy.active:
        assert_equal(
            spy.count(),
            UInt64(0),
            "empty Extensions must allocate 0 bytes",
        )

    # Steady-state ConnReadSlab + HeaderMap.clear() + ConnWriteBuf reuse
    var rslab = ConnReadSlab(slab_size=4096, min_read_chunk=256)
    var wbuf = ConnWriteBuf(scratch_size=1024, chain_capacity=8)
    var headers = HeaderMap()
    var sample_req = StringSpan(
        "GET /hello/world HTTP/1.1\r\nhost: localhost\r\nuser-agent: test\r\n"
    ).as_bytes()

    # Warmup once
    for _ in range(40):
        rslab.prepare_read()
        var wsp = rslab.writable_span()
        for j in range(len(sample_req)):
            wsp[j] = sample_req[j]
        rslab.commit_read(len(sample_req))
        var m_bytes = rslab.split_to(3)
        rslab.consume(1)
        var uri_bytes = rslab.split_to(12)
        var h_val = rslab.split_to(len(sample_req) - 16)
        var method = Method.from_bytes(m_bytes^)
        var uri = Uri.parse(uri_bytes^)
        headers.append_validated(HeaderId.HOST, Bytes(), h_val^)
        var req = Request(method=method, uri=uri^, headers=headers^)
        req.headers.clear()
        headers = HeaderMap()
        _ = req^
        wbuf.prepare_scratch(128)
        wbuf.scratch.extend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        wbuf.finish_scratch_into_chain()
        wbuf.reset_after_write()

    if spy.active:
        spy.reset()

    # Steady-state 500 cycles: slab recycles when Request/HeaderMap drop,
    # and ConnWriteBuf recycles when chain.clear() drops segment refs!
    for _ in range(500):
        rslab.prepare_read()
        var wsp = rslab.writable_span()
        for j in range(len(sample_req)):
            wsp[j] = sample_req[j]
        rslab.commit_read(len(sample_req))
        var m_bytes = rslab.split_to(3)
        rslab.consume(1)
        var uri_bytes = rslab.split_to(12)
        var h_val = rslab.split_to(len(sample_req) - 16)
        var method = Method.from_bytes(m_bytes^)
        var uri = Uri.parse(uri_bytes^)
        headers.append_validated(HeaderId.HOST, Bytes(), h_val^)
        var req = Request(method=method, uri=uri^, headers=headers^)
        # Clear headers to release all slab refcounts before dropping req
        req.headers.clear()
        headers = HeaderMap()
        _ = req^

        wbuf.prepare_scratch(128)
        wbuf.scratch.extend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        wbuf.finish_scratch_into_chain()
        wbuf.reset_after_write()

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        var delta = spy.live_delta()
        if cnt != 0 or tcnt != 0 or delta > 0:
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            (
                "steady-state slab + HeaderMap.clear() + ConnWriteBuf must hit"
                " alloc_spy == 0"
            ),
        )
        assert_equal(tcnt, UInt64(0))
        assert_true(delta <= Int64(0))


def test_struct_sizes_and_8_new_web_header_ids() raises:
    assert_true(size_of[Body]() <= 256)
    assert_true(size_of[HeaderMap]() <= 800)
    assert_true(size_of[Request]() <= 1152)
    assert_true(size_of[Response]() <= 1024)
    assert_equal(size_of[Extensions](), 8)

    assert_equal(
        HeaderId.from_span("X-Content-Type-Options".as_bytes()),
        HeaderId.X_CONTENT_TYPE_OPTIONS,
    )
    assert_equal(
        HeaderId.X_CONTENT_TYPE_OPTIONS.as_static_string(),
        "x-content-type-options",
    )
    assert_equal(
        HeaderId.from_span("X-Frame-Options".as_bytes()),
        HeaderId.X_FRAME_OPTIONS,
    )
    assert_equal(
        HeaderId.from_span("Referrer-Policy".as_bytes()),
        HeaderId.REFERRER_POLICY,
    )
    assert_equal(
        HeaderId.from_span("Strict-Transport-Security".as_bytes()),
        HeaderId.STRICT_TRANSPORT_SECURITY,
    )
    assert_equal(
        HeaderId.from_span("Sec-WebSocket-Protocol".as_bytes()),
        HeaderId.SEC_WEBSOCKET_PROTOCOL,
    )
    assert_equal(
        HeaderId.from_span("Access-Control-Request-Method".as_bytes()),
        HeaderId.ACCESS_CONTROL_REQUEST_METHOD,
    )
    assert_equal(
        HeaderId.from_span("Access-Control-Request-Headers".as_bytes()),
        HeaderId.ACCESS_CONTROL_REQUEST_HEADERS,
    )
    assert_equal(
        HeaderId.from_span("X-Accel-Buffering".as_bytes()),
        HeaderId.X_ACCEL_BUFFERING,
    )

    var hm = HeaderMap()
    hm.append(HeaderId.X_CONTENT_TYPE_OPTIONS, "nosniff")
    hm.append(HeaderId.X_FRAME_OPTIONS, "DENY")
    hm.append(HeaderId.REFERRER_POLICY, "strict-origin")
    hm.append(HeaderId.STRICT_TRANSPORT_SECURITY, "max-age=63072000")
    hm.append(HeaderId.SEC_WEBSOCKET_PROTOCOL, "chat")
    hm.append(HeaderId.ACCESS_CONTROL_REQUEST_METHOD, "POST")
    hm.append(HeaderId.ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
    hm.append(HeaderId.X_ACCEL_BUFFERING, "no")
    assert_equal(len(hm), 8)
    assert_equal(hm.remove(HeaderId.X_FRAME_OPTIONS), 1)
    assert_equal(len(hm), 7)
    assert_false(hm.contains(HeaderId.X_FRAME_OPTIONS))
    assert_equal(
        hm.get(HeaderId.X_ACCEL_BUFFERING).value(), Bytes.from_static("no")
    )


def test_uri_forbidden_chars_spans_percent_decode_and_query_pairs() raises:
    var bad_uris = List[StaticString]()
    bad_uris.append("/a<b")
    bad_uris.append("/a>b")
    bad_uris.append('/a"b')
    bad_uris.append("/a{b")
    bad_uris.append("/a}b")
    bad_uris.append("/a|b")
    bad_uris.append("/a\\b")
    bad_uris.append("/a^b")
    bad_uris.append("/a`b")
    bad_uris.append("http://example.com/x<y")
    for i in range(len(bad_uris)):
        var got_err = False
        try:
            _ = Uri.parse(Bytes.from_static(bad_uris[i]))
        except err:
            got_err = err.code == HttpErrorCode.INVALID_URI
        assert_true(got_err)

    var u1 = Uri.parse(
        Bytes.from_static("/items/42?a=1&b=hello+world&flag&empty=&enc=%2F%3D")
    )
    assert_equal(String(from_utf8_lossy=u1.path_span()), "/items/42")
    assert_equal(
        String(from_utf8_lossy=u1.query_span().value()),
        "a=1&b=hello+world&flag&empty=&enc=%2F%3D",
    )

    var u_abs = Uri.parse(Bytes.from_static("http://example.com"))
    assert_equal(String(from_utf8_lossy=u_abs.path_span()), "/")
    assert_false(Bool(u_abs.query_span()))

    var pairs = parse_query_pairs(u1.query_span().value())
    assert_equal(len(pairs), 5)
    assert_equal(pairs[0].key, Bytes.from_static("a"))
    assert_equal(pairs[0].value, Bytes.from_static("1"))
    assert_equal(pairs[1].key, Bytes.from_static("b"))
    assert_equal(pairs[1].value, Bytes.from_static("hello world"))
    assert_equal(pairs[2].key, Bytes.from_static("flag"))
    assert_equal(pairs[2].value, Bytes.from_static(""))
    assert_equal(pairs[3].key, Bytes.from_static("empty"))
    assert_equal(pairs[3].value, Bytes.from_static(""))
    assert_equal(pairs[4].key, Bytes.from_static("enc"))
    assert_equal(pairs[4].value, Bytes.from_static("/="))

    var dec_no_plus = percent_decode_span(
        "a+b%20c".as_bytes(), plus_as_space=False
    )
    assert_equal(dec_no_plus, Bytes.from_static("a+b c"))

    var bad_pct = False
    try:
        _ = percent_decode_span("bad%2G".as_bytes())
    except err:
        bad_pct = err.code == HttpErrorCode.INVALID_URI
    assert_true(bad_pct)


def test_parse_http_date_all_three_rfc9110_formats() raises:
    # Sun, 06 Nov 1994 08:49:37 GMT == 784111777
    assert_equal(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT".as_bytes()).value(),
        UInt64(784111777),
    )
    assert_equal(
        parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT".as_bytes()).value(),
        UInt64(784111777),
    )
    assert_equal(
        parse_http_date("Sun Nov  6 08:49:37 1994".as_bytes()).value(),
        UInt64(784111777),
    )
    assert_equal(
        parse_http_date("Thu, 29 Feb 2024 00:00:00 GMT".as_bytes()).value(),
        UInt64(1709164800),
    )
    assert_false(
        Bool(parse_http_date("Wed, 29 Feb 2023 00:00:00 GMT".as_bytes()))
    )
    assert_false(Bool(parse_http_date("not-a-date".as_bytes())))

    var ts_samples = List[UInt64]()
    ts_samples.append(UInt64(0))
    ts_samples.append(UInt64(784111777))
    ts_samples.append(UInt64(1709164800))
    ts_samples.append(UInt64(1796815200))
    var buf = Array[UInt8, IMF_FIXDATE_LEN](fill=UInt8(0))
    for i in range(len(ts_samples)):
        format_imf_fixdate(ts_samples[i], buf)
        var parsed = parse_http_date(Span(buf))
        assert_true(Bool(parsed))
        assert_equal(parsed.value(), ts_samples[i])


def test_wire_rfc9110_and_rfc6265_helpers() raises:
    # ByteRangeSpec
    var r1 = parse_byte_range("bytes=0-99".as_bytes(), Int64(1000))
    assert_true(r1.is_partial())
    assert_equal(r1.start, Int64(0))
    assert_equal(r1.end, Int64(99))
    assert_equal(r1.content_length(), Int64(100))

    var r_suf = parse_byte_range("bytes=-25".as_bytes(), Int64(100))
    assert_true(r_suf.is_partial())
    assert_equal(r_suf.start, Int64(75))
    assert_equal(r_suf.end, Int64(99))

    var r_unsat = parse_byte_range("bytes=500-600".as_bytes(), Int64(100))
    assert_true(r_unsat.is_unsatisfiable())

    var r_multi = parse_byte_range("bytes=0-10, 20-30".as_bytes(), Int64(100))
    assert_true(r_multi.is_none())

    assert_equal(
        format_content_range(0, 99, 1000),
        Bytes.from_static("bytes 0-99/1000"),
    )
    assert_equal(
        format_unsatisfied_content_range(1000),
        Bytes.from_static("bytes */1000"),
    )

    # ETag / conditional headers (RFC 9110 §8.8.3: W/ is strictly case-sensitive)
    assert_true(etag_strong_eq('"abc"'.as_bytes(), '"abc"'.as_bytes()))
    assert_false(etag_strong_eq('W/"abc"'.as_bytes(), '"abc"'.as_bytes()))
    assert_true(etag_weak_eq('W/"abc"'.as_bytes(), '"abc"'.as_bytes()))
    assert_false(etag_weak_eq('w/"abc"'.as_bytes(), '"abc"'.as_bytes()))
    assert_equal(weaken_etag('"abc"'.as_bytes()), Bytes.from_static('W/"abc"'))

    var ch = HeaderMap()
    ch.append(HeaderId.IF_NONE_MATCH, '"x", W/"abc"')
    assert_true(if_none_match_matches(ch, '"abc"'.as_bytes()))
    ch.append(HeaderId.IF_MATCH, 'W/"abc"')
    assert_false(if_match_matches(ch, '"abc"'.as_bytes()))
    ch.insert(HeaderId.IF_RANGE, '"abc"')
    assert_true(if_range_matches(ch, '"abc"'.as_bytes(), UInt64(100)))
    ch.insert(HeaderId.IF_RANGE, 'W/"abc"')
    assert_false(if_range_matches(ch, '"abc"'.as_bytes(), UInt64(100)))
    ch.insert(HeaderId.IF_RANGE, "Sun, 06 Nov 1994 08:49:37 GMT")
    assert_true(if_range_matches(ch, '"abc"'.as_bytes(), UInt64(784111777)))
    assert_false(if_range_matches(ch, '"abc"'.as_bytes(), UInt64(784111778)))

    # Accept-Encoding / Content-Encoding / MediaType
    var eh = HeaderMap()
    eh.append(HeaderId.ACCEPT_ENCODING, "gzip;q=0.5, br;q=0.9, zstd;q=0")
    assert_equal(
        select_accept_encoding(
            eh,
            allow_gzip=True,
            allow_deflate=True,
            allow_br=True,
            allow_zstd=True,
        ),
        "br",
    )
    eh.append(HeaderId.CONTENT_ENCODING, "gzip, br")
    var ce_toks = parse_content_encoding_tokens(eh)
    assert_equal(len(ce_toks), 2)
    assert_equal(ce_toks[0], Bytes.from_static("gzip"))
    assert_equal(ce_toks[1], Bytes.from_static("br"))

    var mt = parse_media_type(
        'Application/JSON; charset="utf-8"; version=2'.as_bytes()
    )
    assert_equal(mt.essence, Bytes.from_static("application/json"))
    assert_equal(mt.param("charset").value(), Bytes.from_static("utf-8"))
    assert_equal(mt.param("version").value(), Bytes.from_static("2"))

    # Cookie (RFC 6265 / 6265bis)
    var ck = Cookie(
        name=String("__Host-sid"),
        value=String("tok123"),
        http_only=True,
        secure=True,
        same_site=Optional(SameSite.Strict),
        path=Optional(String("/")),
        max_age=Optional(Int64(3600)),
    )
    var set_hdr = ck.to_set_cookie_bytes()
    var ck2 = Cookie.parse_set_cookie(set_hdr.as_span())
    assert_equal(ck2, ck)

    var bad_ck = Cookie(
        name=String("a"),
        value=String("b"),
        secure=False,
        same_site=Optional(SameSite.None_),
    )
    var bad_ck_err = False
    try:
        bad_ck.validate()
    except err:
        bad_ck_err = err.code == HttpErrorCode.INVALID_HEADER_VALUE
    assert_true(bad_ck_err)

    var cpairs = parse_cookie_header('a=1; b="two"; c=3'.as_bytes())
    assert_equal(len(cpairs), 3)
    assert_equal(cpairs[0].name, Bytes.from_static("a"))
    assert_equal(cpairs[0].value, Bytes.from_static("1"))
    assert_equal(cpairs[1].name, Bytes.from_static("b"))
    assert_equal(cpairs[1].value, Bytes.from_static("two"))
    assert_equal(cpairs[2].name, Bytes.from_static("c"))
    assert_equal(cpairs[2].value, Bytes.from_static("3"))


struct _BodyChanProdArg(Deinitable, Movable):
    var tx: BodySender

    def __init__(out self, var tx: BodySender):
        self.tx = tx^

    def into_sender(deinit self) -> BodySender:
        return self.tx^


def _body_chan_producer(
    mut io: FiberIo[SimProactor], var arg: _BodyChanProdArg
) raises:
    var tx = arg^.into_sender()
    tx.send_data(io, Bytes.from_static("c1-"))
    tx.send_data(io, Bytes.from_static("c2-"))
    tx.send_data(io, Bytes.from_static("c3-"))
    tx.send_data(io, Bytes.from_static("c4"))
    var tr = HeaderMap()
    tr.append("x-sum", "ok")
    tx.send_trailers(io, tr^)
    tx.close()


def test_body_channel_backpressure_trailers_fail_and_peer_stop() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        # 1. Bounded capacity=2 backpressure + trailers
        var tx, body = BodyChannel.open(io, capacity=2)
        var grp = IoGroup.for_io(io)
        grp.spawn(io, _BodyChanProdArg(tx^), _body_chan_producer)

        var bs_opt = body.take_stream()
        var bs = bs_opt.unsafe_take()
        var out = bs.collect_bytes(io)
        assert_equal(out, Bytes.from_static("c1-c2-c3-c4"))
        assert_equal(
            bs.trailers().value()[].get("x-sum").value(),
            Bytes.from_static("ok"),
        )
        _ = grp^.wait_all(io)

        # 2. try_next_chunk + non-blocking fail() propagation
        var tx2, body2 = BodyChannel.open(io, capacity=4)
        var bs2_opt = body2.take_stream()
        var bs2 = bs2_opt.unsafe_take()
        var st_wb, _ = bs2.try_next_chunk()
        assert_equal(st_wb, TRY_CHUNK_WOULD_BLOCK)
        assert_true(tx2.try_send_data(Bytes.from_static("hello")))
        var st_d, tc_out = bs2.try_next_chunk()
        assert_equal(st_d, TRY_CHUNK_DATA)
        assert_equal(tc_out, Bytes.from_static("hello"))
        tx2.fail(HttpError.simple(HttpErrorCode.TIMEOUT, "boom"))
        var got_fail = False
        try:
            _ = bs2.next_chunk(io)
        except err:
            got_fail = err.code == HttpErrorCode.TIMEOUT
        assert_true(got_fail)

        # 3. Dropping/aborting consumer triggers is_closed() + peer_stop_token()
        var tx3, body3 = BodyChannel.open(io, capacity=2)
        var peer_tok = tx3.peer_stop_token()
        assert_false(tx3.is_closed())
        assert_false(peer_tok.stop_requested())
        _ = body3^
        assert_true(tx3.is_closed())
        assert_true(peer_tok.stop_requested())
        _ = tx3^

        # 4. Parent StopSource firing triggers peer_stop_token() + is_closed()
        var p_ss = StopSource()
        var tx4, body4 = BodyChannel.open(
            io, capacity=2, stop_token=p_ss.token()
        )
        var p_peer_tok = tx4.peer_stop_token()
        assert_false(tx4.is_closed())
        assert_false(p_peer_tok.stop_requested())
        _ = p_ss.request_stop(io.worker())
        assert_true(tx4.is_closed())
        assert_true(p_peer_tok.stop_requested())
        _ = body4^
        _ = tx4^
        _ = p_ss^

        # 5. Consumer next_chunk timeout aborts BodyChannel & fires peer_stop_token()
        var tx5, body5 = BodyChannel.open(io, capacity=2)
        var peer_tok5 = tx5.peer_stop_token()
        var bs5_opt = body5.take_stream()
        var bs5 = bs5_opt.unsafe_take()
        var got_to5 = False
        try:
            _ = bs5.next_chunk(io, timeout=Optional(Duration.ms(10)))
        except err:
            got_to5 = err.code == HttpErrorCode.TIMEOUT
        assert_true(got_to5)
        assert_true(tx5.is_closed())
        assert_true(peer_tok5.stop_requested())
        _ = bs5^
        _ = tx5^

        # 6. HeaderMap remove promotes overflow entries into MaybeUninit inline slots
        var hm_prom = HeaderMap()
        for idx in range(16):
            if idx == 3 or idx == 13:
                hm_prom.append(HeaderId.X_ACCEL_BUFFERING, "yes")
            else:
                hm_prom.append(
                    String("x-custom-", idx),
                    String("v", idx),
                )
        assert_equal(len(hm_prom), 16)
        assert_equal(hm_prom.remove(HeaderId.X_ACCEL_BUFFERING), 2)
        assert_equal(len(hm_prom), 14)
        var hm_moved = hm_prom^
        var hm_copied = hm_moved.copy()
        assert_equal(len(hm_copied), 14)
        assert_equal(
            hm_copied.get("x-custom-15").value(), Bytes.from_static("v15")
        )
        assert_equal(
            hm_copied.get("x-custom-0").value(), Bytes.from_static("v0")
        )
        _ = hm_moved^
        _ = hm_copied^

    _ = sim_run(_entry, seed=101, strict_fds=True)


@fieldwise_init
struct _CapTagInt(Copyable, Deinitable, Movable, Send):
    var val: Int


@fieldwise_init
struct _CapTagStr(Copyable, Deinitable, Movable, Send):
    var val: String


def test_extensions_upgrade_capture_soundness_and_non_send() raises:
    comptime assert conforms_to(Extensions, Send), "Extensions must be Send"
    comptime assert not conforms_to(
        _ExtensionsUpgradeCapture, Send
    ), "_ExtensionsUpgradeCapture must NOT be Send"
    comptime assert not conforms_to(
        _ExtensionsUpgradeCapture, Copyable
    ), "_ExtensionsUpgradeCapture must NOT be Copyable"

    # 1. Unique reclaim after Extensions owner drops: recovers inserted values
    var ext = Extensions()
    var cap = ext._create_upgrade_capture()
    _ = ext.insert(_CapTagInt(42))
    _ = ext.insert(_CapTagStr(String("upgraded")))
    _ = ext^
    var recovered = cap^.try_into_unique_extensions()
    assert_equal(recovered.len(), 2)
    assert_equal(recovered.get[_CapTagInt]().value()[].val, 42)
    assert_equal(recovered.get[_CapTagStr]().value()[].val, "upgraded")
    _ = recovered^

    # 2. Non-unique fallback when Extensions owner is still alive: returns empty
    #    Extensions without aliasing, and original Extensions remains intact.
    var ext2 = Extensions()
    var cap2 = ext2._create_upgrade_capture()
    _ = ext2.insert(_CapTagInt(99))
    var not_unique = cap2^.try_into_unique_extensions()
    assert_true(not_unique.is_empty())
    assert_equal(ext2.len(), 1)
    assert_equal(ext2.get[_CapTagInt]().value()[].val, 99)
    _ = ext2.insert(_CapTagStr(String("still-owned")))
    assert_equal(ext2.get[_CapTagStr]().value()[].val, "still-owned")
    _ = not_unique^
    _ = ext2^


def test_slab_and_write_buf_peak_shrink_and_steady_state_zero_alloc() raises:
    # 1. ConnReadSlab shrinks back to slab_size after oversized growth when idle
    var slab = ConnReadSlab(
        slab_size=4096,
        min_read_chunk=1024,
        max_retained_capacity=8192,
    )
    assert_equal(slab.capacity(), 4096)
    slab.prepare_read(32768)
    assert_true(slab.capacity() >= 32768)
    slab.commit_read(16384)
    slab.consume(16384)
    assert_equal(slab.readable_len(), 0)
    # Next idle prepare_read shrinks back to baseline slab_size
    slab.prepare_read()
    assert_equal(slab.capacity(), 4096)

    # Retained slice prevents premature shrink until slice drops
    slab.prepare_read(32768)
    slab.commit_read(32768)
    var held = slab.split_to(32768)
    assert_equal(slab.readable_len(), 0)
    assert_false(slab.shrink_if_oversized())
    _ = held^
    assert_true(slab.shrink_if_oversized())
    assert_equal(slab.capacity(), 4096)

    # 2. ConnWriteBuf shrinks back to scratch_size after oversized write
    var wbuf = ConnWriteBuf(
        scratch_size=4096,
        chain_capacity=8,
        max_retained_scratch=16384,
    )
    assert_equal(wbuf.scratch.capacity(), 4096)
    wbuf.prepare_scratch(32768)
    for _ in range(256):
        wbuf.scratch.extend(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .as_bytes()
        )
    assert_true(wbuf.scratch.capacity() >= 16384)
    wbuf.finish_scratch_into_chain()
    wbuf.reset_after_write()
    assert_equal(wbuf.scratch.capacity(), 4096)

    # 3. Steady-state small messages hit alloc_spy == 0 (no spurious shrink/alloc)
    var spy = AllocSpy()
    var msg = Bytes.from_static("hello steady state payload 0123456789")
    for _ in range(16):
        slab.prepare_read(len(msg))
        slab.writable_span().unsafe_subspan(
            offset=0, length=len(msg)
        ).copy_from(msg.as_span())
        slab.commit_read(len(msg))
        var part = slab.split_to(len(msg))
        wbuf.scratch.extend(part.as_span())
        wbuf.finish_scratch_into_chain()
        wbuf.reset_after_write()
        _ = part^

    if spy.active:
        spy.reset()

    for _ in range(200):
        slab.prepare_read(len(msg))
        slab.writable_span().unsafe_subspan(
            offset=0, length=len(msg)
        ).copy_from(msg.as_span())
        slab.commit_read(len(msg))
        var part = slab.split_to(len(msg))
        wbuf.scratch.extend(part.as_span())
        wbuf.finish_scratch_into_chain()
        wbuf.reset_after_write()
        _ = part^

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != 0 or tcnt != 0:
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            (
                "ConnReadSlab/ConnWriteBuf steady-state after shrink must hit"
                " alloc_spy == 0"
            ),
        )
        assert_equal(tcnt, UInt64(0))
    _ = wbuf^
    _ = slab^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
