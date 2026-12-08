"""Comprehensive M1 unit & `alloc_spy == 0` tests for `perno_http` core primitives."""

from std.collections import List, Span
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys import size_of
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno import Duration, FiberIo, SockAddr, TcpStream, sim_run
from perno.bytes import Bytes, BytesMut
from perno.core.error import IoError
from perno.core.traits import Send
from perno.proactor import SimProactor
from perno_tls import MaybeTlsStream
from perno_tls.error import TlsError
from perno_http.body import (
    H1_STEP_EOF,
    H1_STEP_EVENT,
    H1_STEP_NEED_MORE,
    Body,
    BodyEvent,
    BodyStream,
    H2BodySlot,
)
from perno_http.connection_info import ArcConnectionInfo, ConnectionInfo
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.extensions import Extensions
from perno_http.headers import HeaderEntry, HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request, RequestBuilder
from perno_http.response import Response, ResponseBuilder
from perno_http.slab import ConnReadSlab, ConnWriteBuf
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_http.version import Version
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
    var drops: Optional[MutPointer[Int, MutUntrackedOrigin]]

    def __init__(
        out self,
        value: Int,
        drops: Optional[MutPointer[Int, MutUntrackedOrigin]] = None,
    ):
        self.value = value
        self.drops = drops

    def __deinit__(deinit self):
        if case .some(p) = self.drops:
            p[] += 1


struct _ExtB(Deinitable, Movable, Send):
    """Identical field layout to `_ExtA` to verify no LLVM ICF key collision."""

    var value: Int
    var drops: Optional[MutPointer[Int, MutUntrackedOrigin]]

    def __init__(
        out self,
        value: Int,
        drops: Optional[MutPointer[Int, MutUntrackedOrigin]] = None,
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
    var dp = Pointer(to=drop_count).unsafe_origin_cast[MutUntrackedOrigin]()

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

        def _on_consume(ctx: MutOpaquePointer[MutUntrackedOrigin], n: Int):
            ctx.unsafe_bitcast[Int]()[] += n

        def _on_abort(ctx: MutOpaquePointer[MutUntrackedOrigin]):
            ctx.unsafe_bitcast[Bool]()[] = True

        var slot = H2BodySlot.allocate(
            capacity=4,
            ctx=Pointer(to=consumed_total)
            .unsafe_origin_cast[MutUntrackedOrigin]()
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
            .unsafe_origin_cast[MutUntrackedOrigin]()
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
    state: MutOpaquePointer[MutUntrackedOrigin],
    slab: MutPointer[ConnReadSlab, MutUntrackedOrigin],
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
            MutUntrackedOrigin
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

        def _srv_abort(ctx: MutOpaquePointer[MutUntrackedOrigin]):
            _ = ctx

        var srv_bs = BodyStream.from_h1_server(
            stream_ptr,
            Pointer(to=srv_slab).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=srv_phase)
            .unsafe_origin_cast[MutUntrackedOrigin]()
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

        def _cli_eof(ctx: MutOpaquePointer[MutUntrackedOrigin]):
            ctx.unsafe_bitcast[Int]()[unsafe_offset=1] += 1

        def _cli_drop(ctx: MutOpaquePointer[MutUntrackedOrigin], was_eof: Bool):
            if was_eof:
                ctx.unsafe_bitcast[Int]()[unsafe_offset=2] += 1

        var cli_bs = BodyStream.from_h1_client(
            stream_ptr,
            Pointer(to=cli_slab).unsafe_origin_cast[MutUntrackedOrigin](),
            cli_state.unsafe_ptr()
            .unsafe_origin_cast[MutUntrackedOrigin]()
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


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
