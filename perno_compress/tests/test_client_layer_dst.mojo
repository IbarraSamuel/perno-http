"""Deterministic Simulation Testing (DST) for `DecompressionClientLayer` on `SimProactor` (`strict_fds=True`).

Verifies:
  1. `Accept-Encoding: zstd, br, gzip, deflate` automatic injection (and preservation when set).
  2. Transparent decompression over both `Body.full` and multi-chunk streaming `BodyChannel`
     across `zstd`, `br`, `gzip`, `deflate`, and `identity`.
  3. Stacked `Content-Encoding: gzip, zstd` (2 layers) over `Body.full` AND streaming `BodyChannel`.
  4. Rejection of > `max_encoding_layers` (3 layers) and streaming decompression bombs mid-stream.
  5. Stripping of `Content-Encoding` and `Content-Length`, plus `204 No Content` passthrough.
  6. End-to-end `HttpServer` <-> linear `HttpClient | DecompressionClientLayer()` over
     `SimProactor` TCP (`strict_fds=True`, zero FD/fiber leaks).
"""

from std.collections import List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    FiberIo,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Io, IoGroup, Proactor, Send, SimProactor
from perno_http import (
    Body,
    BodyChannel,
    ClientBuilder,
    DateCache,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpErrorCode,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_http.spi import BodySender
from perno_compress import (
    ContentEncoding,
    DecompressionClientLayer,
    DecompressionLimits,
    compress,
)


def _sample_body() -> Bytes:
    var bm = BytesMut(capacity=8192)
    var line = (
        "perno_compress DecompressionClientLayer streaming verification payload"
        " 0123456789!\n"
    )
    for _ in range(96):
        bm.extend(line.as_bytes())
    return bm^.freeze()


struct _MockCompressedService(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var mode: Int
    var saw_accept: MutPointer[String, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        mode: Int,
        saw_accept: MutPointer[String, MutUnsafeUntrackedOrigin],
    ):
        self.mode = mode
        self.saw_accept = saw_accept

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        if case .some(ae) = req.headers.get_span(HeaderId.ACCEPT_ENCODING):
            self.saw_accept[] = String(from_utf8_lossy=ae)
        else:
            self.saw_accept[] = String("")

        var plain = _sample_body()
        var resp = Response(status=StatusCode.OK)

        # Modes 0..4: Body.full for zstd/br/gzip/deflate/identity
        # Mode 5: Body.full stacked "gzip, zstd"
        # Mode 6: Body.full stacked 3 layers "gzip, br, zstd" (must fail)
        # Mode 7: 204 No Content with Content-Encoding
        # Mode 10..13: Streaming BodyChannel for zstd/br/gzip/deflate
        # Mode 14: Streaming BodyChannel stacked "gzip, zstd"
        # Mode 15: Streaming BodyChannel decompression bomb (256 KiB zeros)
        if self.mode == 7:
            resp.status = StatusCode.NO_CONTENT
            resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
            return resp^

        if self.mode == 4:
            resp.headers.append(HeaderId.CONTENT_ENCODING, "identity")
            resp.body = Body.full(plain^)
            return resp^

        var wire: Bytes
        var ce_val: StaticString
        try:
            if self.mode == 0 or self.mode == 10:
                wire = compress(ContentEncoding.ZSTD, plain.as_span())
                ce_val = "zstd"
            elif self.mode == 1 or self.mode == 11:
                wire = compress(ContentEncoding.BROTLI, plain.as_span())
                ce_val = "br"
            elif self.mode == 2 or self.mode == 12:
                wire = compress(ContentEncoding.GZIP, plain.as_span())
                ce_val = "gzip"
            elif self.mode == 3 or self.mode == 13:
                wire = compress(ContentEncoding.DEFLATE, plain.as_span())
                ce_val = "deflate"
            elif self.mode == 5 or self.mode == 14:
                var inner_gz = compress(ContentEncoding.GZIP, plain.as_span())
                wire = compress(ContentEncoding.ZSTD, inner_gz.as_span())
                ce_val = "gzip, zstd"
            elif self.mode == 6:
                var l1 = compress(ContentEncoding.GZIP, plain.as_span())
                var l2 = compress(ContentEncoding.BROTLI, l1.as_span())
                wire = compress(ContentEncoding.ZSTD, l2.as_span())
                ce_val = "gzip, br, zstd"
            else:
                var zeros = List[UInt8]()
                zeros.resize(256 * 1024, UInt8(0))
                wire = compress(ContentEncoding.ZSTD, Span(zeros))
                ce_val = "zstd"
        except cerr:
            raise cerr.to_http_error()

        resp.headers.append(HeaderId.CONTENT_ENCODING, ce_val)
        resp.headers.append(HeaderId.CONTENT_LENGTH, String(len(wire)))

        if self.mode < 10:
            resp.body = Body.full(wire^)
            return resp^

        # Emit wire bytes in small chunks over BodyChannel (with trailers!)
        var tx, body = BodyChannel.open(io, capacity=32)
        var off = 0
        var total = len(wire)
        while off < total:
            var step = 64 if off + 64 <= total else total - off
            var piece = wire.slice(off, off + step)
            _ = tx.try_send_data(piece^)
            off += step
        var tr = HeaderMap()
        tr.append("x-stream-trailer", "ok")
        tx.send_trailers(io, tr^)
        tx.close()
        resp.body = body^
        return resp^


def test_client_layer_full_streaming_stacked_and_bombs_sim() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var expected = _sample_body()
        var saw_ae = String("")
        var saw_ptr = Pointer(to=saw_ae).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        # 1. Body.full across zstd, br, gzip, deflate, identity, stacked (gzip, zstd)
        var full_modes = [0, 1, 2, 3, 4, 5]
        for mi in range(len(full_modes)):
            var m = full_modes[mi]
            var svc = (
                _MockCompressedService(m, saw_ptr) | DecompressionClientLayer()
            )
            var resp = svc.call(io, Request.get("/full"), StopToken())
            assert_equal(saw_ae, "zstd, br, gzip, deflate")
            if m != 4:
                assert_false(resp.headers.contains(HeaderId.CONTENT_ENCODING))
                assert_false(resp.headers.contains(HeaderId.CONTENT_LENGTH))
            var body = resp.take_body().collect(io)
            assert_equal(body, expected)
            svc.on_shard_shutdown(io)

        # 2. Preserve caller-specified Accept-Encoding
        var svc_ae = (
            _MockCompressedService(2, saw_ptr) | DecompressionClientLayer()
        )
        var custom_req = Request.get("/custom-ae")
        custom_req.headers.append(HeaderId.ACCEPT_ENCODING, "gzip")
        var r_ae = svc_ae.call(io, custom_req^, StopToken())
        assert_equal(saw_ae, "gzip")
        assert_equal(r_ae.take_body().collect(io), expected)
        svc_ae.on_shard_shutdown(io)

        # 3. 204 No Content passthrough
        var svc_204 = (
            _MockCompressedService(7, saw_ptr) | DecompressionClientLayer()
        )
        var r_204 = svc_204.call(io, Request.get("/204"), StopToken())
        assert_equal(r_204.status, StatusCode.NO_CONTENT)
        assert_true(r_204.headers.contains(HeaderId.CONTENT_ENCODING))
        svc_204.on_shard_shutdown(io)

        # 4. > max_encoding_layers (3 layers) rejected
        var svc_3 = (
            _MockCompressedService(6, saw_ptr) | DecompressionClientLayer()
        )
        var saw_3_err = False
        try:
            _ = svc_3.call(io, Request.get("/3layers"), StopToken())
        except HttpError as err:
            assert_equal(err.code, HttpErrorCode.COMPRESSION_ERROR)
            saw_3_err = True
        assert_true(saw_3_err)
        svc_3.on_shard_shutdown(io)

        # 5. Streaming BodyChannel across zstd, br, gzip, deflate, stacked (gzip, zstd)
        var stream_modes = [10, 11, 12, 13, 14]
        for mi in range(len(stream_modes)):
            var m = stream_modes[mi]
            var svc = (
                _MockCompressedService(m, saw_ptr) | DecompressionClientLayer()
            )
            var resp = svc.call(io, Request.get("/stream"), StopToken())
            assert_false(resp.headers.contains(HeaderId.CONTENT_ENCODING))
            assert_false(resp.headers.contains(HeaderId.CONTENT_LENGTH))
            assert_true(resp.body.is_stream())
            var stream_opt = resp.body.take_stream()
            var stream = stream_opt.unsafe_take()
            var assembled = BytesMut(capacity=len(expected))
            while True:
                var chunk_opt = stream.next_chunk(io)
                if not chunk_opt:
                    break
                assembled.extend(chunk_opt.unsafe_take().as_span())
            assert_equal(assembled^.freeze(), expected)
            var tr_opt = stream.take_trailers()
            assert_true(Bool(tr_opt))
            assert_equal(
                String(
                    from_utf8_lossy=tr_opt.value()
                    .get("x-stream-trailer")
                    .value()
                    .as_span()
                ),
                "ok",
            )
            svc.on_shard_shutdown(io)

        # 6. Streaming decompression bomb fails cleanly over BodyChannel
        var svc_bomb = _MockCompressedService(
            15, saw_ptr
        ) | DecompressionClientLayer(
            DecompressionLimits(
                max_output_bytes=16 * 1024 * 1024,
                max_expansion_ratio=100,
                ratio_floor_bytes=65536,
            )
        )
        var resp_bomb = svc_bomb.call(io, Request.get("/bomb"), StopToken())
        var saw_bomb = False
        try:
            _ = resp_bomb.take_body().collect(io)
        except err:
            assert_equal(err.code, HttpErrorCode.BODY_TOO_LARGE)
            saw_bomb = True
        assert_true(saw_bomb)
        svc_bomb.on_shard_shutdown(io)

        return True

    assert_true(sim_run(_entry, seed=42, strict_fds=True).into_value())


@fieldwise_init
struct _CompressedServerSvc(Copyable, Deinitable, Movable, Send, Service):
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
        var plain = _sample_body()
        var path = String(from_utf8_lossy=req.uri.path_span())
        var enc = ContentEncoding.ZSTD
        if path == "/br":
            enc = ContentEncoding.BROTLI
        elif path == "/gzip":
            enc = ContentEncoding.GZIP
        elif path == "/deflate":
            enc = ContentEncoding.DEFLATE

        var wire: Bytes
        try:
            wire = compress(enc, plain.as_span())
        except cerr:
            raise cerr.to_http_error()

        var resp = Response(status=StatusCode.OK, body=Body.full(wire^))
        resp.headers.append(HeaderId.CONTENT_ENCODING, enc.as_static_string())
        return resp^


struct _SrvArg(Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[_CompressedServerSvc, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[_CompressedServerSvc, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _srv_entry[P: Proactor](mut io: FiberIo[P], var a: _SrvArg) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        tok,
        usable_stack_bytes=256 * 1024,
    )


def test_linear_http_client_wrapped_with_decompression_layer_sim() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var expected = _sample_body()
        var srv = HttpServer(ServerConfig())
        var svc = _CompressedServerSvc()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()

        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SrvArg(
                Pointer(to=srv).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_entry[SimProactor],
            usable_stack_bytes=256 * 1024,
        )

        # Wrap linear `HttpClient` (not Deinitable!) directly with `DecompressionClientLayer()`!
        var raw_cli = ClientBuilder().http1_only().build_local(io)
        var cli = raw_cli^ | DecompressionClientLayer()
        try:
            var paths = ["/zstd", "/br", "/gzip", "/deflate"]
            for i in range(len(paths)):
                var url = String("http://127.0.0.1:", addr.port(), paths[i])
                var req = Request(
                    method=Method.GET,
                    uri=Uri.parse(Bytes.copy_from(url.as_bytes())),
                )
                var resp = cli.call(io, req^, StopToken())
                assert_equal(resp.status, StatusCode.OK)
                assert_false(resp.headers.contains(HeaderId.CONTENT_ENCODING))
                assert_false(resp.headers.contains(HeaderId.CONTENT_LENGTH))
                var got = resp.take_body().collect(io)
                assert_equal(got, expected)
            cli.wait_streams(io)
            cli^.into_inner().close(io)
        except err:
            cli.wait_streams(io)
            cli^.into_inner().close(io)
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=77, strict_fds=True).into_value())


struct _EdgeCaseService(Copyable, Deinitable, Movable, Send, Service):
    """Mock service exercising HEAD, 206/Range, empty CE stream, mid-stream corrupt, and stalled stream.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    # Modes:
    #   1: HEAD response (200, CE=gzip, CL=1234, empty body)
    #   2: HEAD response (200, CE=x-unknown, CL=99, empty body)
    #   3: Non-HEAD 200 with Body.empty() and unknown CE=x-unknown
    #   4: 206 Partial Content with CE=gzip + raw non-gzip partial bytes
    #   5: 200 OK with CE=gzip + raw non-gzip bytes (for Range request passthrough)
    #   10..13: Empty streamed BodyChannel (0 wire bytes) with CE=zstd/br/gzip/deflate + trailer
    #   20: Mid-stream corrupt gzip (valid first chunk, corrupt second chunk)
    #   21: Mid-stream truncated zstd (first half of frame, then EOF)
    #   30: Stalled open stream (never sends anything until dropped) -> stores tx in `stalled_tx_out`
    #   31: Partial valid gzip stream that pauses mid-frame -> stores tx in `stalled_tx_out`
    var mode: Int
    var saw_accept: MutPointer[String, MutUnsafeUntrackedOrigin]
    var stalled_tx_out: Optional[
        MutPointer[Optional[BodySender], MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        mode: Int,
        saw_accept: MutPointer[String, MutUnsafeUntrackedOrigin],
        stalled_tx_out: Optional[
            MutPointer[Optional[BodySender], MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self.mode = mode
        self.saw_accept = saw_accept
        self.stalled_tx_out = stalled_tx_out

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        if case .some(ae) = req.headers.get_span(HeaderId.ACCEPT_ENCODING):
            self.saw_accept[] = String(from_utf8_lossy=ae)
        else:
            self.saw_accept[] = String("")

        var resp = Response(status=StatusCode.OK)
        if self.mode == 1:
            resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
            resp.headers.append(HeaderId.CONTENT_LENGTH, "1234")
            return resp^
        if self.mode == 2:
            resp.headers.append(HeaderId.CONTENT_ENCODING, "x-unknown-head")
            resp.headers.append(HeaderId.CONTENT_LENGTH, "99")
            return resp^
        if self.mode == 3:
            resp.headers.append(HeaderId.CONTENT_ENCODING, "x-unknown-empty")
            return resp^
        if self.mode == 4:
            resp.status = StatusCode.PARTIAL_CONTENT
            resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
            resp.headers.append(HeaderId.CONTENT_LENGTH, "12")
            resp.body = Body.full(Bytes.copy_from("PARTIAL-RAW!".as_bytes()))
            return resp^
        if self.mode == 5:
            resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
            resp.headers.append(HeaderId.CONTENT_LENGTH, "12")
            resp.body = Body.full(Bytes.copy_from("RANGE-200!!?".as_bytes()))
            return resp^

        if self.mode >= 10 and self.mode <= 13:
            var ce: StaticString = "zstd"
            if self.mode == 11:
                ce = "br"
            elif self.mode == 12:
                ce = "gzip"
            elif self.mode == 13:
                ce = "deflate"
            resp.headers.append(HeaderId.CONTENT_ENCODING, ce)
            var tx, body = BodyChannel.open(io, capacity=4)
            var tr = HeaderMap()
            tr.append("x-empty-trailer", "yes")
            tx.send_trailers(io, tr^)
            tx.close()
            resp.body = body^
            return resp^

        if self.mode == 20:
            # Valid gzip prefix followed by corrupt garbage mid-stream
            var plain = _sample_body()
            var wire: Bytes
            try:
                wire = compress(ContentEncoding.GZIP, plain.as_span())
            except cerr:
                raise cerr.to_http_error()
            resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
            var tx, body = BodyChannel.open(io, capacity=8)
            var half = len(wire) // 2
            _ = tx.try_send_data(wire.slice(0, half))
            var garbage = BytesMut(capacity=64)
            for i in range(64):
                garbage.push(UInt8((i * 73 + 0xA5) & 0xFF))
            _ = tx.try_send_data(garbage^.freeze())
            tx.close()
            resp.body = body^
            return resp^

        if self.mode == 21:
            # Truncated zstd frame mid-stream (EOF before frame ends)
            var plain = _sample_body()
            var wire: Bytes
            try:
                wire = compress(ContentEncoding.ZSTD, plain.as_span())
            except cerr:
                raise cerr.to_http_error()
            resp.headers.append(HeaderId.CONTENT_ENCODING, "zstd")
            var tx, body = BodyChannel.open(io, capacity=8)
            _ = tx.try_send_data(wire.slice(0, len(wire) // 2))
            tx.close()
            resp.body = body^
            return resp^

        if self.mode == 30:
            # Stalled upstream stream: producer blocks in in_stream.next_chunk
            resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
            var tx, body = BodyChannel.open(io, capacity=4)
            if case .some(out_p) = self.stalled_tx_out:
                out_p[] = Optional(tx^)
            else:
                tx.close()
            resp.body = body^
            return resp^

        # Mode 31: sends partial valid gzip stream (decodes >0 bytes) then stalls open
        var big_plain = BytesMut(capacity=16384)
        var line = "chunked-shutdown-test-payload-0123456789abcdef!\n"
        for _ in range(300):
            big_plain.extend(line.as_bytes())
        var wire31: Bytes
        try:
            wire31 = compress(ContentEncoding.GZIP, big_plain.as_span())
        except cerr:
            raise cerr.to_http_error()
        resp.headers.append(HeaderId.CONTENT_ENCODING, "gzip")
        var tx31, body31 = BodyChannel.open(io, capacity=8)
        # Send first ~80% so gzip produces output chunks, then stall before trailer
        _ = tx31.try_send_data(wire31.slice(0, (len(wire31) * 4) // 5))
        if case .some(out_p) = self.stalled_tx_out:
            out_p[] = Optional(tx31^)
        else:
            tx31.close()
        resp.body = body31^
        return resp^


def test_client_layer_head_range_empty_corrupt_and_shutdown_sim() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var saw_ae = String("")
        var saw_ptr = Pointer(to=saw_ae).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        # 1. HEAD responses pass through untouched (known AND unknown CE, preserving CE & CL)
        var svc_h1 = _EdgeCaseService(1, saw_ptr) | DecompressionClientLayer()
        var head_req1 = Request(
            method=Method.HEAD,
            uri=Uri.parse(Bytes.copy_from("/head-gz".as_bytes())),
        )
        var r_h1 = svc_h1.call(io, head_req1^, StopToken())
        assert_true(r_h1.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_true(r_h1.headers.contains(HeaderId.CONTENT_LENGTH))
        assert_equal(len(r_h1.take_body().collect(io)), 0)
        svc_h1.on_shard_shutdown(io)

        var svc_h2 = _EdgeCaseService(2, saw_ptr) | DecompressionClientLayer()
        var head_req2 = Request(
            method=Method.HEAD,
            uri=Uri.parse(Bytes.copy_from("/head-unk".as_bytes())),
        )
        var r_h2 = svc_h2.call(io, head_req2^, StopToken())
        assert_true(r_h2.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_true(r_h2.headers.contains(HeaderId.CONTENT_LENGTH))
        assert_equal(len(r_h2.take_body().collect(io)), 0)
        svc_h2.on_shard_shutdown(io)

        # 2. Empty non-HEAD body with unknown CE passes through (empty check runs before parse)
        var svc_emp = _EdgeCaseService(3, saw_ptr) | DecompressionClientLayer()
        var r_emp = svc_emp.call(io, Request.get("/empty-unk"), StopToken())
        assert_true(r_emp.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_equal(len(r_emp.take_body().collect(io)), 0)
        svc_emp.on_shard_shutdown(io)

        # 3. 206 Partial Content and Range requests pass through untouched
        var svc_206 = _EdgeCaseService(4, saw_ptr) | DecompressionClientLayer()
        var range_req = Request.get("/partial")
        range_req.headers.append(HeaderId.RANGE, "bytes=0-11")
        var r_206 = svc_206.call(io, range_req^, StopToken())
        assert_equal(saw_ae, "")  # Accept-Encoding not auto-injected on Range
        assert_equal(r_206.status, StatusCode.PARTIAL_CONTENT)
        assert_true(r_206.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_true(r_206.headers.contains(HeaderId.CONTENT_LENGTH))
        assert_equal(
            String(from_utf8_lossy=r_206.take_body().collect(io).as_span()),
            "PARTIAL-RAW!",
        )

        # 206 even without Range header passes through untouched
        var r_206_norng = svc_206.call(
            io, Request.get("/partial2"), StopToken()
        )
        assert_equal(r_206_norng.status, StatusCode.PARTIAL_CONTENT)
        assert_true(r_206_norng.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_equal(
            String(
                from_utf8_lossy=r_206_norng.take_body().collect(io).as_span()
            ),
            "PARTIAL-RAW!",
        )
        svc_206.on_shard_shutdown(io)

        # Range request with 200 OK also passes through untouched
        var svc_rng200 = (
            _EdgeCaseService(5, saw_ptr) | DecompressionClientLayer()
        )
        var rng_req2 = Request.get("/range-200")
        rng_req2.headers.append(HeaderId.RANGE, "bytes=0-11")
        var r_rng200 = svc_rng200.call(io, rng_req2^, StopToken())
        assert_true(r_rng200.headers.contains(HeaderId.CONTENT_ENCODING))
        assert_equal(
            String(from_utf8_lossy=r_rng200.take_body().collect(io).as_span()),
            "RANGE-200!!?",
        )
        svc_rng200.on_shard_shutdown(io)

        # 4. Streamed body with Content-Encoding but 0 wire bytes yields empty body cleanly
        var empty_modes = [10, 11, 12, 13]
        for mi in range(len(empty_modes)):
            var svc_es = (
                _EdgeCaseService(empty_modes[mi], saw_ptr)
                | DecompressionClientLayer()
            )
            var r_es = svc_es.call(
                io, Request.get("/empty-stream"), StopToken()
            )
            assert_false(r_es.headers.contains(HeaderId.CONTENT_ENCODING))
            assert_true(r_es.body.is_stream())
            var es_opt = r_es.body.take_stream()
            var es_stream = es_opt.unsafe_take()
            var c_opt = es_stream.next_chunk(io)
            assert_false(Bool(c_opt))
            var tr_opt = es_stream.take_trailers()
            assert_true(Bool(tr_opt))
            assert_equal(
                String(
                    from_utf8_lossy=tr_opt.value()
                    .get("x-empty-trailer")
                    .value()
                    .as_span()
                ),
                "yes",
            )
            svc_es.on_shard_shutdown(io)

        # 5. Already-stopped StopToken raises cancellation error (NOT empty body with CE/CL)
        var svc_stop = (
            _MockCompressedService(12, saw_ptr) | DecompressionClientLayer()
        )
        var pre_stop = StopSource()
        _ = pre_stop.request_stop(io.worker())
        var saw_pre_stop = False
        try:
            _ = svc_stop.call(io, Request.get("/stopped"), pre_stop.token())
        except err:
            assert_equal(err.code, HttpErrorCode.STOPPED)
            saw_pre_stop = True
        assert_true(
            saw_pre_stop,
            "already-stopped token must raise HttpErrorCode.STOPPED",
        )
        svc_stop.on_shard_shutdown(io)

        # 6. Mid-stream corrupt body and mid-stream truncation surface as errors (NOT EOF)
        var corrupt_modes = [20, 21]
        for ci in range(len(corrupt_modes)):
            var svc_c = (
                _EdgeCaseService(corrupt_modes[ci], saw_ptr)
                | DecompressionClientLayer()
            )
            var r_c = svc_c.call(io, Request.get("/corrupt"), StopToken())
            var saw_c_err = False
            try:
                _ = r_c.take_body().collect(io)
            except err:
                assert_equal(err.code, HttpErrorCode.COMPRESSION_ERROR)
                saw_c_err = True
            assert_true(
                saw_c_err,
                (
                    "mid-stream corrupt/truncated body must raise"
                    " COMPRESSION_ERROR"
                ),
            )
            svc_c.on_shard_shutdown(io)

        # 7. Shutdown / wait_streams while producer is blocked in in_stream.next_chunk:
        #    - wait_streams MUST NOT hang (producer watches extra_stop)
        #    - consumer MUST receive HttpErrorCode.STOPPED, NOT clean EOF
        var stalled_tx: Optional[BodySender] = None
        var stalled_ptr = Pointer(to=stalled_tx).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_stall = (
            _EdgeCaseService(30, saw_ptr, Optional(stalled_ptr))
            | DecompressionClientLayer()
        )
        var r_stall = svc_stall.call(io, Request.get("/stall"), StopToken())
        # Trigger shutdown while upstream tx is still open and silent!
        svc_stall.wait_streams(io)
        var saw_stall_err = False
        try:
            _ = r_stall.take_body().collect(io)
        except err:
            assert_equal(err.code, HttpErrorCode.STOPPED)
            saw_stall_err = True
        assert_true(
            saw_stall_err,
            (
                "shutdown abort while blocked in next_chunk must surface as"
                " STOPPED error"
            ),
        )
        # Terminal service check: calling after wait_streams raises STOPPED
        var saw_terminal_err = False
        try:
            _ = svc_stall.call(io, Request.get("/after-wait"), StopToken())
        except err:
            assert_equal(err.code, HttpErrorCode.STOPPED)
            saw_terminal_err = True
        assert_true(
            saw_terminal_err,
            (
                "service after wait_streams must reject new streamed responses"
                " with STOPPED"
            ),
        )
        if stalled_tx:
            var tx_drop = stalled_tx.unsafe_take()
            tx_drop.close()

        # 8. Shutdown mid-transfer after consumer read initial decoded bytes -> STOPPED, NOT EOF
        var mid_tx: Optional[BodySender] = None
        var mid_ptr = Pointer(to=mid_tx).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_mid = (
            _EdgeCaseService(31, saw_ptr, Optional(mid_ptr))
            | DecompressionClientLayer()
        )
        var r_mid = svc_mid.call(io, Request.get("/mid-stall"), StopToken())
        var mid_opt = r_mid.body.take_stream()
        var mid_stream = mid_opt.unsafe_take()
        # Drain first decoded chunk (producer forwards partial output, then blocks on next_chunk)
        var first_chunk = mid_stream.next_chunk(io)
        assert_true(Bool(first_chunk))
        assert_true(len(first_chunk.unsafe_take()) > 0)
        # Now shut down while upstream still hasn't finished the gzip stream!
        svc_mid.wait_streams(io)
        var saw_mid_stop = False
        try:
            while True:
                var nxt = mid_stream.next_chunk(io)
                if not nxt:
                    break
        except err:
            assert_equal(err.code, HttpErrorCode.STOPPED)
            saw_mid_stop = True
        assert_true(
            saw_mid_stop,
            "mid-stream shutdown abort must raise STOPPED instead of clean EOF",
        )
        if mid_tx:
            var tx_drop2 = mid_tx.unsafe_take()
            tx_drop2.close()

        # 9. Decoder pooling reuse across repeated full & streaming responses on one service
        var expected = _sample_body()
        var svc_pool_zstd = (
            _MockCompressedService(10, saw_ptr) | DecompressionClientLayer()
        )
        for _ in range(4):
            var r_p = svc_pool_zstd.call(
                io, Request.get("/pool-zstd"), StopToken()
            )
            assert_equal(r_p.take_body().collect(io), expected)
        svc_pool_zstd.on_shard_shutdown(io)

        var svc_pool_br = (
            _MockCompressedService(1, saw_ptr) | DecompressionClientLayer()
        )
        for _ in range(4):
            var r_pb = svc_pool_br.call(
                io, Request.get("/pool-br"), StopToken()
            )
            assert_equal(r_pb.take_body().collect(io), expected)
        assert_equal(
            svc_pool_br.pooled_decoder_count(ContentEncoding.BROTLI),
            1,
            (
                "default DecompressionClientService must cap pooled Brotli"
                " decoders at 1"
            ),
        )
        svc_pool_br.on_shard_shutdown(io)

        # Custom pool cap (0) + lighter Brotli arena (512 KiB)
        var svc_br_light = _MockCompressedService(
            1, saw_ptr
        ) | DecompressionClientLayer(
            DecompressionLimits(),
            max_pooled_brotli_decoders=0,
            brotli_decoder_arena_bytes=512 * 1024,
        )
        var r_pbl = svc_br_light.call(
            io, Request.get("/pool-br-light"), StopToken()
        )
        assert_equal(r_pbl.take_body().collect(io), expected)
        assert_equal(
            svc_br_light.pooled_decoder_count(ContentEncoding.BROTLI),
            0,
            "max_pooled_brotli_decoders=0 must not retain Brotli decoders",
        )
        svc_br_light.on_shard_shutdown(io)

        return True

    assert_true(sim_run(_entry, seed=99, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
