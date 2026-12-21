"""RFC 6455 & RFC 7692 raw wire vectors and live Python-stdlib loopback interop tests."""

from std.collections import Array, List, Span
from std.os import remove
from std.os.path import exists
from std.subprocess import run
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from perno import Duration, FiberIo, RuntimeConfig
from perno.bytes import BytesMut
from perno.sched import RuntimeApp
from perno.spi import Proactor, Runtime, with_default_runtime
from perno_ws import (
    PerMessageDeflateConfig,
    WsClient,
    WsClientConfig,
    WsCloseCode,
    WsConfig,
    WsErrorCode,
    WsTransportMode,
)
from perno_ws.spi import (
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_TEXT,
    WsFrameCodec,
)


def test_rfc6455_section_5_7_and_autobahn_wire_vectors() raises:
    # 1. RFC 6455 §5.7: Single-frame unmasked text message "Hello" (server -> client)
    var unmasked_hello: Array[UInt8, 7] = [
        0x81,
        0x05,
        0x48,
        0x65,
        0x6C,
        0x6C,
        0x6F,
    ]
    var c_cli = WsFrameCodec(config=WsConfig(), is_server=False)
    c_cli.feed(Span(unmasked_hello))
    var m1 = c_cli.next_message().value().copy()
    assert_true(m1.is_text())
    assert_equal(m1.as_text(), "Hello")

    # 2. RFC 6455 §5.7: Single-frame masked text message "Hello" (client -> server)
    var masked_hello: Array[UInt8, 11] = [
        0x81,
        0x85,
        0x37,
        0xFA,
        0x21,
        0x3D,
        0x7F,
        0x9F,
        0x4D,
        0x51,
        0x58,
    ]
    var c_srv = WsFrameCodec(config=WsConfig(), is_server=True)
    c_srv.feed(Span(masked_hello))
    var m2 = c_srv.next_message().value().copy()
    assert_true(m2.is_text())
    assert_equal(m2.as_text(), "Hello")

    # 3. RFC 6455 §5.7: Fragmented unmasked text message "Hel" + "lo"
    var frag_hel: Array[UInt8, 5] = [0x01, 0x03, 0x48, 0x65, 0x6C]
    var frag_lo: Array[UInt8, 4] = [0x80, 0x02, 0x6C, 0x6F]
    c_cli.feed(Span(frag_hel))
    assert_false(Bool(c_cli.next_message()))
    c_cli.feed(Span(frag_lo))
    var m3 = c_cli.next_message().value().copy()
    assert_true(m3.is_text())
    assert_equal(m3.as_text(), "Hello")

    # 4. RFC 6455 §5.7: Unmasked Ping & Masked Pong "Hello"
    var unmasked_ping: Array[UInt8, 7] = [
        0x89,
        0x05,
        0x48,
        0x65,
        0x6C,
        0x6C,
        0x6F,
    ]
    c_cli.feed(Span(unmasked_ping))
    var mp = c_cli.next_message().value().copy()
    assert_true(mp.is_ping())
    assert_equal(String(from_utf8_lossy=mp.data.as_span()), "Hello")

    var masked_pong: Array[UInt8, 11] = [
        0x8A,
        0x85,
        0x37,
        0xFA,
        0x21,
        0x3D,
        0x7F,
        0x9F,
        0x4D,
        0x51,
        0x58,
    ]
    c_srv.feed(Span(masked_pong))
    var mpo = c_srv.next_message().value().copy()
    assert_true(mpo.is_pong())
    assert_equal(String(from_utf8_lossy=mpo.data.as_span()), "Hello")

    # 5. RFC 6455 §5.7: 256-byte (16-bit len) and 65536-byte (64-bit len) binary messages
    var bin256 = List[UInt8](capacity=260)
    bin256.append(0x82)  # FIN | BINARY
    bin256.append(0x7E)  # 16-bit extended length
    bin256.append(0x01)
    bin256.append(0x00)  # 256
    for i in range(256):
        bin256.append(UInt8(i & 0xFF))
    c_cli.feed(Span(bin256))
    var mb256 = c_cli.next_message().value().copy()
    assert_true(mb256.is_binary())
    assert_equal(len(mb256.data), 256)
    assert_equal(mb256.data[0], UInt8(0))
    assert_equal(mb256.data[255], UInt8(255))

    var bin65536 = List[UInt8](capacity=65546)
    bin65536.append(0x82)  # FIN | BINARY
    bin65536.append(0x7F)  # 64-bit extended length
    bin65536.append(0x00)
    bin65536.append(0x00)
    bin65536.append(0x00)
    bin65536.append(0x00)
    bin65536.append(0x00)
    bin65536.append(0x01)
    bin65536.append(0x00)
    bin65536.append(0x00)  # 65536
    for i in range(65536):
        bin65536.append(UInt8((i * 7) & 0xFF))
    c_cli.feed(Span(bin65536))
    var mb65k = c_cli.next_message().value().copy()
    assert_true(mb65k.is_binary())
    assert_equal(len(mb65k.data), 65536)
    assert_equal(mb65k.data[12345], UInt8((12345 * 7) & 0xFF))

    # 6. Autobahn UTF-8: valid 4-byte emoji split mid-codepoint across 3 fragments
    # "🚀" = F0 9F 9A 80
    var mk: Array[UInt8, 4] = [0xAA, 0x55, 0x11, 0xEE]
    var f1: Array[UInt8, 2] = [0xF0, 0x9F]
    var f2: Array[UInt8, 1] = [0x9A]
    var f3: Array[UInt8, 1] = [0x80]
    var w_emoji = BytesMut(capacity=64)
    WsFrameCodec.encode_frame(
        w_emoji, False, WS_OPCODE_TEXT, Span(f1), Optional(mk.copy())
    )
    WsFrameCodec.encode_frame(
        w_emoji, False, WS_OPCODE_CONTINUATION, Span(f2), Optional(mk.copy())
    )
    WsFrameCodec.encode_frame(
        w_emoji, True, WS_OPCODE_CONTINUATION, Span(f3), Optional(mk.copy())
    )
    c_srv.feed(w_emoji.as_span())
    var me = c_srv.next_message().value().copy()
    assert_true(me.is_text())
    assert_equal(me.as_text(), "🚀")

    # 7. Autobahn invalid UTF-8 vectors (overlong, surrogate, >U+10FFFF, truncated) -> 1007
    var bad_u1: Array[UInt8, 2] = [0xC0, 0xAF]  # overlong '/'
    var bad_u2: Array[UInt8, 3] = [0xED, 0xA0, 0x80]  # UTF-16 surrogate U+D800
    var bad_u3: Array[UInt8, 4] = [0xF4, 0x90, 0x80, 0x80]  # > U+10FFFF
    var bad_u4: Array[UInt8, 2] = [0xE2, 0x82]  # truncated 3-byte
    for case_idx in range(4):
        var bw = BytesMut(capacity=32)
        if case_idx == 0:
            WsFrameCodec.encode_frame(
                bw, True, WS_OPCODE_TEXT, Span(bad_u1), None
            )
        elif case_idx == 1:
            WsFrameCodec.encode_frame(
                bw, True, WS_OPCODE_TEXT, Span(bad_u2), None
            )
        elif case_idx == 2:
            WsFrameCodec.encode_frame(
                bw, True, WS_OPCODE_TEXT, Span(bad_u3), None
            )
        else:
            WsFrameCodec.encode_frame(
                bw, True, WS_OPCODE_TEXT, Span(bad_u4), None
            )
        var tc = WsFrameCodec(config=WsConfig(), is_server=False)
        tc.feed(bw.as_span())
        var failed = False
        try:
            _ = tc.next_message()
        except err:
            assert_equal(err.close_code, WsCloseCode.INVALID_PAYLOAD)
            failed = True
        assert_true(failed)

    # 8. Non-minimal 16-bit and 64-bit length encodings -> 1002 PROTOCOL_ERROR
    var nonmin16: Array[UInt8, 4] = [0x82, 0x7E, 0x00, 0x7D]  # 125 in 16-bit
    var tc16 = WsFrameCodec(config=WsConfig(), is_server=False)
    tc16.feed(Span(nonmin16))
    var rej16 = False
    try:
        _ = tc16.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        rej16 = True
    assert_true(rej16)

    var nonmin64: Array[UInt8, 10] = [
        0x82,
        0x7F,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0xFF,
        0xFF,
    ]  # 65535 in 64-bit
    var tc64 = WsFrameCodec(config=WsConfig(), is_server=False)
    tc64.feed(Span(nonmin64))
    var rej64 = False
    try:
        _ = tc64.next_message()
    except err:
        assert_equal(err.close_code, WsCloseCode.PROTOCOL_ERROR)
        rej64 = True
    assert_true(rej64)


comptime _PY_WS_INTEROP_SERVER: StaticString = """
import base64, hashlib, socket, struct, sys, zlib

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def recv_exact(conn, n):
    out = bytearray()
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise EOFError("unexpected EOF")
        out.extend(chunk)
    return bytes(out)

def read_frame(conn):
    b0, b1 = recv_exact(conn, 2)
    fin = (b0 & 0x80) != 0
    rsv1 = (b0 & 0x40) != 0
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    assert masked, "client frame MUST be masked"
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(conn, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4)
    raw = recv_exact(conn, length)
    payload = bytes(raw[i] ^ mask[i & 3] for i in range(length))
    return fin, rsv1, opcode, payload

def send_frame(conn, fin, opcode, payload, rsv1=False):
    b0 = (0x80 if fin else 0) | (0x40 if rsv1 else 0) | (opcode & 0x0F)
    n = len(payload)
    if n <= 125:
        hdr = bytes([b0, n])
    elif n <= 65535:
        hdr = struct.pack("!BBH", b0, 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, 127, n)
    conn.sendall(hdr + payload)

def handshake(conn):
    buf = b""
    while b"\\r\\n\\r\\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise EOFError("eof during handshake")
        buf += chunk
    lines = buf.split(b"\\r\\n\\r\\n")[0].decode("latin1").split("\\r\\n")
    hdrs = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    key = hdrs["sec-websocket-key"].encode("ascii")
    accept = base64.b64encode(hashlib.sha1(key + GUID).digest()).decode("ascii")
    use_deflate = "permessage-deflate" in hdrs.get("sec-websocket-extensions", "")
    resp = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {accept}",
        "Sec-WebSocket-Protocol: interop.v1",
    ]
    if use_deflate:
        resp.append(
            "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover"
        )
    conn.sendall(("\\r\\n".join(resp) + "\\r\\n\\r\\n").encode("ascii"))
    return use_deflate

def decompress_msg(data):
    d = zlib.decompressobj(-15)
    return d.decompress(data + b"\\x00\\x00\\xff\\xff") + d.flush()

def compress_msg(data):
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    out = c.compress(data) + c.flush(zlib.Z_SYNC_FLUSH)
    assert out.endswith(b"\\x00\\x00\\xff\\xff")
    return out[:-4]

port_file = sys.argv[1]
status_file = sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(4)
port = srv.getsockname()[1]
with open(port_file, "w") as f:
    f.write(str(port))

try:
    # Session 1: UTF-8, 16-bit/64-bit lengths, RFC 7692 deflate, fragmented + interleaved PING
    conn1, _ = srv.accept()
    conn1.settimeout(10.0)
    use_def = handshake(conn1)
    assert use_def, "expected permessage-deflate"

    # 1a. UTF-8 echo (possibly compressed)
    fin, rsv1, op, pl = read_frame(conn1)
    assert fin and op == 1
    msg = decompress_msg(pl) if rsv1 else pl
    assert msg == "Hello, 世界 🚀 from perno_ws!".encode("utf-8")
    send_frame(conn1, True, 1, compress_msg(b"py-echo:" + msg), rsv1=True)

    # 1b. 70000-byte binary frame (64-bit length encoding!)
    fin, rsv1, op, pl = read_frame(conn1)
    assert fin and op == 2
    raw_big = decompress_msg(pl) if rsv1 else pl
    assert len(raw_big) == 70000
    assert raw_big[0] == 0x2A and raw_big[69999] == 0x2A
    send_frame(conn1, True, 2, raw_big[:1000], rsv1=False)

    # 1c. Server sends 2-fragment text with interleaved PING -> client must auto-pong!
    send_frame(conn1, False, 1, b"frag-part-1-", rsv1=False)
    send_frame(conn1, True, 9, b"py-ping-1", rsv1=False)
    send_frame(conn1, True, 0, b"frag-part-2", rsv1=False)

    fin, rsv1, op, pl = read_frame(conn1)
    assert fin and not rsv1 and op == 10 and pl == b"py-ping-1", f"expected PONG py-ping-1, got op={op} pl={pl}"

    # 1d. Expect client Close(1000) and echo it back
    fin, rsv1, op, pl = read_frame(conn1)
    assert fin and op == 8 and struct.unpack("!H", pl[:2])[0] == 1000
    send_frame(conn1, True, 8, struct.pack("!H", 1000))
    conn1.close()

    # Session 2: Split full-duplex PING auto-pong & peer-initiated CLOSE echo
    conn2, _ = srv.accept()
    conn2.settimeout(10.0)
    _ = handshake(conn2)
    send_frame(conn2, True, 9, b"split-py-ping")
    fin, rsv1, op, pl = read_frame(conn2)
    assert fin and not rsv1 and op == 10 and pl == b"split-py-ping", f"expected split PONG, got op={op} pl={pl}"
    send_frame(conn2, True, 8, struct.pack("!H", 1000) + b"py-done")
    fin, rsv1, op, pl = read_frame(conn2)
    assert fin and op == 8 and struct.unpack("!H", pl[:2])[0] == 1000
    conn2.close()

    with open(status_file, "w") as f:
        f.write("OK")
except Exception as e:
    with open(status_file, "w") as f:
        f.write(f"ERR:{e}")
    raise
finally:
    srv.close()
"""


struct _PyInteropApp(RuntimeApp):
    comptime Result = Bool

    def __init__(out self):
        pass

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            var port_str = open("/tmp/perno_ws_py_interop_port.txt", "r").read()
            var port = UInt16(Int(port_str.strip()))
            var protos = List[String]()
            protos.append(String("interop.v1"))
            var def_cfg = PerMessageDeflateConfig(
                enabled=True, min_compress_bytes=16
            )
            var cli = WsClient(
                WsClientConfig(
                    ws=WsConfig(
                        auto_pong=True,
                        permessage_deflate=def_cfg,
                    ),
                    transport_mode=WsTransportMode.H1_ONLY,
                    protocols=protos^,
                )
            )
            var url = String("ws://127.0.0.1:", port, "/interop")

            # Session 1: UTF-8 + deflate + 70KB binary + fragmented + interleaved PING
            var ws1 = cli.connect(io, url)
            assert_true(ws1.is_deflate_enabled())
            assert_equal(ws1.protocol().value(), "interop.v1")

            ws1.send_text(io, "Hello, 世界 🚀 from perno_ws!")
            var r1 = ws1.recv(io).value().copy()
            assert_true(r1.is_text())
            assert_equal(r1.as_text(), "py-echo:Hello, 世界 🚀 from perno_ws!")

            var big = List[UInt8](capacity=70000)
            big.resize(70000, UInt8(0x2A))
            ws1.send_binary(io, Span(big))
            var r2 = ws1.recv(io).value().copy()
            assert_true(r2.is_binary())
            assert_equal(len(r2.data), 1000)

            var r3 = ws1.recv(io).value().copy()
            assert_true(r3.is_ping())
            assert_equal(String(from_utf8_lossy=r3.data.as_span()), "py-ping-1")

            var r4 = ws1.recv(io).value().copy()
            assert_true(r4.is_text())
            assert_equal(r4.as_text(), "frag-part-1-frag-part-2")
            ws1^.close(io, WsCloseCode.NORMAL, "ok")

            # Session 2: Split full-duplex auto_pong + close-echo verified by Python peer!
            var ws2 = cli.connect(io, url)
            var rh, wh = ws2^.into_split(io)
            with rh^.closing(io) as r:
                with wh^.closing(io) as w:
                    _ = w.is_h2()
                    var sp_ping = r.recv(io).value().copy()
                    assert_true(sp_ping.is_ping())
                    assert_equal(
                        String(from_utf8_lossy=sp_ping.data.as_span()),
                        "split-py-ping",
                    )
                    var sp_close = r.recv(io).value().copy()
                    assert_true(sp_close.is_close())
                    assert_equal(sp_close.close_code, WsCloseCode.NORMAL)
                    assert_equal(sp_close.close_reason, "py-done")
            return True

        return rt.run_fiber(_entry)


def _rm_quiet(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def test_rfc6455_python_stdlib_loopback_interop() raises:
    var script_path = String("/tmp/perno_ws_py_interop_srv.py")
    var port_path = String("/tmp/perno_ws_py_interop_port.txt")
    var status_path = String("/tmp/perno_ws_py_interop_status.txt")
    var pid_path = String("/tmp/perno_ws_py_interop_pid.txt")
    _rm_quiet(script_path)
    _rm_quiet(port_path)
    _rm_quiet(status_path)
    _rm_quiet(pid_path)

    try:
        with open(script_path, "w") as f:
            f.write(String(_PY_WS_INTEROP_SERVER))

        # Launch background Python stdlib RFC 6455 server and wait briefly for port file
        var launch_out = run(
            String(
                t"python3 {script_path} {port_path} {status_path} >/dev/null"
                t" 2>&1 & echo $! > {pid_path}; for i in $(seq 1 100); do if ["
                t" -s {port_path} ]; then cat {port_path}; exit 0; fi; sleep"
                t" 0.02; done; exit 1"
            )
        )
        var port = UInt16(Int(launch_out.strip()))
        assert_true(port > 0)

        var app = _PyInteropApp()
        assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))

        # Wait for Python server to finish verifying peer frames and write status_file
        var status = run(
            String(
                t"for i in $(seq 1 100); do if [ -s {status_path} ]; then cat"
                t" {status_path}; exit 0; fi; sleep 0.02; done; echo TIMEOUT"
            )
        ).strip()
        assert_equal(
            status, "OK", String(t"Python interop server status: {status}")
        )
    finally:
        if exists(pid_path):
            try:
                _ = run(
                    String(
                        t"kill $(cat {pid_path}) 2>/dev/null || true; wait"
                        t" $(cat {pid_path}) 2>/dev/null || true"
                    )
                )
            except:
                pass
        _rm_quiet(script_path)
        _rm_quiet(port_path)
        _rm_quiet(status_path)
        _rm_quiet(pid_path)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
