# Perno-WS (`perno_ws`)

**Perno-WS** (`perno-ws 0.2.0`) is the **optional, opt-in** RFC 6455 / RFC 7692 / RFC 8441 WebSocket protocol engine and client sibling package for [**Perno-HTTP**](../README.md), living in the `perno_ws/` subdirectory of the `perno-http` monorepo.

Core `perno-http` stays **100% free** of WebSocket framing and compression dependencies, while `perno-ws` uses only `perno_compress`'s pure-Mojo pooled DEFLATE (`RawDeflateStreamEncoder`/`RawDeflateStreamDecoder`) — incurring **zero `libzstd` / `libbrotli` `dlopen` overhead** at runtime.

---

## Highlights

- **Unified RFC 6455 `WebSocket` over HTTP/1.1 & HTTP/2:**
  - Works identically over HTTP/1.1 `101 Switching Protocols` (`WebSocket.from_upgraded(upgraded^, ...)`) and RFC 8441 HTTP/2 Extended CONNECT streams (`WebSocket.from_h2_stream(stream^, ...)`).
  - Full-duplex split halves via `var rx, tx = ws^.into_split(io)` (`WsReadHalf`, `WsWriteHalf`) for concurrent reader/writer fibers.
  - SIMD-accelerated XOR payload masking, strict UTF-8 validation (`1007`), reserved-bit / control-frame / fragmentation enforcement (`1002`), RFC 6455 §7.4.2 wire close-code validation, post-`Close` data suppression, bounded `close()` handshake timeout, and colocated `sha1`/`base64` handshake helpers (`perno_ws.spi`).
- **RFC 7692 `permessage-deflate` Extension (Pure-Mojo Pooled DEFLATE):**
  - Default `no_context_takeover = True` (`PerMessageDeflateConfig`), with full client/server parameter negotiation (`client_no_context_takeover`, `server_no_context_takeover`, `client_max_window_bits`, `server_max_window_bits`).
  - Bounds total decompressed message size across fragments to `WsConfig.max_message_bytes` (`16 MiB` default) to prevent compressed-message memory bombs, and rejects `RSV1=1` frames with `1002 Protocol Error` whenever `permessage-deflate` was not negotiated.
- **Virtual-Clock `WsHeartbeat` Keepalive:**
  - `WsHeartbeat` (`WsHeartbeatConfig`: `interval`, `timeout`, `max_missed_pongs`) drives periodic `PING` frames and tracks `PONG` liveness strictly against `io.io_now_ns()` — **100% deterministic under `SimProactor` DST**.
- **Dual-Transport `WsClient` / `ws_connect`:**
  - `WsTransportMode.H1_ONLY`: HTTP/1.1 `101 Switching Protocols` via `ClientConnection.send_upgrade(...)` (preserving parser prebuf bytes).
  - `WsTransportMode.H2_ONLY`: RFC 8441 HTTP/2 Extended CONNECT (`:protocol = websocket`) via `H2ClientConn.open_extended_connect(...)` over `wss://` (TLS 1.3 ALPN `h2`) or `h2c`.
  - `WsTransportMode.H2_THEN_H1`: Probes peer `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` over HTTP/2 and cleanly falls back to HTTP/1.1 `101` (rejecting unintended ALPN `h2` on the fallback redial).

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `17 <= 35` gated)* | `perno_ws` | `PERNO_WS_VERSION`, `WsError`, `WsErrorCode`, `WsCloseCode`, `WsConfig`, `WsMessage`, `PerMessageDeflateConfig`, `NegotiatedPerMessageDeflate`, `WebSocket`, `WsReadHalf`, `WsWriteHalf`, `WsHeartbeatConfig`, `WsHeartbeat`, `WsTransportMode`, `WsClientConfig`, `WsClient`, `ws_connect` |
| **Tier 2** *(Systems Interface)* | `perno_ws.spi` | `WsFrameCodec`, `WsCodecError`, `WsTransport`, `WsReadTransport`, `WsWriteTransport`, `WsServerHandshake`, `validate_h1_ws_upgrade`, `validate_h2_ws_connect`, `WS_OPCODE_*`, `WS_GUID`, `sha1`, `base64_encode`, `base64_decode`, `compute_ws_accept`, `validate_ws_key`, `format_client_permessage_deflate_offer`, `format_server_permessage_deflate_response`, `negotiate_server_permessage_deflate`, `parse_server_permessage_deflate_response` |

---

## Installation (`pixi-build-mojo`)

Opt in by adding `perno-ws` alongside `perno-http` and `perno-compress` pinned to the exact same commit SHA:

```toml
[workspace]
name = "my-ws-app"
version = "0.2.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120805"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_compress" }
perno-ws = { git = "https://github.com/IbarraSamuel/perno-http", rev = "<commit-sha>", subdirectory = "perno_ws" }
```

---

## Quickstart

### Client (`WsClient`) & Server over `SimProactor` (H1 `101` + `permessage-deflate`)

```mojo
from std.testing import assert_equal, assert_true

from perno import (
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    sim_run,
)
from perno.service import Service
from perno.spi import Io, SimProactor
from perno_http import (
    Body,
    DateCache,
    HttpError,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradeHandler,
    UpgradedIo,
    Version,
)
from perno_ws import (
    PerMessageDeflateConfig,
    WebSocket,
    WsClient,
    WsClientConfig,
    WsCloseCode,
    WsConfig,
    WsTransportMode,
)
from perno_ws.spi import WsServerHandshake, validate_h1_ws_upgrade


@fieldwise_init
struct WsHandshakeSvc(Copyable, Deinitable, Movable, Service):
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
        var deflate_cfg = PerMessageDeflateConfig.default_enabled()
        var hs: WsServerHandshake
        try:
            hs = validate_h1_ws_upgrade(
                req.method, req.version, req.headers, deflate_cfg
            )
        except:
            _ = req^
            return Response.with_status(StatusCode.BAD_REQUEST)
        var resp_hdrs = hs.build_response_headers()
        _ = req.extensions.insert(hs^)
        return Response(
            status=StatusCode.SWITCHING_PROTOCOLS,
            version=Version.HTTP_1_1,
            headers=resp_hdrs^,
            body=Body.empty(),
        )


@fieldwise_init
struct WsEchoUpgrade(Copyable, Deinitable, Movable, UpgradeHandler):
    def on_upgrade[
        I: Io
    ](
        mut self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        var deflate_cfg = PerMessageDeflateConfig.default_enabled()
        var hs = req.extensions.get[WsServerHandshake]().value()
        var neg = hs[].negotiated_deflate
        _ = req^
        _ = resp^
        var ws = WebSocket.from_upgraded(
            upgraded^,
            config=WsConfig(permessage_deflate=deflate_cfg),
            stop_token=stop_token,
            is_server=True,
            negotiated_deflate=neg,
        )
        while True:
            var msg_opt = ws.recv_with(io, None, stop_token)
            guard case .some(msg) = msg_opt else:
                break
            if msg.is_text():
                ws.send_text(io, String("echo:", msg.as_text()))
        ws^.close(io, WsCloseCode.NORMAL, "")


struct SrvArgs(Deinitable, Movable):
    var listener: TcpListener
    var tok: StopToken

    def __init__(out self, var listener: TcpListener, tok: StopToken):
        self.listener = listener^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, StopToken]:
        return (self.listener^, self.tok^)


def _run_server(mut io: FiberIo[SimProactor], var args: SrvArgs) raises:
    var listener, tok = args^.into_parts()
    var srv = HttpServer(ServerConfig())
    var svc = WsHandshakeSvc()
    var dc = DateCache()
    srv.serve_listener(
        io, listener^, svc, dc, WsEchoUpgrade(), stop_token=tok
    )


def main() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var port = listener.local_addr().port()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(io, SrvArgs(listener^, stop_src.token()), _run_server)

        var deflate_cfg = PerMessageDeflateConfig.default_enabled()
        var cli = WsClient(
            WsClientConfig(
                ws=WsConfig(permessage_deflate=deflate_cfg),
                transport_mode=WsTransportMode.H1_ONLY,
            )
        )
        var ws = cli.connect(io, String("ws://127.0.0.1:", port, "/chat"))
        ws.send_text(io, "hello perno-ws")
        var reply = ws.recv(io)
        assert_true(Bool(reply))
        assert_equal(reply.unsafe_value().as_text(), "echo:hello perno-ws")
        ws^.close(io, WsCloseCode.NORMAL, "bye")

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        return True

    assert_true(sim_run(_entry, seed=42, strict_fds=True).into_value())
```

For RFC 8441 HTTP/2 Extended CONNECT WebSockets, enable `h2.enable_connect_protocol = True` on `ServerConfig.h2`, validate with `validate_h2_ws_connect(req, ...)` in your `Service`, wrap the server stream in `WebSocket.from_h2_stream(H2StreamIo.from_server_parts(...), ...)`, and set `WsTransportMode.H2_ONLY` or `WsTransportMode.H2_THEN_H1` on `WsClientConfig`.

---

## Build & Verification Commands (from Repo Root)

```bash
pixi run -e ws test-ws            # Prelude, RFC 6455 codec, RFC 7692 permessage-deflate, WsHeartbeat DST, H1+H2 WsClient, alloc_spy == 0
pixi run -e ws test-ws-alloc-spy  # Strict alloc_spy == 0 steady-state codec & permessage-deflate gate
pixi run -e ws test-ws-asan       # ASan + UBSan
pixi run -e ws test-ws-tsan       # TSan concurrent split-half & H2 stream WebSockets
pixi run -e ws test-ws-mojoc      # Isolated precompiled perno_ws.mojoc consumer (mojo run + -O3)
pixi run -e ws test-ws-pixi-build # Fresh temp pixi-build-mojo consumer workspace
```
