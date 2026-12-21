# Perno-WS (`perno_ws`)

**Optional RFC 6455 / RFC 7692 / RFC 8441 WebSocket engine & client sibling package for [Perno-HTTP](../README.md).**

`perno-ws` (`0.2.0`) lives in the `perno_ws/` subdirectory of `perno-http`. Core `perno-http` remains **100% free** of WebSocket and compression dependencies, and `perno-ws` uses only [`perno-compress`](../perno_compress/README.md)'s pure-Mojo pooled DEFLATE — incurring **zero `libzstd` or `libbrotli` `dlopen` overhead** at runtime.

## Features

- **Unified RFC 6455 `WebSocket` over HTTP/1.1 & HTTP/2:** Runs over both H1 `101 Switching Protocols` (`UpgradedIo`) and RFC 8441 H2 Extended CONNECT (`H2StreamIo`), with full-duplex split halves (`into_split(io)` -> `WsReadHalf`, `WsWriteHalf`) preserving RFC 6455 `auto_pong`/`CLOSE`-echo semantics, linear `ClosingWebSocket`/`ClosingWsReadHalf`/`ClosingWsWriteHalf` RAII guards, and SIMD XOR masking.
- **RFC 7692 `permessage-deflate`:** Pure-Mojo pooled DEFLATE (`no_context_takeover = True` by default), fragment-aware decompression bomb limits (`WsConfig.max_message_bytes`), and strict `RSV1` validation.
- **Virtual-Clock `WsHeartbeat`:** Periodic ping/pong liveness driven strictly by `io.io_now_ns()` — 100% deterministic under `SimProactor` DST.
- **Dual-Transport `WsClient` / `ws_connect`:** Supports `H1_ONLY`, `H2_ONLY`, and `H2_THEN_H1` (probes peer `SETTINGS_ENABLE_CONNECT_PROTOCOL` over TLS 1.3 ALPN `h2` with automatic HTTP/1.1 fallback).

## Installation

Add `perno-ws` alongside `perno-http` and `perno-compress` in your `pixi.toml` (`mojo ==1.3.0`):

```toml
[workspace]
name = "my-ws-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.0" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.0", subdirectory = "perno_compress" }
perno-ws = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.0", subdirectory = "perno_ws" }
```

## Quickstart

Connect to a WebSocket endpoint with `permessage-deflate` enabled and automatic HTTP/2 -> HTTP/1.1 transport fallback:

```mojo
from perno import FiberIo, run
from perno_ws import (
    PerMessageDeflateConfig,
    WsClient,
    WsClientConfig,
    WsCloseCode,
    WsConfig,
    WsTransportMode,
)


def main() raises:
    def _chat(mut io: FiberIo[]) raises -> Bool:
        var cfg = WsClientConfig(
            ws=WsConfig(
                permessage_deflate=PerMessageDeflateConfig.default_enabled()
            ),
            transport_mode=WsTransportMode.H2_THEN_H1,
        )
        var cli = WsClient(cfg^)
        var ws = cli.connect(io, String("wss://echo.example.com/ws"))
        ws.send_text(io, "hello perno-ws")
        if case .some(reply) = ws.recv(io):
            print(reply.as_text())
        ws^.close(io, WsCloseCode.NORMAL, "bye")
        return True

    _ = run(_chat)
```

For server-side upgrades, validate handshakes with `validate_h1_ws_upgrade` (HTTP/1.1 `UpgradeHandler` + `WebSocket.from_upgraded`) or enable `ServerConfig.h2.enable_connect_protocol = True` with `validate_h2_ws_connect` + `WebSocket.from_h2_stream(H2StreamIo.from_server_parts(...), ...)` (see [docs/server.md](../docs/server.md#5-rfc-8441-http2-extended-connect-h2extendedconnectprotocol--h2streamio)).

## API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `23 <= 35` gated)* | `perno_ws` | `WebSocket`, `ClosingWebSocket`, `WebSocketHandle`, `WsReadHalf`, `ClosingWsReadHalf`, `WsReadHalfHandle`, `WsWriteHalf`, `ClosingWsWriteHalf`, `WsWriteHalfHandle`, `WsClient`, `WsClientConfig`, `ws_connect`, `WsTransportMode`, `WsConfig`, `WsMessage`, `PerMessageDeflateConfig`, `NegotiatedPerMessageDeflate`, `WsHeartbeat`, `WsHeartbeatConfig`, `WsCloseCode`, `WsError`, `WsErrorCode`, `PERNO_WS_VERSION` |
| **Tier 2** *(Systems Interface)* | `perno_ws.spi` | `WsFrameCodec`, `WsCodecError`, `WsTransport`/`WsReadTransport`/`WsWriteTransport`, `WsServerHandshake`, `validate_h1_ws_upgrade`, `validate_h2_ws_connect`, `sha1`/`base64_*`/`compute_ws_accept`, `permessage-deflate` header parsers & formatters |

## See Also

- [Perno-HTTP README](../README.md) · [Perno-Compress README](../perno_compress/README.md) · [Compatibility & Packaging](../docs/compatibility.md) · [Contributing & Test Commands](../CONTRIBUTING.md) · [Security Policy](../SECURITY.md) · [Apache-2.0 License](../LICENSE)
