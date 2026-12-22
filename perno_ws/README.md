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

## Split-Half Control-Frame Semantics & Linear Guards

### Full-Duplex `into_split(io)` & `_WsSplitWriteState`

Calling `var rh, wh = ws^.into_split(io)` splits a `WebSocket` (over either HTTP/1.1 `UpgradedIo` or HTTP/2 `H2StreamIo`) into `(WsReadHalf, WsWriteHalf)` coordinated through a shard-local, refcounted `_WsSplitWriteState` (slab-allocated via `io.io_shard_slab_ptr()` when available). `_WsSplitWriteState` guards the shared `WsWriteTransport`, transmit buffer, and outbound DEFLATE encoder with a fiber-cooperative `LocalMutex` (`write_mutex`) that honors `timeout` and `stop_token` and is never held across socket reads.

Split connections preserve the same RFC 6455 control-frame behavior as an unsplit `WebSocket`:

| Event on `WsReadHalf.recv` / `recv_with` | Behavior via `_WsSplitWriteState` |
| :--- | :--- |
| Incoming `PING` (`WsConfig.auto_pong = True`, default) | Acquires `write_mutex` (honoring `timeout` / `stop_token`), masks client frames (unmasked on server), and writes the matching `PONG` frame on the shared write transport before returning the `PING` `WsMessage`. |
| Incoming `CLOSE` | Marks `WsReadHalf` closed. If no `CLOSE` frame was already sent (`close_sent == False`), acquires `write_mutex` (bounded by `WsConfig.close_timeout`) and emits a best-effort `CLOSE` echo (`WsCloseCode.NORMAL` when the peer omitted a status code, otherwise echoing `msg.close_code`), setting `close_sent = True` so subsequent `WsWriteHalf` data sends fail with `WsErrorCode.CLOSED` and `WsWriteHalf.close_frame` becomes a no-op. |
| Protocol / codec error (`WsCodecError`, e.g. `1002`, `1007`, `1009`) | Marks `WsReadHalf` closed and emits a best-effort `CLOSE` frame carrying `err.close_code` via `_WsSplitWriteState` before raising `WsError`. |
| Coordinated teardown (`close`, `close_with`, `abort`, or drop) | `WsWriteHalf.close` / `close_with` / `abort` acquires `write_mutex`, takes and closes/aborts the write transport (forwarding `timeout` and `stop_token` on both H1 and H2), and marks `write_half_dropped = True`. If `WsWriteHalf` is dropped without calling `.close(io)` / `.abort(io)`, `WsReadHalf.close` / `close_with` / `abort` cleans up the orphaned write transport before releasing `_WsSplitWriteState`. |

Because `_WsSplitWriteState` synchronizes via a shard-local `LocalMutex`, `WsReadHalf` and `WsWriteHalf` are `!Send` and must be driven by concurrent fibers on the **same shard**.

### Linear (`not Deinitable`) Lifecycle Guards

`WebSocket`, `WsReadHalf`, and `WsWriteHalf` are `Deinitable` for convenient ownership transfer, and each provides `.closing(io)` returning a linear (`not Deinitable`) RAII guard whose abandonment is a **compile-time error**:

- `ws^.closing(io)` -> `ClosingWebSocket` (`with ws^.closing(io) as h:` yields `WebSocketHandle`; `__exit__` runs the bounded RFC 6455 close handshake honoring `WsConfig.close_timeout` and `WsConfig.close_drain_max_bytes`, or consume explicitly via `.close(code, reason)`, `.abort()`, or `.into_inner()`).
- `rh^.closing(io)` -> `ClosingWsReadHalf` (`with rh^.closing(io) as r:` yields `WsReadHalfHandle`; consume via `with`, `.close()`, `.close_with(timeout, stop_token)`, `.abort()`, or `.into_inner()`).
- `wh^.closing(io)` -> `ClosingWsWriteHalf` (`with wh^.closing(io) as w:` yields `WsWriteHalfHandle`; consume via `with`, `.close()`, `.close_with(timeout, stop_token)`, `.abort()`, or `.into_inner()`).

```mojo
from perno import FiberIo, run
from perno_ws import WsClient, WsClientConfig, WsCloseCode


def main() raises:
    def _split_and_guard(mut io: FiberIo[]) raises -> Bool:
        var cli = WsClient(WsClientConfig())
        var ws = cli.connect(io, String("wss://echo.example.com/ws"))

        # Linear guard on an unsplit WebSocket:
        var g = ws^.closing(io)
        with g^ as h:
            h.send_text(io, "ping-safe")
            if case .some(reply) = h.recv(io):
                print(reply.as_text_slice())
            # Unwrap when transitioning to split halves:
            var _ = h.is_h2()

        # Linear guards on split full-duplex halves (same shard):
        var ws2 = cli.connect(io, String("wss://echo.example.com/ws"))
        var rh, wh = ws2^.into_split(io)
        with rh^.closing(io) as r:
            with wh^.closing(io) as w:
                w.send_text(io, "hello split")
                if case .some(msg) = r.recv(io):
                    print(msg.as_text_slice())
                w.close_frame(io, WsCloseCode.NORMAL, "done")
        return True

    _ = run(_split_and_guard)
```

## API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `23 <= 35` gated)* | `perno_ws` | `WebSocket`, `ClosingWebSocket`, `WebSocketHandle`, `WsReadHalf`, `ClosingWsReadHalf`, `WsReadHalfHandle`, `WsWriteHalf`, `ClosingWsWriteHalf`, `WsWriteHalfHandle`, `WsClient`, `WsClientConfig`, `ws_connect`, `WsTransportMode`, `WsConfig`, `WsMessage`, `PerMessageDeflateConfig`, `NegotiatedPerMessageDeflate`, `WsHeartbeat`, `WsHeartbeatConfig`, `WsCloseCode`, `WsError`, `WsErrorCode`, `PERNO_WS_VERSION` |
| **Tier 2** *(Systems Interface)* | `perno_ws.spi` | `WsFrameCodec`, `WsCodecError`, `WsTransport`/`WsReadTransport`/`WsWriteTransport`, `WsServerHandshake`, `validate_h1_ws_upgrade`, `validate_h2_ws_connect`, `sha1`/`base64_*`/`compute_ws_accept`, `permessage-deflate` header parsers & formatters |

## See Also

- [Perno-HTTP README](../README.md) · [Perno-Compress README](../perno_compress/README.md) · [Compatibility & Packaging](../docs/compatibility.md) · [Contributing & Test Commands](../CONTRIBUTING.md) · [Security Policy](../SECURITY.md) · [Apache-2.0 License](../LICENSE)
