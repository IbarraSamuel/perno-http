# `perno_ws` Technical Reference

Detailed server upgrade notes, split-half control-frame semantics, linear lifecycle guards, and full API surface moved out of [`README.md`](README.md).

## Server-Side Upgrades

- **HTTP/1.1 `101 Switching Protocols`:** Validate handshakes with `validate_h1_ws_upgrade` (HTTP/1.1 `UpgradeHandler` + `WebSocket.from_upgraded`).
- **HTTP/2 Extended CONNECT (RFC 8441):** Enable `ServerConfig.h2.enable_connect_protocol = True` with `validate_h2_ws_connect` + `WebSocket.from_h2_stream(H2StreamIo.from_server_parts(...), ...)` (see [docs/server.md](../docs/server.md#5-rfc-8441-http2-extended-connect-h2extendedconnectprotocol--h2streamio)).

## RFC 7692 & Virtual-Clock Heartbeats

- **`permessage-deflate`:** Pure-Mojo pooled DEFLATE (`no_context_takeover = True` by default), fragment-aware decompression bomb limits (`WsConfig.max_message_bytes`), and strict `RSV1` validation. Uses only `perno-compress`'s pure-Mojo DEFLATE — zero `libzstd` or `libbrotli` `dlopen` overhead.
- **`WsHeartbeat`:** Periodic ping/pong liveness driven strictly by `io.io_now_ns()` — deterministic under `SimProactor` DST.
- **`WsClient` transport modes:** `H1_ONLY`, `H2_ONLY`, and `H2_THEN_H1` (probes peer `SETTINGS_ENABLE_CONNECT_PROTOCOL` over TLS 1.3 ALPN `h2` with automatic HTTP/1.1 fallback).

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

## Complete API Surface

| Tier | Import Path | Primary Symbols |
| :---: | :--- | :--- |
| **Tier 1** *(Application Prelude, `23 <= 35` gated)* | `perno_ws` | `WebSocket`, `ClosingWebSocket`, `WebSocketHandle`, `WsReadHalf`, `ClosingWsReadHalf`, `WsReadHalfHandle`, `WsWriteHalf`, `ClosingWsWriteHalf`, `WsWriteHalfHandle`, `WsClient`, `WsClientConfig`, `ws_connect`, `WsTransportMode`, `WsConfig`, `WsMessage`, `PerMessageDeflateConfig`, `NegotiatedPerMessageDeflate`, `WsHeartbeat`, `WsHeartbeatConfig`, `WsCloseCode`, `WsError`, `WsErrorCode`, `PERNO_WS_VERSION` |
| **Tier 2** *(Systems Interface)* | `perno_ws.spi` | `WsFrameCodec`, `WsCodecError`, `WsTransport`/`WsReadTransport`/`WsWriteTransport`, `WsServerHandshake`, `validate_h1_ws_upgrade`, `validate_h2_ws_connect`, `sha1`/`base64_*`/`compute_ws_accept`, `permessage-deflate` header parsers & formatters |

## See Also

- [Perno-WS README](README.md) · [Agent Guide](AGENTS.md) · [Perno-HTTP README](../README.md) · [Perno-Compress README](../perno_compress/README.md)
