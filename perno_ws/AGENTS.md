# AGENTS.md — `perno-ws`

Concise guide for AI coding agents using or editing `perno_ws/`. See [`../AGENTS.md`](../AGENTS.md) for core `perno-http` conventions and CI invariants.

## Purpose & Packaging

Optional RFC 6455, RFC 7692 (`permessage-deflate`), and RFC 8441 (HTTP/2 Extended CONNECT) WebSocket engine & client over HTTP/1.1 `UpgradedIo` and HTTP/2 `H2StreamIo`.

```toml
[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3", subdirectory = "perno_compress" }
perno-ws = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3", subdirectory = "perno_ws" }
```

## Public Imports

- **Tier 1 (`perno_ws`, `23 <= 35` cap):** `WebSocket`, `ClosingWebSocket`, `WebSocketHandle`, `WsReadHalf`, `ClosingWsReadHalf`, `WsReadHalfHandle`, `WsWriteHalf`, `ClosingWsWriteHalf`, `WsWriteHalfHandle`, `WsClient`, `WsClientConfig`, `ws_connect`, `WsTransportMode`, `WsConfig`, `WsMessage`, `PerMessageDeflateConfig`, `NegotiatedPerMessageDeflate`, `WsHeartbeat`, `WsHeartbeatConfig`, `WsCloseCode`, `WsError`, `WsErrorCode`, `PERNO_WS_VERSION`.
- **Tier 2 (`perno_ws.spi`):** `WsFrameCodec`, `WsCodecError`, `WsTransport`/`WsReadTransport`/`WsWriteTransport`, `WsServerHandshake`, `validate_h1_ws_upgrade`, `validate_h2_ws_connect`, `sha1`/`base64_*`/`compute_ws_accept`, `permessage-deflate` header helpers.

## Key Traps & Rules

- **Split halves are `!Send` (same shard only):** `var rh, wh = ws^.into_split(io)` shares a shard-local `LocalMutex` (`_WsSplitWriteState`). Both halves must run on concurrent fibers on the **same shard**.
- **Linear `.closing(io)` guards:** Consume `ClosingWebSocket`, `ClosingWsReadHalf`, and `ClosingWsWriteHalf` via `with ... as h:` or explicit `.close()` / `.abort()` / `.into_inner()`.
- **No `libzstd` / `libbrotli` dependency:** Use only `perno_compress`'s pure-Mojo DEFLATE (`permessage-deflate`) inside `perno_ws/`.
- **Doc tests:** `tests/test_docs.mojo` runs with `PERNO_HTTP_DOCS_TARGET=ws` against `perno_ws/README.md` (`compiled >= 1`).

## Verification Commands (from repo root)

```bash
pixi run --frozen -e ws test-ws            # Full suite (prelude, docs, RFC 6455/7692/8441, WsHeartbeat DST)
pixi run --frozen -e ws test-ws-docs       # Compile perno_ws/README.md (--Werror)
pixi run --frozen -e ws test-ws-asan       # ASan + UBSan
pixi run --frozen -e ws test-ws-tsan       # TSan
pixi run --frozen -e ws test-ws-mojoc      # Isolated .mojoc consumer check
```

Reference: [`REFERENCE.md`](REFERENCE.md) · Commit prefix: `[perno-ws]`.
