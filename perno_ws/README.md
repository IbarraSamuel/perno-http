# Perno-WS (`perno_ws`)

**Optional WebSocket server and client support for [Perno-HTTP](../README.md).**

`perno-ws` supports standard WebSockets (RFC 6455) over both HTTP/1.1 and HTTP/2 Extended CONNECT (RFC 8441), per-message compression (RFC 7692), and deterministic heartbeats. It lives in its own optional package so core `perno-http` stays lean — and it uses only [`perno-compress`](../perno_compress/README.md)'s pure-Mojo DEFLATE, avoiding Zstd and Brotli library overhead.

## What It Offers

- **HTTP/1.1 & HTTP/2 WebSockets:** One `WebSocket` API works over both HTTP/1.1 upgrades and HTTP/2 Extended CONNECT, with full-duplex read/write splitting and compile-time close guards.
- **Built-in message compression:** Supports `permessage-deflate` using pooled pure-Mojo DEFLATE with per-message size limits to guard against compression bombs.
- **Reliable heartbeats:** Periodic ping/pong liveness checks run on Perno's virtual clock, so they stay deterministic under simulation testing.
- **Smart client fallback:** `WsClient` supports HTTP/1.1-only, HTTP/2-only, or automatic HTTP/2 with seamless HTTP/1.1 fallback.

## Installation

Add `perno-ws` alongside `perno-http` and `perno-compress` in your `pixi.toml`:

```toml
[workspace]
name = "my-ws-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-http = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3" }
perno-compress = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3", subdirectory = "perno_compress" }
perno-ws = { git = "https://github.com/IbarraSamuel/perno-http", tag = "v1.3.3", subdirectory = "perno_ws" }
```

## Quickstart

Connect to a WebSocket endpoint with compression enabled and automatic HTTP/2-to-HTTP/1.1 fallback:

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

For server-side HTTP/1.1 upgrades and HTTP/2 Extended CONNECT handshakes, see [docs/server.md](../docs/server.md#5-rfc-8441-http2-extended-connect-h2extendedconnectprotocol--h2streamio) and [`REFERENCE.md`](REFERENCE.md).

## Learn More

- [Technical Reference (`REFERENCE.md`)](REFERENCE.md) — Split-half control-frame semantics, linear closing guards, runnable split example, and complete API list.
- [Agent Guide (`AGENTS.md`)](AGENTS.md) — Quick reference for AI coding agents working with `perno-ws`.
- [Perno-HTTP README](../README.md) · [Perno-Compress README](../perno_compress/README.md) · [Compatibility & Packaging](../docs/compatibility.md) · [Contributing](../CONTRIBUTING.md) · [Security Policy](../SECURITY.md) · [License](../LICENSE)
