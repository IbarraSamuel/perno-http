# Perno-HTTP Examples

Standalone runnable programs showing HTTP/1.1 and HTTP/2 servers, pooled clients, upgrades, streaming bodies, cookies, multipart uploads, and HTTP/2 Extended CONNECT.

## Running Examples

From the repository root:

```bash
pixi run mojo run --Werror -I . examples/<file>.mojo
```

## Example Catalog

| Example | Demonstrates |
| :--- | :--- |
| [`h1_server.mojo`](h1_server.mojo) | HTTP/1.1 keep-alive server, shard-aware `MakeService`, `on_shard_shutdown`, and `ClientConnection` |
| [`h2_tls_server.mojo`](h2_tls_server.mojo) | HTTP/2 + TLS 1.3 ALPN (`h2`) server & client with `ArcConnectionInfo` |
| [`pooled_client.mojo`](pooled_client.mojo) | Pooled `HttpClient` over TLS ALPN and plaintext `no_tls()` with redirects |
| [`upgrade_tunnel.mojo`](upgrade_tunnel.mojo) | HTTP/1.1 `101 Switching Protocols` preserving `req.extensions` and split `UpgradedIo` |
| [`streaming.mojo`](streaming.mojo) | Streaming `BodyChannel` with trailers, `peer_stop_token()`, and `LinearBody` |
| [`v02_cookies_multipart_h2_connect.mojo`](v02_cookies_multipart_h2_connect.mojo) | `SimProactor` showcase: `CookieJar`, streaming `MultipartForm`, and RFC 8441 Extended CONNECT |

## See Also

- [Perno-HTTP README](../README.md) · [Getting Started](../docs/getting-started.md) · [Agent Guide](../AGENTS.md)
