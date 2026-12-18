# Security Policy

## Supported Versions

Security fixes are maintained on the latest `0.2.x` release line targeting Mojo `1.3.0`:

| Package | Version | Supported |
| :--- | :---: | :---: |
| `perno-http` | `0.2.x` | Yes |
| `perno-compress` | `0.2.x` | Yes |
| `perno-ws` | `0.2.x` | Yes |
| `0.1.x` | `0.1.x` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.

Instead, report vulnerabilities privately via **[GitHub Security Advisories](https://github.com/IbarraSamuel/perno-http/security/advisories/new)** on this repository. Include:

- Affected package (`perno-http`, `perno-compress`, or `perno-ws`) and commit SHA / version.
- Minimal reproduction case (a `SimProactor` test or raw wire payload is ideal).
- Impact assessment (e.g., request smuggling, HTTP/2 DoS, memory safety / UAF, decompression bomb, cookie isolation bypass).

We aim to acknowledge reports within **72 hours** and coordinate disclosure and regression tests (including DST and sanitizer coverage) before publishing a fix.

## Security Architecture & Hardening Guides

- **HTTP/1.1 & HTTP/2 Protocol Hardening:** RFC 9110/9112/9113 smuggling rules, CVE-2023-44487 (Rapid Reset) and CVE-2024-27316 (`CONTINUATION` flood) defenses, and linear ownership compile-time safety are documented in [docs/security-and-smuggling.md](docs/security-and-smuggling.md).
- **Compression Bomb Protections:** Incremental `DecompressionLimits` (`16 MiB` default cap, `100:1` expansion ratio guard, Zstd `windowLogMax = 23`, Brotli `max_wbits = 22`) are documented in [perno_compress/README.md](perno_compress/README.md).
- **WebSocket Frame & Deflate Limits:** RFC 6455 / RFC 7692 bounds (`WsConfig.max_message_bytes`, unnegotiated `RSV1` rejection) are documented in [perno_ws/README.md](perno_ws/README.md).
