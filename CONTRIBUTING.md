# Contributing to Perno-HTTP

Thank you for your interest in contributing to **Perno-HTTP** (`perno-http`, plus optional siblings `perno-compress` and `perno-ws`).

## Prerequisites

- [Pixi](https://pixi.sh/) (manages exact `mojo ==1.3.0`, OpenSSL 3.x, and optional sibling toolchains).
- Supported platforms: macOS ARM64 (`osx-arm64`), Linux `x86_64` (`linux-64`), Linux ARM64 (`linux-aarch64`).
- For `perno_compress` CLI interop tests: `brotli` CLI (`brew install brotli` on macOS or `apt install brotli` on Debian/Ubuntu).

```bash
pixi install --frozen
```

## Build & Verification Matrix

Run the verification suites from the repository root before opening a pull request:

```bash
# Core perno-http verification
pixi run --frozen test-all          # Full unit, DST, interop, compile-fail, cross-compile, docs, prelude & .mojoc suites
pixi run --frozen test              # Core HTTP, DST, alloc_spy, sanitizer-lifecycle & curl/h2spec interop tests
pixi run --frozen test-alloc-spy    # Strict alloc_spy == 0 steady-state H1.1, H2, UpgradedIo split & batched H1 parse gate
pixi run --frozen test-dst          # SimProactor DST (strict_fds=True)
pixi run --frozen test-prelude      # Tier-1 <= 55 symbols & zero SPI/internal import check
pixi run --frozen test-zero-leakage # Verify core perno-http has zero zstd/libbrotli/sibling leakage
pixi run --frozen test-compile-fail # 13 Linear Closing* / LinearBody / BodySender / CookieJar / Send / Tier-1 guards
pixi run --frozen test-docs         # Compile README.md, docs/*.md fenced snippets & examples/*.mojo (--Werror)
pixi run --frozen test-asan         # ASan + UBSan (+ LSan on Linux) across 12 suites
pixi run --frozen test-tsan         # TSan multi-shard & H2 split concurrency
pixi run --frozen test-mojoc        # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run --frozen test-pixi-build   # Fresh temp pixi-build-mojo consumer workspace

# Optional sibling package verification
pixi run --frozen -e compress test-compress            # Full perno_compress suite (incl. prelude, README docs, alloc_spy == 0 & CLI interop)
pixi run --frozen -e compress test-compress-docs       # Compile perno_compress/README.md snippets (--Werror)
pixi run --frozen -e compress test-compress-asan       # perno_compress ASan + UBSan (+ LSan on Linux)
pixi run --frozen -e compress test-compress-tsan       # perno_compress TSan
pixi run --frozen -e compress test-compress-mojoc      # Isolated precompiled perno_compress.mojoc consumer
pixi run --frozen -e compress test-compress-pixi-build # Fresh temp pixi-build-mojo consumer workspace

pixi run --frozen -e ws test-ws            # Full perno_ws suite (incl. prelude, README docs, RFC 6455/7692/8441 & WsHeartbeat DST)
pixi run --frozen -e ws test-ws-docs       # Compile perno_ws/README.md snippets (--Werror)
pixi run --frozen -e ws test-ws-asan       # perno_ws ASan + UBSan
pixi run --frozen -e ws test-ws-tsan       # perno_ws TSan
pixi run --frozen -e ws test-ws-mojoc      # Isolated precompiled perno_ws.mojoc consumer
pixi run --frozen -e ws test-ws-pixi-build # Fresh temp pixi-build-mojo consumer workspace

# Formatting
pixi run --frozen format            # Format perno_http, perno_compress, perno_ws, tests, examples & bench
```

For deep details on `SimProactor` DST, `alloc_spy == 0`, Linux Docker seccomp `epoll` (`LD-3`), and sanitizers, see [docs/testing-dst-and-sanitizers.md](docs/testing-dst-and-sanitizers.md). For local multi-package `rattler-build` commands, see [docs/compatibility.md](docs/compatibility.md).

## Engineering Guardrails

1. **Exact Mojo Pin (`==1.3.0`):** Never replace `==1.3.0` with version ranges in `pixi.toml`, `conda.recipe/recipe.yaml`, or CI workflows (`.mojoc` archives require an exact compiler match).
2. **Zero Core Leakage:** Core `perno_http/` and root `pixi.toml` `[package]` / `[dependencies]` must never import or depend on `perno_compress`, `perno_ws`, `zstd`, or `libbrotli*`.
3. **Clean Upstream Facades:** Import strictly from public upstream facades (`perno`, `perno.spi`, `perno.bytes`, `perno.service`, `perno_tls`) in library code — never private `perno.core.*` or `perno_http._*` internals.
4. **Tier-1 Prelude Budget:** Keep `perno_http/__init__.mojo` at `<= 55` exports (and sibling preludes `<= 35` exports) with zero Tier-2 SPI leaks.
5. **Doc-Tested Snippets:** Every fenced `mojo` block in `README.md`, `docs/*.md`, `perno_compress/README.md`, and `perno_ws/README.md` is compiled under `--Werror` by `tests/test_docs.mojo`. Mark intentional non-compiling examples with `<!-- doc-test: compile-fail -->` and syntax fragments with `<!-- doc-test: fragment -->`.
6. **Zero-Allocation Hot Paths:** Changes touching H1/H2 parsing, encoding, `HeaderMap`, `ConnReadSlab`, `UpgradedIo`, or compression/WS codecs must keep `test-alloc-spy` passing (`alloc_spy == 0`).

## Commit & Pull Request Guidelines

- Use concise, imperative commit titles prefixed with the affected component: `[perno-http] ...`, `[perno-compress] ...`, or `[perno-ws] ...`.
- Run `pixi run --frozen format` before committing.
- Update [CHANGELOG.md](CHANGELOG.md) under `## [Unreleased]` for user-visible additions, fixes, or performance changes.
