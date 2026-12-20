## Summary

<!-- Briefly explain what this PR changes and why. -->

Fixes #

## Affected Packages

- [ ] `perno-http` (core)
- [ ] `perno-compress` (optional sibling)
- [ ] `perno-ws` (optional sibling)
- [ ] Documentation / Examples / CI

## Verification Checklist

See [CONTRIBUTING.md](https://github.com/IbarraSamuel/perno-http/blob/main/CONTRIBUTING.md) for the full command matrix and engineering guardrails.

- [ ] `pixi install --locked` passes (`default`, `-e compress`, `-e ws`)
- [ ] `pixi run --frozen test-docs` passes
- [ ] `pixi run --frozen -e compress test-compress-docs` passes (if `perno_compress` docs/code touched)
- [ ] `pixi run --frozen -e ws test-ws-docs` passes (if `perno_ws` docs/code touched)
- [ ] `pixi run --frozen test-prelude` passes (`<= 55` core / `<= 35` sibling exports, zero SPI/private leaks)
- [ ] `pixi run --frozen test-zero-leakage` passes (core `perno-http` free of `zstd`/`libbrotli*`/sibling deps)
- [ ] `pixi run --frozen format` produces no diff
- [ ] `pixi run --frozen test-all` passes (including `test-alloc-spy` / `alloc_spy == 0` when hot paths change)
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (for user-visible changes)
