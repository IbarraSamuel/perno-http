# Testing, Deterministic Simulation (`SimProactor`) & Sanitizers

`perno-http` enforces correctness across unit suites, `SimProactor` DST (`strict_fds=True`), `alloc_spy == 0`, Linux ASan/UBSan/LSan, TSan, live `curl` & `h2spec` interop, Docker seccomp `epoll` (`LD-3`), compile-fail guards, and `.mojoc` consumer builds.

> **Related Guides:** [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security-and-smuggling.md) · [Compatibility](compatibility.md)

---

## 1. Deterministic Simulation Testing (`SimProactor`)

Every server and client API is generic over `I: Io` and reads wall clocks exclusively from the injected `Io` (`io.io_wall_now_ns()`, virtual under `SimProactor`):

```mojo
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, sim_run
from perno.spi import SimProactor
from perno_http import DateCache


def main() raises:
    def _sim_step(mut io: FiberIo[SimProactor]) raises -> Int:
        var dc = DateCache()
        var s0 = dc.get_span(io)
        assert_equal(len(s0), 29)
        io.sleep(Duration.secs(2))
        var s1 = dc.get_span(io)
        assert_equal(len(s1), 29)
        return len(s1)

    var res = sim_run(_sim_step, seed=UInt64(7), strict_fds=True)
    assert_equal(res.value, 29)
    assert_true(res.zero_leaks)
    assert_equal(res.open_fds, 0)
```

Run the full HTTP DST suite (covering H1.1, H2, Upgrade/CONNECT, `UpgradedIo.read_with`/`into_split(io)`, `probe_idle_healthy` incl. TLS 1.3 `NewSessionTicket` absorption, smuggling, CVE-2023-44487, CVE-2024-27316, unread-body drain, single-flight coalescing, leader cancel, ALPN fallback, `DateCache`, `on_shard_shutdown`, and pool TTL eviction):

```bash
pixi run test-dst
```

---

## 2. Steady-State `alloc_spy == 0` Gate

```bash
pixi run test-alloc-spy
```

`tests/test_alloc_spy_http.mojo` verifies `7` zero-allocation steady-state gates under `PERNO_REQUIRE_ALLOC_SPY=1`:
- `alloc_spy.count() == 0` and `alloc_spy.thread_count() == 0` for plaintext H1.1 keep-alive, H1.1 pipelined (incl. buffered `Body.full` POST), plaintext `h2c` multiplexed, `UpgradedIo.into_split(io)` + `read_with`/`write_with` + `reunite()`, and `H1Parser.parse_head` batched-refcount slab loops (`BytesMut.split_to_batch`).
- `alloc_spy.non_wpacket_count() == 0` (with bounded OpenSSL 3.x `WPACKET` count) for TLS 1.3 ALPN `http/1.1` and TLS 1.3 ALPN `h2`.

---

## 3. Sanitizers, Interop & Consumer Gates

```bash
pixi run test-asan          # ASan + UBSan (+ LSan leak detection on Linux) across 12 suites
pixi run test-tsan          # TSan multi-shard serve_all_shards, client pools & H2 split fibers
pixi run test-interop       # Live curl (--http1.1, --http2, --http2-prior-knowledge) & h2spec
pixi run test-compile-fail  # 13 Linear Closing* / LinearBody / BodySender / CookieJar / Send / Tier-1 guards
pixi run test-docs          # Compiles README.md, docs/*.md snippets & examples/*.mojo (--Werror)
pixi run test-cross         # Cross-target LLVM/ASM IR (x86_64 & aarch64)
pixi run test-mojoc         # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build    # Fresh temp pixi-build-mojo consumer workspace
pixi run -e compress test-compress-docs # Compiles perno_compress/README.md snippets (--Werror)
pixi run -e ws test-ws-docs             # Compiles perno_ws/README.md snippets (--Werror)
```

Under Linux Docker seccomp environments where `io_uring_setup` returns `EPERM` (`LD-3`), setting `PERNO_ALLOW_EPOLL_FALLBACK=1` runs the full suite over `EpollProactor`.

> **TSan & Multi-Shard TLS Session Tickets Note:** `tests/test_sanitizers_lifecycle.mojo` exercises single-shard TLS 1.3 H2 with `enable_tickets=True` under TSan (covering `NewSessionTicket`, `SessionCache`, and split H2 reader/writer fibers) and runs multi-shard TLS 1.3 H2 (`num_shards=2`) with `enable_tickets=True` in normal and ASan/LSan runs (`enable_tickets=False` under `-D PERNO_SANITIZE_THREAD=1` for multi-shard `TlsAcceptor` ticket-callback isolation).
