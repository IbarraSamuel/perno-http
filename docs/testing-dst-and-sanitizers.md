# Testing, Deterministic Simulation (`SimProactor`) & Sanitizers

`perno-http` enforces correctness across unit suites, `SimProactor` DST (`strict_fds=True`), `alloc_spy == 0`, Linux ASan/UBSan/LSan, TSan, live `curl` & `h2spec` interop, Docker seccomp `epoll` (`LD-3`), compile-fail guards, and `.mojoc` consumer builds.

> **Related Guides:** [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security-and-smuggling.md) · [Compatibility](compatibility.md)

---

## 1. Deterministic Simulation Testing (`SimProactor`)

Every server and client API is generic over `I: Io` and reads wall clocks exclusively from the injected `Io` (`SimProactor.wall_now_ns()` in simulation, `WallClock` in production):

```mojo
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, SockAddr, sim_run
from perno.proactor import SimProactor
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

Run the full HTTP DST suite (covering H1.1, H2, Upgrade/CONNECT, smuggling, CVE-2023-44487, CVE-2024-27316, unread-body drain, single-flight coalescing, leader cancel, ALPN fallback, `DateCache`, and pool TTL eviction):

```bash
pixi run test-dst
```

---

## 2. Steady-State `alloc_spy == 0` Gate

```bash
pixi run test-alloc-spy
```

`tests/test_alloc_spy_http.mojo` warms up H1.1 keep-alive/pipelined and H2 multiplexed loops over both plain TCP and `MaybeTlsStream`, resets `AllocSpy`, and asserts `alloc_spy.count() == 0` for plaintext and `alloc_spy.non_wpacket_count() == 0` for TLS under `PERNO_REQUIRE_ALLOC_SPY=1`.

---

## 3. Sanitizers, Interop & Consumer Gates

```bash
pixi run test-asan          # ASan + UBSan (+ LSan leak detection on Linux)
pixi run test-tsan          # TSan multi-shard serve_all_shards & H2 split fibers
pixi run test-interop       # Live curl (--http1.1, --http2, --http2-prior-knowledge) & h2spec
pixi run test-compile-fail  # Linear Closing* / LinearBody / Tier-1 isolation guards
pixi run test-docs          # Compiles README.md, docs/*.md snippets & examples/*.mojo
pixi run test-cross         # Cross-target LLVM/ASM IR (x86_64 & aarch64)
pixi run test-mojoc         # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build    # Fresh temp pixi-build-mojo consumer workspace
```

Under Linux Docker seccomp environments where `io_uring_setup` returns `EPERM` (`LD-3`), setting `PERNO_ALLOW_EPOLL_FALLBACK=1` runs the full suite over `EpollProactor`.

> **TSan & `perno-tls` (`5deeb586`) Session Tickets Note:** Pinned `perno-tls` (`5deeb5867bd5d6e9327953bafa0087db831b99c2`) has an upstream TSan data race in `perno_tls::context::_ticket_key_evp_cb` when `enable_tickets=True` across multi-shard `TlsAcceptor` threads. To isolate `perno-http` concurrency verification from that upstream callback, `tests/test_sanitizers_lifecycle.mojo` runs multi-shard TLS with `enable_tickets=False` under `PERNO_SANITIZE_THREAD=1` while testing `enable_tickets=True` in normal and ASan/LSan runs.
