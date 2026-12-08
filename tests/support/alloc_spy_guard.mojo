"""Shared guard and FFI wrapper for `alloc_spy` interposition tests."""

from std.ffi import OwnedDLHandle, c_int
from std.memory import Pointer
from std.os import getenv


def assert_alloc_spy_required(spy_active: Bool) raises:
    """Raises an explicit error when `PERNO_REQUIRE_ALLOC_SPY=1` and `alloc_spy` is inactive.
    """
    if getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1" and not spy_active:
        raise Error(
            "PERNO_REQUIRE_ALLOC_SPY=1 requires alloc_spy interposition, "
            "but alloc_spy symbols are not loaded"
        )


def _get_sym_fn[
    FnType: TrivialRegisterPassable
](ref dl: OwnedDLHandle, name: StringSpan) raises -> FnType:
    guard case .some(ptr) = dl.get_symbol[NoneType](name) else:
        raise Error("missing alloc_spy symbol: " + String(name))
    return Pointer(to=ptr).unsafe_bitcast[FnType]()[]


comptime _FnVoid = def() thin abi("C") -> None
comptime _FnU64 = def() thin abi("C") -> UInt64
comptime _FnI64 = def() thin abi("C") -> Int64
comptime _FnSetEnabled = def(c_int) thin abi("C") -> None


struct AllocSpy(Deinitable, not Movable):
    """Handle to interposed `alloc_spy` counters (total + net-live allocations).

    All C symbols are resolved and cached once in `__init__` so `reset()`,
    `count()`, `free_count()`, `live_count()`, and `live_delta()` perform zero
    allocations and zero `dlsym` calls on the measured hot path.
    """

    var active: Bool
    var _thread_spy: Bool
    var _dl: Optional[OwnedDLHandle]
    var _fn_reset: Optional[_FnVoid]
    var _fn_count: Optional[_FnU64]
    var _fn_non_wpacket_count: Optional[_FnU64]
    var _fn_free_count: Optional[_FnU64]
    var _fn_live_count: Optional[_FnI64]
    var _fn_live_delta: Optional[_FnI64]
    var _fn_thread_reset: Optional[_FnVoid]
    var _fn_thread_count: Optional[_FnU64]
    var _fn_set_enabled: Optional[_FnSetEnabled]
    var _fn_dump_recent: Optional[_FnVoid]

    def __init__(out self) raises:
        var require_spy = getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1"
        var preload_set = (
            getenv("DYLD_INSERT_LIBRARIES", "") != ""
            or getenv("LD_PRELOAD", "") != ""
        )
        if not require_spy and not preload_set:
            self.active = False
            self._thread_spy = False
            self._dl = None
            self._fn_reset = None
            self._fn_count = None
            self._fn_non_wpacket_count = None
            self._fn_free_count = None
            self._fn_live_count = None
            self._fn_live_delta = None
            self._fn_thread_reset = None
            self._fn_thread_count = None
            self._fn_set_enabled = None
            self._fn_dump_recent = None
            return

        var dl = OwnedDLHandle()
        var thread_spy = dl.check_symbol(
            "perno_alloc_spy_thread_count"
        ) and dl.check_symbol("perno_alloc_spy_thread_reset")
        var spy_active = dl.check_symbol(
            "perno_alloc_spy_count"
        ) and dl.check_symbol("perno_alloc_spy_reset")
        assert_alloc_spy_required(spy_active)
        if not spy_active:
            self.active = False
            self._thread_spy = False
            self._dl = Optional(dl^)
            self._fn_reset = None
            self._fn_count = None
            self._fn_non_wpacket_count = None
            self._fn_free_count = None
            self._fn_live_count = None
            self._fn_live_delta = None
            self._fn_thread_reset = None
            self._fn_thread_count = None
            self._fn_set_enabled = None
            self._fn_dump_recent = None
            return

        self.active = True
        self._thread_spy = thread_spy
        self._fn_reset = _get_sym_fn[_FnVoid](dl, "perno_alloc_spy_reset")
        self._fn_count = _get_sym_fn[_FnU64](dl, "perno_alloc_spy_count")
        self._fn_non_wpacket_count = _get_sym_fn[_FnU64](
            dl, "perno_alloc_spy_non_ossl_wpacket_count"
        )
        self._fn_free_count = _get_sym_fn[_FnU64](
            dl, "perno_alloc_spy_free_count"
        )
        self._fn_live_count = _get_sym_fn[_FnI64](
            dl, "perno_alloc_spy_live_count"
        )
        self._fn_live_delta = _get_sym_fn[_FnI64](
            dl, "perno_alloc_spy_live_delta"
        )
        if thread_spy:
            self._fn_thread_reset = _get_sym_fn[_FnVoid](
                dl, "perno_alloc_spy_thread_reset"
            )
            self._fn_thread_count = _get_sym_fn[_FnU64](
                dl, "perno_alloc_spy_thread_count"
            )
        else:
            self._fn_thread_reset = None
            self._fn_thread_count = None
        self._fn_set_enabled = _get_sym_fn[_FnSetEnabled](
            dl, "perno_alloc_spy_set_enabled"
        )
        self._fn_dump_recent = _get_sym_fn[_FnVoid](
            dl, "perno_alloc_spy_dump_recent"
        )
        self._dl = Optional(dl^)

    def reset(self):
        if not self.active:
            return
        if case .some(f) = self._fn_reset:
            f()
        if case .some(tf) = self._fn_thread_reset:
            tf()

    def count(self) -> UInt64:
        if not self.active:
            return UInt64(0)
        if case .some(f) = self._fn_count:
            return f()
        return UInt64(0)

    def non_wpacket_count(self) -> UInt64:
        if not self.active:
            return UInt64(0)
        if case .some(f) = self._fn_non_wpacket_count:
            return f()
        return UInt64(0)

    def thread_count(self) -> UInt64:
        if not self.active or not self._thread_spy:
            return UInt64(0)
        if case .some(f) = self._fn_thread_count:
            return f()
        return UInt64(0)

    def free_count(self) -> UInt64:
        if not self.active:
            return UInt64(0)
        if case .some(f) = self._fn_free_count:
            return f()
        return UInt64(0)

    def live_count(self) -> Int64:
        if not self.active:
            return Int64(0)
        if case .some(f) = self._fn_live_count:
            return f()
        return Int64(0)

    def live_delta(self) -> Int64:
        if not self.active:
            return Int64(0)
        if case .some(f) = self._fn_live_delta:
            return f()
        return Int64(0)

    def set_enabled(self, enabled: Bool):
        if not self.active:
            return
        if case .some(f) = self._fn_set_enabled:
            f(c_int(1) if enabled else c_int(0))

    def dump_recent(self):
        if not self.active:
            return
        if case .some(f) = self._fn_dump_recent:
            f()
