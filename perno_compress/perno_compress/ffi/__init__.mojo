"""Shared versioned SONAME search, singleton slot, and symbol-caching helpers for `perno_compress.ffi`."""

from std.atomic import Atomic
from std.ffi import OwnedDLHandle, c_int, external_call
from std.memory import Pointer
from std.os import getenv
from std.os.path import exists
from std.sys import argv

from perno.spi import cpu_relax
from perno_compress.error import CompressError


struct _FfiSingletonSlot(Deinitable, not Movable):
    """Process-wide mutex-less init lock + atomic pointer slot backed by `std.ffi._Global`.
    """

    var lock: Atomic[UInt64]
    var ptr: Atomic[UInt64]

    def __init__(out self):
        self.lock = Atomic[UInt64](0)
        self.ptr = Atomic[UInt64](0)


def _init_ffi_singleton_slot() -> _FfiSingletonSlot:
    return _FfiSingletonSlot()


@inline(.always)
def yield_os_thread():
    """Yields the calling OS thread during cold-start FFI `dlopen` contention.
    """
    _ = external_call["sched_yield", c_int]()


def acquire_singleton_lock(mut lock: Atomic[UInt64]):
    """Acquires a cold-start FFI init spinlock with `cpu_relax` + `sched_yield` backoff.
    """
    var spins = 0
    while True:
        var expected = UInt64(0)
        if lock.compare_exchange[
            success_ordering=.acquire, failure_ordering=.relaxed
        ](expected, UInt64(1)):
            return
        while lock.load[ordering=.relaxed]() != UInt64(0):
            spins += 1
            if spins < 64:
                cpu_relax()
            else:
                yield_os_thread()


@inline(.always)
def release_singleton_lock(mut lock: Atomic[UInt64]):
    lock.store[ordering=.release](UInt64(0))


def _exe_relative_lib_path(soname: StaticString) -> Optional[String]:
    var args = argv()
    if len(args) == 0:
        return None
    var exe = String(args[0])
    var bytes = exe.as_bytes()
    var last_slash = -1
    var i = len(bytes) - 1
    while i >= 0:
        if bytes[i] == UInt8(ord("/")):
            last_slash = i
            break
        i -= 1
    if last_slash < 0:
        return None
    var dir_part = StringSpan(unsafe_from_utf8=bytes[0:last_slash])
    var candidate = String(dir_part) + "/../lib/" + String(soname)
    if exists(candidate):
        return candidate^
    return None


def resolve_soname_path(soname: StaticString) -> String:
    """Resolves a versioned shared-library SONAME via 3-step search:
    1. `$CONDA_PREFIX/lib/<soname>`
    2. `<exe_dir>/../lib/<soname>`
    3. Bare `<soname>`
    """
    var conda_prefix = getenv("CONDA_PREFIX", "")
    if conda_prefix.byte_length() > 0:
        var conda_candidate = conda_prefix + "/lib/" + String(soname)
        if exists(conda_candidate):
            return conda_candidate^
    if case .some(var rel_path) = _exe_relative_lib_path(soname):
        return rel_path^
    return String(soname)


def open_dl_with_search(
    soname: StaticString, flags: Int
) raises CompressError -> OwnedDLHandle:
    """Opens `soname` via 3-step search with fallback retry to bare `soname`."""
    var primary = resolve_soname_path(soname)
    try:
        return OwnedDLHandle(primary, flags)
    except:
        if primary != String(soname):
            try:
                return OwnedDLHandle(String(soname), flags)
            except:
                raise CompressError.codec_unavailable(
                    "failed to load native compression library"
                )
        raise CompressError.codec_unavailable(
            "failed to load native compression library"
        )


def resolve_sym[
    FnType: TrivialRegisterPassable
](ref dl: OwnedDLHandle, name: StringSpan) raises CompressError -> FnType:
    """Resolves a C-ABI symbol once and casts it to a typed `thin abi(.c)` pointer.
    """
    guard case .some(ptr) = dl.get_symbol[NoneType](name) else:
        raise CompressError.codec_unavailable(
            "missing required native compression symbol"
        )
    return Pointer(to=ptr).unsafe_bitcast[FnType]()[]
