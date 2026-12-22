"""8-byte zero-alloc-when-empty `Extensions` type map with collision-free keys & typed destructors."""

from std.atomic import Atomic, Ordering
from std.memory import (
    Allocation,
    ImmPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    alloc,
    dealloc,
)
from std.reflection import reflect

from perno.spi import Send


comptime _DropFn = def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None


def _fnv1a_64(s: StaticString) -> UInt64:
    """64-bit FNV-1a hash evaluated at compile time for `reflect[T].name()`."""
    var h: UInt64 = 14695981039346656037
    var b = s.as_bytes()
    for i in range(len(b)):
        h ^= UInt64(b[i])
        h *= 1099511628211
    return h


def _typed_drop[
    T: Movable & Deinitable
](raw: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var typed = raw.unsafe_bitcast[T]()
    _ = typed.unsafe_take_pointee()
    dealloc(
        Allocation[T](
            unsafe_owned_ptr=typed,
            layout=Layout[T].single(),
        )
    )


@fieldwise_init
struct _ExtEntry(Copyable, Movable):
    var hash: UInt64
    var name: StaticString
    var ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var drop_fn: _DropFn


struct _ExtensionsBox(Defaultable, Deinitable, Movable):
    var entries: List[_ExtEntry]
    var refcount: Atomic[Int64]

    def __init__(out self):
        self.entries = List[_ExtEntry]()
        self.refcount = Atomic[Int64](1)

    def __init__(out self, *, deinit move: Self):
        self.entries = move.entries^
        self.refcount = Atomic[Int64](
            move.refcount.load[ordering=Ordering.acquire]()
        )

    def clear(mut self):
        for i in range(len(self.entries)):
            self.entries[i].drop_fn(self.entries[i].ptr)
        self.entries.clear()

    def __deinit__(deinit self):
        for i in range(len(self.entries)):
            self.entries[i].drop_fn(self.entries[i].ptr)


struct _ExtensionsUpgradeCapture(Deinitable, Movable):
    """Non-`Send`, non-`Copyable` shard-local capture handle for H1 upgrade handoff.

    Holds an atomic reference to `_ExtensionsBox` without exposing any read or
    write access to its entries. After `Service.call` returns,
    `try_into_unique_extensions()` checks `refcount.load(acquire) == 1` to
    reclaim exclusive ownership only once the `Request`'s `Extensions` has been
    destroyed (establishing release-acquire happens-before even if `Extensions`
    was sent to and dropped on another thread).
    """

    var _box: Optional[MutPointer[_ExtensionsBox, MutUnsafeUntrackedOrigin]]

    @inline(.always)
    def __init__(out self):
        self._box = None

    @doc_hidden
    @inline(.always)
    def __init__(
        out self,
        *,
        _box: Optional[MutPointer[_ExtensionsBox, MutUnsafeUntrackedOrigin]],
    ):
        self._box = _box

    def __deinit__(deinit self):
        if case .some(box_ptr) = self._box:
            var prev = box_ptr[].refcount.fetch_sub[
                ordering=Ordering.acquire_release
            ](Int64(1))
            if prev == Int64(1):
                _ = box_ptr.unsafe_take_pointee()
                dealloc(
                    Allocation[_ExtensionsBox](
                        unsafe_owned_ptr=box_ptr,
                        layout=Layout[_ExtensionsBox].single(),
                    )
                )

    def try_into_unique_extensions(deinit self) -> Extensions:
        """Converts to a uniquely-owned `Extensions` if no other owner remains.

        Returns an empty `Extensions` (and releases this capture's reference) if
        the request's `Extensions` is still alive elsewhere (e.g. moved to a
        background task), guaranteeing zero unsynchronized aliasing.
        """
        if case .some(box_ptr) = self._box:
            if box_ptr[].refcount.load[ordering=Ordering.acquire]() == Int64(1):
                return Extensions(_box=Optional(box_ptr))
            var prev = box_ptr[].refcount.fetch_sub[
                ordering=Ordering.acquire_release
            ](Int64(1))
            if prev == Int64(1):
                _ = box_ptr.unsafe_take_pointee()
                dealloc(
                    Allocation[_ExtensionsBox](
                        unsafe_owned_ptr=box_ptr,
                        layout=Layout[_ExtensionsBox].single(),
                    )
                )
        return Extensions()


struct Extensions(Defaultable, Deinitable, Movable, Send):
    """8-byte heterogeneous type-indexed extension map (zero allocations when empty).

    Keys combine `reflect[T].name()` with a compile-time 64-bit FNV-1a hash
    and compare exact `StaticString` bytes on lookup to guarantee zero collisions
    across modules and LLVM identical-code folding (ICF).
    """

    var _box: Optional[MutPointer[_ExtensionsBox, MutUnsafeUntrackedOrigin]]

    @inline(.always)
    def __init__(out self):
        self._box = None

    @doc_hidden
    @inline(.always)
    def __init__(
        out self,
        *,
        _box: Optional[MutPointer[_ExtensionsBox, MutUnsafeUntrackedOrigin]],
    ):
        self._box = _box

    @inline(.always)
    def _has_box(self) -> Bool:
        return Bool(self._box)

    def _create_upgrade_capture(mut self) -> _ExtensionsUpgradeCapture:
        """Creates a non-`Send` capture handle that can only reclaim the box once unique.
        """
        var ptr = self._ensure_box()
        _ = ptr[].refcount.fetch_add[ordering=Ordering.acquire_release](
            Int64(1)
        )
        return _ExtensionsUpgradeCapture(_box=Optional(ptr))

    def __deinit__(deinit self):
        if case .some(box_ptr) = self._box:
            var prev = box_ptr[].refcount.fetch_sub[
                ordering=Ordering.acquire_release
            ](Int64(1))
            if prev == Int64(1):
                _ = box_ptr.unsafe_take_pointee()
                dealloc(
                    Allocation[_ExtensionsBox](
                        unsafe_owned_ptr=box_ptr,
                        layout=Layout[_ExtensionsBox].single(),
                    )
                )

    @inline(.always)
    def is_empty(self) -> Bool:
        if case .some(box_ptr) = self._box:
            return len(box_ptr[].entries) == 0
        return True

    @inline(.always)
    def len(self) -> Int:
        if case .some(box_ptr) = self._box:
            return len(box_ptr[].entries)
        return 0

    def _ensure_box(
        mut self,
    ) -> MutPointer[_ExtensionsBox, MutUnsafeUntrackedOrigin]:
        if case .some(box_ptr) = self._box:
            return box_ptr
        var a = alloc(Layout[_ExtensionsBox].single())
        var ptr = a^.unsafe_leak()
        ptr.unsafe_write(_ExtensionsBox())
        self._box = Optional(ptr)
        return ptr

    @staticmethod
    @inline(.always)
    def _find_idx[
        T: AnyType
    ](box_ptr: MutPointer[_ExtensionsBox, MutUnsafeUntrackedOrigin]) -> Int:
        comptime key_name: StaticString = reflect[T].name()
        comptime key_hash: UInt64 = _fnv1a_64(key_name)
        ref entries = box_ptr[].entries
        for i in range(len(entries)):
            if entries[i].hash == key_hash and entries[i].name == key_name:
                return i
        return -1

    def insert[T: Send & Deinitable](mut self, var val: T) -> Optional[T]:
        """Inserts `val` keyed by type `T`, returning any previously stored `T`.
        """
        comptime key_name: StaticString = reflect[T].name()
        comptime key_hash: UInt64 = _fnv1a_64(key_name)
        var box_ptr = self._ensure_box()
        var idx = Self._find_idx[T](box_ptr)
        if idx >= 0:
            var old_typed = box_ptr[].entries[idx].ptr.unsafe_bitcast[T]()
            var old_val = old_typed.unsafe_take_pointee()
            old_typed.unsafe_write(val^)
            return Optional(old_val^)

        var val_alloc = alloc(Layout[T].single())
        var val_ptr = val_alloc^.unsafe_leak()
        val_ptr.unsafe_write(val^)
        box_ptr[].entries.append(
            _ExtEntry(
                hash=key_hash,
                name=key_name,
                ptr=val_ptr.unsafe_bitcast[NoneType](),
                drop_fn=_typed_drop[T],
            )
        )
        return None

    def get[
        T: AnyType
    ](ref self) -> Optional[ImmPointer[T, ImmOrigin(origin_of(self))]]:
        if case .some(box_ptr) = self._box:
            var idx = Self._find_idx[T](box_ptr)
            if idx >= 0:
                var typed = (
                    box_ptr[]
                    .entries[idx]
                    .ptr.unsafe_bitcast[T]()
                    .unsafe_mut_cast[False]()
                    .unsafe_origin_cast[ImmOrigin(origin_of(self))]()
                )
                return Optional(typed)
        return None

    def get_mut[
        T: AnyType
    ](mut self) -> Optional[MutPointer[T, origin_of(self)]]:
        if case .some(box_ptr) = self._box:
            var idx = Self._find_idx[T](box_ptr)
            if idx >= 0:
                var typed = (
                    box_ptr[]
                    .entries[idx]
                    .ptr.unsafe_bitcast[T]()
                    .unsafe_origin_cast[origin_of(self)]()
                )
                return Optional(typed)
        return None

    def contains[T: AnyType](self) -> Bool:
        if case .some(box_ptr) = self._box:
            return Self._find_idx[T](box_ptr) >= 0
        return False

    def remove[T: Movable](mut self) -> Optional[T]:
        if case .some(box_ptr) = self._box:
            var idx = Self._find_idx[T](box_ptr)
            if idx >= 0:
                var entry = box_ptr[].entries[idx].copy()
                var last = len(box_ptr[].entries) - 1
                if idx != last:
                    box_ptr[].entries[idx] = box_ptr[].entries[last].copy()
                _ = box_ptr[].entries.pop()
                var typed = entry.ptr.unsafe_bitcast[T]()
                var val = typed.unsafe_take_pointee()
                dealloc(
                    Allocation[T](
                        unsafe_owned_ptr=typed,
                        layout=Layout[T].single(),
                    )
                )
                return Optional(val^)
        return None

    def clear(mut self):
        """Drops all stored extension values while keeping the box allocation if present.
        """
        if case .some(box_ptr) = self._box:
            box_ptr[].clear()
