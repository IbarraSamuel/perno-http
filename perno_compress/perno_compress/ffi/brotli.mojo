"""Versioned `libbrotli{common,dec,enc}.1` dynamic loader, custom arena, and `BrotliEncoder`/`BrotliDecoder`.

Security & Lifecycle Invariants:
  - Strictly versioned SONAMEs opened in exact order:
    1. `libbrotlicommon.1.{dylib,so.1}` with `RTLD.NOW | RTLD.GLOBAL`
    2. `libbrotlidec.1.{dylib,so.1}` with `RTLD.NOW | RTLD.LOCAL`
    3. `libbrotlienc.1.{dylib,so.1}` with `RTLD.NOW | RTLD.LOCAL`
  - Struct fields in `BrotliLib` declared in EXACT order `_enc_dl`, `_dec_dl`,
    `_common_dl` so Mojo field teardown invokes `dlclose()` on `enc` and `dec`
    strictly BEFORE `common`.
  - Startup probes assert `(BrotliDecoderVersion() >> 24) == 1` and
    `(BrotliEncoderVersion() >> 24) == 1`.
  - All C symbols resolved once in `BrotliLib.__init__` (zero hot-path `dlsym`);
    `_pin_lib(self)` inline-asm barrier invoked after EVERY indirect C call.
  - Lazy process-wide `ArcPointer[BrotliLib]` singleton via `std.ffi._Global`
    atomic + spin/yield backoff lock (`BrotliLib.shared()`), PLUS public
    non-singleton `BrotliLib()` constructor for clean LSan leak verification.
  - Web-tier default quality **`4`** (NOT quality 11!).
  - Custom shard-local `brotli_alloc_func` / `brotli_free_func` arena wired into
    `BrotliEncoderCreateInstance` & `BrotliDecoderCreateInstance`, achieving
    `alloc_spy == 0` in steady state at default quality `4` while **gracefully
    falling back to `malloc`/`free` for caller-configured large windows** (e.g.
    quality `11` / `lgwin = 24`).
  - Streaming `BrotliDecoder` enforces `DecompressionLimits` on EVERY output chunk.
"""

from std.atomic import Atomic
from std.collections import Array, List, Span
from std.ffi import (
    OwnedDLHandle,
    RTLD,
    _Global,
    c_int,
    c_size_t,
    c_uint,
)
from std.memory import (
    Allocation,
    ArcPointer,
    ImmPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
)
from std.sys import CompilationTarget, align_of, inlined_assembly, size_of

from perno.bytes import Bytes, BytesMut
from perno.spi import Send, Sync
from perno_compress.error import (
    CompressError,
    DecompressionBudget,
    DecompressionLimits,
)
from perno_compress.ffi import (
    _FfiSingletonSlot,
    _init_ffi_singleton_slot,
    acquire_singleton_lock,
    open_dl_with_search,
    release_singleton_lock,
    resolve_sym,
)


# ===-----------------------------------------------------------------------===#
# Versioned SONAMEs & Verified Brotli 1.x C-ABI Constants
# ===-----------------------------------------------------------------------===#


comptime BROTLI_COMMON_SONAME: StaticString = (
    "libbrotlicommon.1.dylib" if CompilationTarget.is_macos() else "libbrotlicommon.so.1"
)
comptime BROTLI_DEC_SONAME: StaticString = (
    "libbrotlidec.1.dylib" if CompilationTarget.is_macos() else "libbrotlidec.so.1"
)
comptime BROTLI_ENC_SONAME: StaticString = (
    "libbrotlienc.1.dylib" if CompilationTarget.is_macos() else "libbrotlienc.so.1"
)

comptime BROTLI_DEFAULT_QUALITY: Int = 4  # Web-tier default (NOT 11!)
comptime BROTLI_DEFAULT_LGWIN: Int = 20  # 1 MiB web-tier window (fits in arena!)
comptime BROTLI_DEFAULT_MAX_WBITS: Int = 22  # 4 MiB default decoder window cap

# BrotliEncoderParameter (brotli/encode.h)
comptime BROTLI_PARAM_MODE: c_int = 0
comptime BROTLI_PARAM_QUALITY: c_int = 1
comptime BROTLI_PARAM_LGWIN: c_int = 2
comptime BROTLI_PARAM_LGBLOCK: c_int = 3
comptime BROTLI_PARAM_SIZE_HINT: c_int = 5
comptime BROTLI_PARAM_LARGE_WINDOW: c_int = 6

# BrotliEncoderOperation (brotli/encode.h)
comptime BROTLI_OPERATION_PROCESS: c_int = 0
comptime BROTLI_OPERATION_FLUSH: c_int = 1
comptime BROTLI_OPERATION_FINISH: c_int = 2

# BrotliDecoderParameter (brotli/decode.h)
comptime BROTLI_DECODER_PARAM_DISABLE_RING_BUFFER_REALLOCATION: c_int = 0
comptime BROTLI_DECODER_PARAM_LARGE_WINDOW: c_int = 1

# BrotliDecoderResult (brotli/decode.h)
comptime BROTLI_DECODER_RESULT_ERROR: c_int = 0
comptime BROTLI_DECODER_RESULT_SUCCESS: c_int = 1
comptime BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT: c_int = 2
comptime BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT: c_int = 3

comptime _BROTLI_SCRATCH_BYTES: Int = 16384
comptime BROTLI_DEFAULT_ENC_ARENA_BYTES: Int = 4 * 1024 * 1024  # 4 MiB default slab (configurable)
comptime BROTLI_DEFAULT_DEC_ARENA_BYTES: Int = 2 * 1024 * 1024  # 2 MiB default slab (fits lgwin <= 20; configurable)
comptime BROTLI_LARGE_ENC_ARENA_BYTES: Int = 12 * 1024 * 1024  # 12 MiB slab for >= 1 MiB q4/lgwin20 0-fallback workloads
comptime BROTLI_LARGE_DEC_ARENA_BYTES: Int = 5 * 1024 * 1024  # 5 MiB slab for WBITS == 22 0-fallback workloads
comptime _ARENA_MAX_FREELIST: Int = 64

comptime _BrotliOpaque = MutOpaquePointer[MutUnsafeUntrackedOrigin]
comptime _BrotliOpaqueOpt = Optional[_BrotliOpaque]
comptime _BytePtr = MutPointer[UInt8, MutUnsafeUntrackedOrigin]
comptime _ImmBytePtr = ImmPointer[UInt8, ImmUnsafeUntrackedOrigin]
comptime _SizePtr = MutPointer[c_size_t, MutUnsafeUntrackedOrigin]
comptime _SizePtrOpt = Optional[_SizePtr]


# ===-----------------------------------------------------------------------===#
# Cached C-ABI Function Pointer Types
# ===-----------------------------------------------------------------------===#


comptime _FnBrotliAlloc = def(_BrotliOpaqueOpt, c_size_t) thin abi(
    .c
) -> _BrotliOpaqueOpt
comptime _FnBrotliFree = def(_BrotliOpaqueOpt, _BrotliOpaqueOpt) thin abi(
    .c
) -> None

comptime _FnBrotliVersion = def() thin abi(.c) -> c_uint
comptime _FnBrotliCreate = def(
    _FnBrotliAlloc, _FnBrotliFree, _BrotliOpaqueOpt
) thin abi(.c) -> _BrotliOpaqueOpt
comptime _FnBrotliDestroy = def(_BrotliOpaque) thin abi(.c) -> None
comptime _FnBrotliSetParam = def(_BrotliOpaque, c_int, c_uint) thin abi(
    .c
) -> c_int
comptime _FnBrotliUnaryBool = def(_BrotliOpaque) thin abi(.c) -> c_int
comptime _FnBrotliEncCompressStream = def(
    _BrotliOpaque,
    c_int,
    _SizePtr,
    MutPointer[Optional[_ImmBytePtr], MutUnsafeUntrackedOrigin],
    _SizePtr,
    MutPointer[Optional[_BytePtr], MutUnsafeUntrackedOrigin],
    _SizePtrOpt,
) thin abi(.c) -> c_int
comptime _FnBrotliDecDecompressStream = def(
    _BrotliOpaque,
    _SizePtr,
    MutPointer[Optional[_ImmBytePtr], MutUnsafeUntrackedOrigin],
    _SizePtr,
    MutPointer[Optional[_BytePtr], MutUnsafeUntrackedOrigin],
    _SizePtrOpt,
) thin abi(.c) -> c_int


# ===-----------------------------------------------------------------------===#
# Custom Shard-Local Brotli Arena (Coalescing Slab + Graceful `malloc`/`free`)
# ===-----------------------------------------------------------------------===#


comptime _SlabLayout = Layout[UInt8, alignment=.of_bytes[16]()]
comptime _SlabAlloc = Allocation[UInt8, alignment=.of_bytes[16]()]


@inline(.always)
def _fallback_alloc(req_size: c_size_t) -> _BrotliOpaqueOpt:
    """Allocates a 16-byte-aligned fallback block via Mojo `std.memory.alloc`.

    Avoids bare `external_call["malloc"/"free"]`, which collides at LLVM
    lowering with Mojo stdlib's `std.sys._libc.free` attributes when a
    downstream translation unit imports `std.subprocess` or similar stdlib APIs.
    Stores the exact allocation length in a 16-byte header so `_fallback_free`
    restores the original `Layout` for `std.memory.dealloc`.
    """
    comptime MAX_REQ = Int.max - 16
    if req_size > c_size_t(MAX_REQ):
        return None
    var size = Int(req_size)
    if size <= 0:
        size = 1
    var total = size + 16
    var base = alloc(_SlabLayout(length=total)).unsafe_leak()
    base.unsafe_bitcast[Int]()[] = total
    return Optional(base.unsafe_offset(16).unsafe_bitcast[NoneType]())


@inline(.always)
def _fallback_free(ptr: _BrotliOpaque):
    var base = ptr.unsafe_bitcast[UInt8]().unsafe_offset(-16)
    var total = base.unsafe_bitcast[Int]()[]
    dealloc(
        ThinAllocation[UInt8](unsafe_owned_ptr=base).unsafe_with_layout(
            _SlabLayout(length=total)
        )
    )


@fieldwise_init
struct _FreeRange(Copyable, Defaultable, Movable, TrivialRegisterPassable):
    var offset: Int
    var size: Int

    @inline(.always)
    def __init__(out self):
        self.offset = 0
        self.size = 0


struct _BrotliArena(Deinitable, not Movable):
    """Fixed-address shard-local slab arena with coalescing free-list and libc fallback.

    Allocated at a stable heap address so moving `BrotliEncoder`/`BrotliDecoder`
    never invalidates the `opaque` pointer held inside C Brotli state objects.
    Any block that fits in the pre-allocated 16-byte-aligned slab is served with
    zero `malloc`/`free` calls (`alloc_spy == 0`). Requests that exceed remaining
    slab space (e.g. caller-configured quality 11 / lgwin 24) transparently fall
    back to `malloc`/`free` and are distinguished in O(1) via address range check.
    """

    var _slab: _SlabAlloc
    var _slab_start: Int
    var _slab_end: Int
    var _free_ranges: Array[_FreeRange, _ARENA_MAX_FREELIST]
    var _free_count: Int
    var _slab_live: Int
    var _fallback_allocs: UInt64
    var _fallback_live: Int

    def __init__(out self, capacity: Int):
        var cap = (capacity + 15) & ~15
        if cap < 4096:
            cap = 4096
        self._slab = alloc(_SlabLayout(length=cap))
        var base = Int(self._slab.unsafe_ptr())
        self._slab_start = base
        self._slab_end = base + cap
        self._free_ranges = Array[_FreeRange, _ARENA_MAX_FREELIST](
            fill=_FreeRange()
        )
        self._free_ranges[0] = _FreeRange(0, cap)
        self._free_count = 1
        self._slab_live = 0
        self._fallback_allocs = 0
        self._fallback_live = 0

    def __deinit__(deinit self):
        dealloc(self._slab^)

    @inline(.always)
    def capacity(self) -> Int:
        return self._slab_end - self._slab_start

    @inline(.always)
    def fallback_alloc_count(self) -> UInt64:
        return self._fallback_allocs

    @inline(.always)
    def reset_fallback_counter(mut self):
        self._fallback_allocs = 0

    def alloc_bytes(mut self, req_size: Int) -> _BrotliOpaqueOpt:
        var size = req_size if req_size > 0 else 1
        var aligned = (size + 15) & ~15
        var total = aligned + 16  # 16-byte header storing total block size

        # First-fit search in sorted coalesced free ranges.
        for i in range(self._free_count):
            var r = self._free_ranges[i]
            if r.size >= total:
                var off = r.offset
                var rem = r.size - total
                if rem >= 32:
                    self._free_ranges[i] = _FreeRange(off + total, rem)
                else:
                    # Absorb tiny remainder into block to prevent fragmentation.
                    total = r.size
                    var j = i
                    while j + 1 < self._free_count:
                        self._free_ranges[j] = self._free_ranges[j + 1]
                        j += 1
                    self._free_count -= 1

                var slab_base = self._slab.unsafe_ptr().unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var hdr_ptr = slab_base.unsafe_offset(off).unsafe_bitcast[Int]()
                hdr_ptr[] = total
                self._slab_live += 1
                return Optional(
                    slab_base.unsafe_offset(off + 16).unsafe_bitcast[NoneType]()
                )

        # Graceful fallback to std.memory.alloc for oversized windows / high quality.
        var raw = _fallback_alloc(c_size_t(size))
        if raw:
            self._fallback_allocs += 1
            self._fallback_live += 1
        return raw

    def free_bytes(mut self, ptr_opt: _BrotliOpaqueOpt):
        guard case .some(ptr) = ptr_opt else:
            return
        var addr = Int(ptr)
        if addr >= self._slab_start + 16 and addr < self._slab_end:
            var off = addr - 16 - self._slab_start
            var hdr_ptr = (
                self._slab.unsafe_ptr()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
                .unsafe_offset(off)
                .unsafe_bitcast[Int]()
            )
            var total = hdr_ptr[]
            self._slab_live -= 1

            # Fast path: all slab allocations freed -> reset to single full interval.
            if self._slab_live == 0:
                self._free_ranges[0] = _FreeRange(
                    0, self._slab_end - self._slab_start
                )
                self._free_count = 1
                return

            # Insert into sorted free list and coalesce neighbors.
            var pos = 0
            while (
                pos < self._free_count and self._free_ranges[pos].offset < off
            ):
                pos += 1

            var merge_left = (
                pos > 0
                and self._free_ranges[pos - 1].offset
                + self._free_ranges[pos - 1].size
                == off
            )
            var merge_right = (
                pos < self._free_count
                and off + total == self._free_ranges[pos].offset
            )

            if merge_left and merge_right:
                self._free_ranges[pos - 1].size += (
                    total + self._free_ranges[pos].size
                )
                var j = pos
                while j + 1 < self._free_count:
                    self._free_ranges[j] = self._free_ranges[j + 1]
                    j += 1
                self._free_count -= 1
            elif merge_left:
                self._free_ranges[pos - 1].size += total
            elif merge_right:
                self._free_ranges[pos].offset = off
                self._free_ranges[pos].size += total
            elif self._free_count < _ARENA_MAX_FREELIST:
                var j = self._free_count
                while j > pos:
                    self._free_ranges[j] = self._free_ranges[j - 1]
                    j -= 1
                self._free_ranges[pos] = _FreeRange(off, total)
                self._free_count += 1
            return

        # Fallback pointer -> std.memory.dealloc.
        _fallback_free(ptr)
        if self._fallback_live > 0:
            self._fallback_live -= 1


def _brotli_arena_alloc_cb(
    opaque: _BrotliOpaqueOpt, size: c_size_t
) abi(.c) -> _BrotliOpaqueOpt:
    guard case .some(op) = opaque else:
        return _fallback_alloc(size)
    var arena = op.unsafe_bitcast[_BrotliArena]()
    return arena[].alloc_bytes(Int(size))


def _brotli_arena_free_cb(
    opaque: _BrotliOpaqueOpt, address: _BrotliOpaqueOpt
) abi(.c):
    guard case .some(op) = opaque else:
        if case .some(p) = address:
            _fallback_free(p)
        return
    var arena = op.unsafe_bitcast[_BrotliArena]()
    arena[].free_bytes(address)


# ===-----------------------------------------------------------------------===#
# Lazy Process-Wide Singleton Slot (`std.ffi._Global`, LD-5 Safe)
# ===-----------------------------------------------------------------------===#


comptime _BROTLI_LOAD_FAILED: UInt64 = 1
comptime _BROTLI_SINGLETON_GLOBAL = _Global[
    "_perno_compress_brotli_singleton", _init_ffi_singleton_slot
]


@inline(.always)
def _parse_brotli_wbits(first_byte: UInt8) -> Int:
    """Parses RFC 7932 §9.1 stream header WBITS from the first byte of a Brotli stream.

    Returns WBITS in `10..24`, or `-1` for the reserved `0010001` prefix (invalid
    under standard RFC 7932 / large-window extension).
    """
    var b = Int(first_byte)
    if (b & 1) == 0:
        return 16
    var n = (b >> 1) & 0x07
    if n != 0:
        return 17 + n
    var m = (b >> 4) & 0x07
    if m == 0:
        return 17
    if m == 1:
        return -1
    return 8 + m


def _shared_brotli_slot() raises CompressError -> (
    MutPointer[_FfiSingletonSlot, MutUnsafeUntrackedOrigin]
):
    try:
        return _BROTLI_SINGLETON_GLOBAL.get_or_create_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
    except:
        raise CompressError.internal("failed to access brotli singleton slot")


@inline(.always)
def _pin_lib(ref lib: BrotliLib):
    """Prevents ASAP destruction of `BrotliLib` across indirect C-ABI calls."""
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](Pointer(to=lib).unsafe_bitcast[NoneType]())


@inline(.always)
def _pin_addr[T: AnyType](ref val: T):
    """Prevents Mojo ASAP destruction / LLVM dead-store elimination of C-ABI stack vars.
    """
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](Pointer(to=val).unsafe_bitcast[NoneType]())


# ===-----------------------------------------------------------------------===#
# BrotliLib (`Send + Sync`, Exact Teardown Order `_enc_dl`, `_dec_dl`, `_common_dl`)
# ===-----------------------------------------------------------------------===#


struct BrotliLib(Deinitable, Movable, Send, Sync):
    """Owns versioned `libbrotli{enc,dec,common}.1` handles and cached C-ABI symbols.

    Field declaration order (`_enc_dl`, `_dec_dl`, `_common_dl`) guarantees Mojo
    field teardown invokes `dlclose()` on `enc` and `dec` strictly BEFORE `common`.
    """

    var _enc_dl: OwnedDLHandle
    var _dec_dl: OwnedDLHandle
    var _common_dl: OwnedDLHandle
    var _enc_version: UInt32
    var _dec_version: UInt32

    var _fn_enc_version: _FnBrotliVersion
    var _fn_enc_create: _FnBrotliCreate
    var _fn_enc_destroy: _FnBrotliDestroy
    var _fn_enc_set_param: _FnBrotliSetParam
    var _fn_enc_compress_stream: _FnBrotliEncCompressStream
    var _fn_enc_is_finished: _FnBrotliUnaryBool
    var _fn_enc_has_more_output: _FnBrotliUnaryBool

    var _fn_dec_version: _FnBrotliVersion
    var _fn_dec_create: _FnBrotliCreate
    var _fn_dec_destroy: _FnBrotliDestroy
    var _fn_dec_set_param: _FnBrotliSetParam
    var _fn_dec_decompress_stream: _FnBrotliDecDecompressStream
    var _fn_dec_is_finished: _FnBrotliUnaryBool
    var _fn_dec_has_more_output: _FnBrotliUnaryBool

    def __init__(out self) raises CompressError:
        """Opens `libbrotlicommon.1` FIRST (`RTLD.NOW | RTLD.GLOBAL`), then `dec`
        and `enc` (`RTLD.NOW | RTLD.LOCAL`), verifies major version == 1, and
        caches all C-ABI symbols.
        """
        comptime assert size_of[_FnBrotliAlloc]() == 8
        comptime assert size_of[_FnBrotliFree]() == 8
        comptime assert size_of[_BrotliOpaqueOpt]() == 8
        comptime assert size_of[Optional[_ImmBytePtr]]() == 8
        comptime assert size_of[Optional[_BytePtr]]() == 8
        comptime assert size_of[_SizePtrOpt]() == 8

        var common_dl = open_dl_with_search(
            BROTLI_COMMON_SONAME, RTLD.NOW | RTLD.GLOBAL
        )
        var dec_dl = open_dl_with_search(
            BROTLI_DEC_SONAME, RTLD.NOW | RTLD.LOCAL
        )
        var enc_dl = open_dl_with_search(
            BROTLI_ENC_SONAME, RTLD.NOW | RTLD.LOCAL
        )

        var fn_dec_ver = resolve_sym[_FnBrotliVersion](
            dec_dl, "BrotliDecoderVersion"
        )
        var fn_enc_ver = resolve_sym[_FnBrotliVersion](
            enc_dl, "BrotliEncoderVersion"
        )
        var dec_ver = UInt32(fn_dec_ver())
        var enc_ver = UInt32(fn_enc_ver())
        if (dec_ver >> UInt32(24)) != UInt32(1) or (
            enc_ver >> UInt32(24)
        ) != UInt32(1):
            raise CompressError.codec_unavailable(
                "incompatible libbrotli version (require major == 1)"
            )

        self._enc_version = enc_ver
        self._dec_version = dec_ver
        self._fn_enc_version = fn_enc_ver
        self._fn_enc_create = resolve_sym[_FnBrotliCreate](
            enc_dl, "BrotliEncoderCreateInstance"
        )
        self._fn_enc_destroy = resolve_sym[_FnBrotliDestroy](
            enc_dl, "BrotliEncoderDestroyInstance"
        )
        self._fn_enc_set_param = resolve_sym[_FnBrotliSetParam](
            enc_dl, "BrotliEncoderSetParameter"
        )
        self._fn_enc_compress_stream = resolve_sym[_FnBrotliEncCompressStream](
            enc_dl, "BrotliEncoderCompressStream"
        )
        self._fn_enc_is_finished = resolve_sym[_FnBrotliUnaryBool](
            enc_dl, "BrotliEncoderIsFinished"
        )
        self._fn_enc_has_more_output = resolve_sym[_FnBrotliUnaryBool](
            enc_dl, "BrotliEncoderHasMoreOutput"
        )

        self._fn_dec_version = fn_dec_ver
        self._fn_dec_create = resolve_sym[_FnBrotliCreate](
            dec_dl, "BrotliDecoderCreateInstance"
        )
        self._fn_dec_destroy = resolve_sym[_FnBrotliDestroy](
            dec_dl, "BrotliDecoderDestroyInstance"
        )
        self._fn_dec_set_param = resolve_sym[_FnBrotliSetParam](
            dec_dl, "BrotliDecoderSetParameter"
        )
        self._fn_dec_decompress_stream = resolve_sym[
            _FnBrotliDecDecompressStream
        ](dec_dl, "BrotliDecoderDecompressStream")
        self._fn_dec_is_finished = resolve_sym[_FnBrotliUnaryBool](
            dec_dl, "BrotliDecoderIsFinished"
        )
        self._fn_dec_has_more_output = resolve_sym[_FnBrotliUnaryBool](
            dec_dl, "BrotliDecoderHasMoreOutput"
        )

        self._enc_dl = enc_dl^
        self._dec_dl = dec_dl^
        self._common_dl = common_dl^

    @staticmethod
    def shared() raises CompressError -> ArcPointer[Self]:
        """Returns the lazy process-wide `ArcPointer[BrotliLib]` singleton.

        Caches both successful load and load failure so missing native libraries
        never repeatedly re-probe the filesystem or contend on the init lock.
        """
        var slot = _shared_brotli_slot()
        var raw = slot[].ptr.load[ordering=.acquire]()
        if raw == _BROTLI_LOAD_FAILED:
            raise CompressError.codec_unavailable(
                "libbrotli unavailable (cached load failure)"
            )
        if raw != UInt64(0):
            var p = MutPointer[ArcPointer[Self], MutUnsafeUntrackedOrigin](
                unsafe_from_address=Int(raw)
            ).as_imm()
            return p[].copy()

        acquire_singleton_lock(slot[].lock)

        raw = slot[].ptr.load[ordering=.relaxed]()
        if raw == _BROTLI_LOAD_FAILED:
            release_singleton_lock(slot[].lock)
            raise CompressError.codec_unavailable(
                "libbrotli unavailable (cached load failure)"
            )
        if raw != UInt64(0):
            var p = MutPointer[ArcPointer[Self], MutUnsafeUntrackedOrigin](
                unsafe_from_address=Int(raw)
            ).as_imm()
            var cloned = p[].copy()
            release_singleton_lock(slot[].lock)
            return cloned^

        var arc: ArcPointer[Self]
        try:
            arc = ArcPointer(Self())
        except err:
            slot[].ptr.store[ordering=.release](_BROTLI_LOAD_FAILED)
            release_singleton_lock(slot[].lock)
            raise err^

        var mem = alloc(Layout[ArcPointer[Self]].single())
        var box_ptr = mem^.into_thin().unsafe_leak()
        box_ptr.unsafe_write(arc.copy())
        slot[].ptr.store[ordering=.release](UInt64(Int(box_ptr)))
        release_singleton_lock(slot[].lock)
        return arc^

    @staticmethod
    def is_available() -> Bool:
        """Returns `True` iff `libbrotli{common,dec,enc}.1` loaded (or load) cleanly.

        Result is cached process-wide on first call.
        """
        try:
            var slot = _shared_brotli_slot()
            var raw = slot[].ptr.load[ordering=.acquire]()
            if raw == _BROTLI_LOAD_FAILED:
                return False
            if raw != UInt64(0):
                return True
            _ = Self.shared()
            return True
        except:
            return False

    @inline(.always)
    def encoder_version(self) -> UInt32:
        return self._enc_version

    @inline(.always)
    def decoder_version(self) -> UInt32:
        return self._dec_version

    @inline(.always)
    def enc_create(self, arena_opaque: _BrotliOpaqueOpt) -> _BrotliOpaqueOpt:
        var r = self._fn_enc_create(
            _brotli_arena_alloc_cb,
            _brotli_arena_free_cb,
            arena_opaque,
        )
        _pin_lib(self)
        return r

    @inline(.always)
    def enc_destroy(self, state: _BrotliOpaque):
        self._fn_enc_destroy(state)
        _pin_lib(self)

    @inline(.always)
    def enc_set_param(
        self, state: _BrotliOpaque, param: c_int, value: c_uint
    ) -> Bool:
        var r = self._fn_enc_set_param(state, param, value)
        _pin_lib(self)
        return r != 0

    @inline(.always)
    def enc_compress_stream(
        self,
        state: _BrotliOpaque,
        op: c_int,
        mut available_in: c_size_t,
        mut next_in: Optional[_ImmBytePtr],
        mut available_out: c_size_t,
        mut next_out: Optional[_BytePtr],
    ) -> Bool:
        var r = self._fn_enc_compress_stream(
            state,
            op,
            Pointer(to=available_in).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=next_in).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=available_out).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=next_out).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            None,
        )
        _pin_lib(self)
        _pin_addr(available_in)
        _pin_addr(next_in)
        _pin_addr(available_out)
        _pin_addr(next_out)
        return r != 0

    @inline(.always)
    def enc_is_finished(self, state: _BrotliOpaque) -> Bool:
        var r = self._fn_enc_is_finished(state)
        _pin_lib(self)
        return r != 0

    @inline(.always)
    def enc_has_more_output(self, state: _BrotliOpaque) -> Bool:
        var r = self._fn_enc_has_more_output(state)
        _pin_lib(self)
        return r != 0

    @inline(.always)
    def dec_create(self, arena_opaque: _BrotliOpaqueOpt) -> _BrotliOpaqueOpt:
        var r = self._fn_dec_create(
            _brotli_arena_alloc_cb,
            _brotli_arena_free_cb,
            arena_opaque,
        )
        _pin_lib(self)
        return r

    @inline(.always)
    def dec_destroy(self, state: _BrotliOpaque):
        self._fn_dec_destroy(state)
        _pin_lib(self)

    @inline(.always)
    def dec_set_param(
        self, state: _BrotliOpaque, param: c_int, value: c_uint
    ) -> Bool:
        var r = self._fn_dec_set_param(state, param, value)
        _pin_lib(self)
        return r != 0

    @inline(.always)
    def dec_decompress_stream(
        self,
        state: _BrotliOpaque,
        mut available_in: c_size_t,
        mut next_in: Optional[_ImmBytePtr],
        mut available_out: c_size_t,
        mut next_out: Optional[_BytePtr],
    ) -> c_int:
        var r = self._fn_dec_decompress_stream(
            state,
            Pointer(to=available_in).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=next_in).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=available_out).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            Pointer(to=next_out).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            None,
        )
        _pin_lib(self)
        _pin_addr(available_in)
        _pin_addr(next_in)
        _pin_addr(available_out)
        _pin_addr(next_out)
        return r

    @inline(.always)
    def dec_is_finished(self, state: _BrotliOpaque) -> Bool:
        var r = self._fn_dec_is_finished(state)
        _pin_lib(self)
        return r != 0


# ===-----------------------------------------------------------------------===#
# Shard-Local (`!Send`) Arena-Backed BrotliEncoder & BrotliDecoder
# ===-----------------------------------------------------------------------===#


def _alloc_arena(
    capacity: Int,
) -> MutPointer[_BrotliArena, MutUnsafeUntrackedOrigin]:
    var a = alloc(Layout[_BrotliArena].single())
    var ptr = a^.unsafe_leak()

    def _mk() {capacity} -> _BrotliArena:
        return _BrotliArena(capacity)

    ptr.unsafe_write(init_with=_mk)
    return ptr


def _free_arena(ptr: MutPointer[_BrotliArena, MutUnsafeUntrackedOrigin]):
    ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[_BrotliArena](
            unsafe_owned_ptr=ptr,
            layout=Layout[_BrotliArena].single(),
        )
    )


struct BrotliEncoder(Deinitable, Movable):
    """Shard-local (`!Send`) streaming Brotli encoder backed by a custom arena.

    Defaults to web-tier **quality `4`** (`lgwin = 20`) with a configurable
    `arena_bytes` slab (default `BROTLI_DEFAULT_ENC_ARENA_BYTES = 4 MiB`)
    achieving `alloc_spy == 0` across `reset()` / `encode_into()` cycles,
    while transparently falling back to `malloc`/`free` for larger windows or
    high-quality configurations (e.g. quality 11 / lgwin 24).
    """

    var _lib: ArcPointer[BrotliLib]
    var _arena: Optional[MutPointer[_BrotliArena, MutUnsafeUntrackedOrigin]]
    var _state: _BrotliOpaqueOpt
    var _quality: Int
    var _lgwin: Int
    var _scratch: List[UInt8]
    var _finished: Bool

    def __init__(
        out self,
        quality: Int = BROTLI_DEFAULT_QUALITY,
        lgwin: Int = BROTLI_DEFAULT_LGWIN,
        arena_bytes: Int = BROTLI_DEFAULT_ENC_ARENA_BYTES,
    ) raises CompressError:
        var lib = BrotliLib.shared()
        self = Self(lib^, quality=quality, lgwin=lgwin, arena_bytes=arena_bytes)

    def __init__(
        out self,
        var lib: ArcPointer[BrotliLib],
        quality: Int = BROTLI_DEFAULT_QUALITY,
        lgwin: Int = BROTLI_DEFAULT_LGWIN,
        arena_bytes: Int = BROTLI_DEFAULT_ENC_ARENA_BYTES,
    ) raises CompressError:
        if quality < 0 or quality > 11:
            raise CompressError.invalid_config(
                "brotli quality must be in 0..11"
            )
        if lgwin < 10 or lgwin > 24:
            raise CompressError.invalid_config("brotli lgwin must be in 10..24")
        if arena_bytes < 0:
            raise CompressError.invalid_config(
                "brotli arena_bytes must be >= 0"
            )

        var eff_arena = (
            arena_bytes if arena_bytes > 0 else BROTLI_DEFAULT_ENC_ARENA_BYTES
        )
        var arena = _alloc_arena(eff_arena)
        var scratch = List[UInt8]()
        scratch.resize(_BROTLI_SCRATCH_BYTES, UInt8(0))

        self._lib = lib^
        self._arena = Optional(arena)
        self._state = None
        self._quality = quality
        self._lgwin = lgwin
        self._scratch = scratch^
        self._finished = False

        try:
            self._recreate_state()
        except err:
            if case .some(st) = self._state:
                self._lib[].enc_destroy(st)
                self._state = None
            if case .some(ap) = self._arena:
                _free_arena(ap)
                self._arena = None
            raise err^

    def __init__(out self, *, deinit move: Self):
        self._lib = move._lib^
        self._arena = move._arena
        self._state = move._state
        self._quality = move._quality
        self._lgwin = move._lgwin
        self._scratch = move._scratch^
        self._finished = move._finished

    def __deinit__(deinit self):
        # Destroy Brotli C state strictly BEFORE freeing arena and releasing `_lib`.
        if case .some(st) = self._state:
            self._lib[].enc_destroy(st)
        if case .some(ap) = self._arena:
            _free_arena(ap)

    def _recreate_state(mut self) raises CompressError:
        if case .some(st) = self._state:
            self._lib[].enc_destroy(st)
            self._state = None
        guard case .some(ap) = self._arena else:
            raise CompressError.internal("BrotliEncoder arena missing")
        var op = Optional(ap.unsafe_bitcast[NoneType]())
        var st_opt = self._lib[].enc_create(op)
        guard case .some(st) = st_opt else:
            raise CompressError.internal("BrotliEncoderCreateInstance failed")
        if not self._lib[].enc_set_param(
            st, BROTLI_PARAM_QUALITY, c_uint(self._quality)
        ):
            self._lib[].enc_destroy(st)
            raise CompressError.invalid_config(
                "BrotliEncoderSetParameter(QUALITY) failed"
            )
        if not self._lib[].enc_set_param(
            st, BROTLI_PARAM_LGWIN, c_uint(self._lgwin)
        ):
            self._lib[].enc_destroy(st)
            raise CompressError.invalid_config(
                "BrotliEncoderSetParameter(LGWIN) failed"
            )
        self._state = Optional(st)
        self._finished = False

    @inline(.always)
    def arena_capacity(self) -> Int:
        """Capacity in bytes of this encoder's custom slab arena."""
        if case .some(ap) = self._arena:
            return ap[].capacity()
        return 0

    @inline(.always)
    def fallback_alloc_count(self) -> UInt64:
        """Number of times the custom arena fell back to system `malloc`."""
        if case .some(ap) = self._arena:
            return ap[].fallback_alloc_count()
        return 0

    def reset(mut self) raises CompressError:
        """Re-initializes Brotli encoder state inside the pre-allocated arena (`alloc_spy == 0` at default quality).
        """
        self._recreate_state()

    def _drive(
        mut self, src: Span[UInt8, _], mut out: BytesMut, op: c_int
    ) raises CompressError:
        guard case .some(st) = self._state else:
            raise CompressError.internal("BrotliEncoder state missing")

        var avail_in = c_size_t(len(src))
        var next_in: Optional[_ImmBytePtr] = (
            Optional(
                src.unsafe_ptr()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            ) if len(src)
            > 0 else None
        )
        var sptr = self._scratch.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var slen = c_size_t(len(self._scratch))

        while True:
            var avail_out = slen
            var next_out: Optional[_BytePtr] = Optional(sptr)
            var ok = self._lib[].enc_compress_stream(
                st,
                op,
                avail_in,
                next_in,
                avail_out,
                next_out,
            )
            if not ok:
                raise CompressError.internal(
                    "BrotliEncoderCompressStream failed"
                )
            var produced = Int(slen - avail_out)
            if produced > 0:
                out.extend(
                    Span(self._scratch).unsafe_subspan(
                        offset=0, length=produced
                    )
                )
            if op == BROTLI_OPERATION_PROCESS:
                if avail_in == c_size_t(
                    0
                ) and not self._lib[].enc_has_more_output(st):
                    break
            elif op == BROTLI_OPERATION_FLUSH:
                if avail_in == c_size_t(
                    0
                ) and not self._lib[].enc_has_more_output(st):
                    break
            else:
                if self._lib[].enc_is_finished(st):
                    break

    def write(
        mut self, chunk: Span[UInt8, _], mut out: BytesMut
    ) raises CompressError:
        if self._finished:
            self.reset()
        if len(chunk) > 0:
            self._drive(chunk, out, BROTLI_OPERATION_PROCESS)

    def flush(mut self, mut out: BytesMut) raises CompressError:
        if self._finished:
            return
        var empty = StaticString("").as_bytes()
        self._drive(empty, out, BROTLI_OPERATION_FLUSH)

    def finish(mut self, mut out: BytesMut) raises CompressError:
        if self._finished:
            return
        var empty = StaticString("").as_bytes()
        self._drive(empty, out, BROTLI_OPERATION_FINISH)
        self._finished = True

    def encode_into(
        mut self, src: Span[UInt8, _], mut out: BytesMut
    ) raises CompressError:
        """Encodes `src` as a complete Brotli stream into `out`."""
        self.reset()
        self._drive(src, out, BROTLI_OPERATION_FINISH)
        self._finished = True

    @staticmethod
    def encode(
        src: Span[UInt8, _],
        quality: Int = BROTLI_DEFAULT_QUALITY,
        lgwin: Int = BROTLI_DEFAULT_LGWIN,
    ) raises CompressError -> Bytes:
        var enc = Self(quality=quality, lgwin=lgwin)
        var est = len(src) // 2 + 64
        if est < 64:
            est = 64
        var out = BytesMut(capacity=est)
        enc.encode_into(src, out)
        return out^.freeze()


struct BrotliDecoder(Deinitable, Movable):
    """Shard-local (`!Send`) streaming Brotli decoder backed by a custom arena.

    Enforces `DecompressionLimits` on EVERY output chunk, uses a configurable
    slab arena (default `BROTLI_DEFAULT_DEC_ARENA_BYTES = 2 MiB`) to achieve
    `alloc_spy == 0` in steady state for standard web windows, and gracefully
    falls back to `malloc`/`free` for oversized windows.
    """

    var _lib: ArcPointer[BrotliLib]
    var _arena: Optional[MutPointer[_BrotliArena, MutUnsafeUntrackedOrigin]]
    var _state: _BrotliOpaqueOpt
    var _scratch: List[UInt8]
    var _max_wbits: Int
    var _header_checked: Bool
    var _budget: DecompressionBudget
    var _finished: Bool
    var _saw_input: Bool

    def __init__(
        out self,
        max_wbits: Int = BROTLI_DEFAULT_MAX_WBITS,
        arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ) raises CompressError:
        var lib = BrotliLib.shared()
        self = Self(lib^, max_wbits=max_wbits, arena_bytes=arena_bytes)

    def __init__(
        out self,
        var lib: ArcPointer[BrotliLib],
        max_wbits: Int = BROTLI_DEFAULT_MAX_WBITS,
        arena_bytes: Int = BROTLI_DEFAULT_DEC_ARENA_BYTES,
    ) raises CompressError:
        if max_wbits < 10 or max_wbits > 24:
            raise CompressError.invalid_config(
                "brotli max_wbits must be in 10..24"
            )
        if arena_bytes < 0:
            raise CompressError.invalid_config(
                "brotli arena_bytes must be >= 0"
            )
        var eff_arena = (
            arena_bytes if arena_bytes > 0 else BROTLI_DEFAULT_DEC_ARENA_BYTES
        )
        var arena = _alloc_arena(eff_arena)
        var scratch = List[UInt8]()
        scratch.resize(_BROTLI_SCRATCH_BYTES, UInt8(0))

        self._lib = lib^
        self._arena = Optional(arena)
        self._state = None
        self._scratch = scratch^
        self._max_wbits = max_wbits
        self._header_checked = False
        self._budget = DecompressionBudget()
        self._finished = False
        self._saw_input = False

        try:
            self._recreate_state()
        except err:
            if case .some(st) = self._state:
                self._lib[].dec_destroy(st)
                self._state = None
            if case .some(ap) = self._arena:
                _free_arena(ap)
                self._arena = None
            raise err^

    def __init__(out self, *, deinit move: Self):
        self._lib = move._lib^
        self._arena = move._arena
        self._state = move._state
        self._scratch = move._scratch^
        self._max_wbits = move._max_wbits
        self._header_checked = move._header_checked
        self._budget = move._budget
        self._finished = move._finished
        self._saw_input = move._saw_input

    def __deinit__(deinit self):
        # Destroy Brotli C state strictly BEFORE freeing arena and releasing `_lib`.
        if case .some(st) = self._state:
            self._lib[].dec_destroy(st)
        if case .some(ap) = self._arena:
            _free_arena(ap)

    def _recreate_state(mut self) raises CompressError:
        if case .some(st) = self._state:
            self._lib[].dec_destroy(st)
            self._state = None
        guard case .some(ap) = self._arena else:
            raise CompressError.internal("BrotliDecoder arena missing")
        var op = Optional(ap.unsafe_bitcast[NoneType]())
        var st_opt = self._lib[].dec_create(op)
        guard case .some(st) = st_opt else:
            raise CompressError.internal("BrotliDecoderCreateInstance failed")
        self._state = Optional(st)
        self._header_checked = False
        self._budget.reset()
        self._finished = False
        self._saw_input = False

    @inline(.always)
    def arena_capacity(self) -> Int:
        """Capacity in bytes of this decoder's custom slab arena."""
        if case .some(ap) = self._arena:
            return ap[].capacity()
        return 0

    @inline(.always)
    def fallback_alloc_count(self) -> UInt64:
        """Number of times the custom arena fell back to system `malloc`."""
        if case .some(ap) = self._arena:
            return ap[].fallback_alloc_count()
        return 0

    def reset(mut self) raises CompressError:
        """Re-initializes Brotli decoder state inside the pre-allocated arena (`alloc_spy == 0`).
        """
        self._recreate_state()

    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        guard case .some(st) = self._state else:
            raise CompressError.internal("BrotliDecoder state missing")
        var n = len(chunk)
        if n == 0:
            return
        if self._finished:
            raise CompressError.corrupt("trailing bytes after brotli stream")
        if not self._header_checked:
            var wbits = _parse_brotli_wbits(chunk[0])
            if wbits < 0:
                raise CompressError.corrupt("invalid brotli stream WBITS")
            if wbits > self._max_wbits:
                raise CompressError.bomb(
                    "brotli stream WBITS exceeds max_wbits"
                )
            self._header_checked = True
        self._saw_input = True
        self._budget.account_input(
            n, limits, "brotli compressed input exceeds max_compressed_bytes"
        )

        var avail_in = c_size_t(n)
        var next_in: Optional[_ImmBytePtr] = Optional(
            chunk.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        var sptr = self._scratch.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var slen = c_size_t(len(self._scratch))

        while True:
            var avail_out = slen
            var next_out: Optional[_BytePtr] = Optional(sptr)
            var res = self._lib[].dec_decompress_stream(
                st,
                avail_in,
                next_in,
                avail_out,
                next_out,
            )
            var produced = Int(slen - avail_out)
            if produced > 0:
                self._budget.account_output(produced, compressed_basis, limits)
                out.extend(
                    Span(self._scratch).unsafe_subspan(
                        offset=0, length=produced
                    )
                )

            if res == BROTLI_DECODER_RESULT_SUCCESS:
                self._finished = True
                if avail_in != c_size_t(0):
                    raise CompressError.corrupt(
                        "trailing bytes after brotli stream"
                    )
                break
            elif res == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT:
                continue
            elif res == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT:
                break
            else:
                raise CompressError.corrupt("brotli decompression error")

    def finish(
        mut self,
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        _ = out
        _ = limits
        _ = compressed_basis
        if not self._saw_input or not self._finished:
            raise CompressError.corrupt("truncated brotli stream")

    def decode_into(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        """Decompresses a Brotli stream into `out` (`alloc_spy == 0` steady state).
        """
        self.reset()
        var basis = compressed_basis if compressed_basis >= 0 else len(data)
        self.write(data, out, limits, compressed_basis=basis)
        self.finish(out, limits, compressed_basis=basis)

    @staticmethod
    def decode(
        data: Span[UInt8, _],
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
        max_wbits: Int = BROTLI_DEFAULT_MAX_WBITS,
    ) raises CompressError -> Bytes:
        var dec = Self(max_wbits=max_wbits)
        var init_cap = len(data) * 2
        if init_cap > 65536:
            init_cap = 65536
        if init_cap < 64:
            init_cap = 64
        var out = BytesMut(capacity=init_cap)
        dec.decode_into(data, out, limits, compressed_basis=compressed_basis)
        return out^.freeze()
