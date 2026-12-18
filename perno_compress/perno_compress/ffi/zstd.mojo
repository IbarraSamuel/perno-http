"""Versioned `libzstd.1` dynamic loader, cached C-ABI bindings, and pooled `ZstdEncoder`/`ZstdDecoder`.

Security & Lifecycle Invariants:
  - Strictly versioned SONAME (`libzstd.1.dylib` / `libzstd.so.1`) opened with
    `RTLD.NOW | RTLD.LOCAL` via 3-step search.
  - Startup ABI probe asserts `10500 <= ZSTD_versionNumber() < 20000`.
  - All C symbols resolved once in `ZstdLib.__init__` (zero hot-path `dlsym`);
    `_pin_lib(self)` inline-asm barrier invoked after EVERY indirect C call.
  - Lazy process-wide `ArcPointer[ZstdLib]` singleton via zero-init
    `pop.global_alloc` atomic + spinlock (`ZstdLib.shared()`), PLUS public
    non-singleton `ZstdLib()` constructor for clean LSan leak verification.
  - Web-tier default level `3`; pooled shard-local (`!Send`) `ZstdEncoder` /
    `ZstdDecoder` using `ZSTD_CCtx_reset(..., ZSTD_reset_session_only)` and
    `ZSTD_DCtx_reset(..., ZSTD_reset_session_only)` (`alloc_spy == 0`).
  - Decompression enforces `ZSTD_d_windowLogMax = 23` (8 MiB cap), NEVER
    pre-allocates from `ZSTD_getFrameContentSize()`, and checks
    `DecompressionLimits` on every output chunk.
"""

from std.atomic import Atomic
from std.collections import List, Span
from std.ffi import OwnedDLHandle, RTLD, c_int, c_size_t, c_uint
from std.memory import (
    ArcPointer,
    ImmOpaquePointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
)
from std.sys import (
    CompilationTarget,
    align_of,
    inlined_assembly,
    size_of,
)

from perno.bytes import Bytes, BytesMut
from perno.spi import Send, Sync, cpu_relax
from perno_compress._compat import _get_kgen_string
from perno_compress.error import (
    CompressError,
    DecompressionLimits,
    check_decompression_limits,
)
from perno_compress.ffi import open_dl_with_search, resolve_sym


# ===-----------------------------------------------------------------------===#
# Versioned SONAME & Verified `zstd.h` ABI Constants
# ===-----------------------------------------------------------------------===#


comptime ZSTD_SONAME: StaticString = (
    "libzstd.1.dylib" if CompilationTarget.is_macos() else "libzstd.so.1"
)

comptime ZSTD_DEFAULT_LEVEL: Int = 3
comptime ZSTD_WINDOW_LOG_MAX: Int = 23  # 8 MiB max decompression window

comptime ZSTD_C_COMPRESSION_LEVEL: c_int = 100
comptime ZSTD_C_WINDOW_LOG: c_int = 101
comptime ZSTD_D_WINDOW_LOG_MAX: c_int = 100

comptime ZSTD_RESET_SESSION_ONLY: c_int = 1
comptime ZSTD_RESET_PARAMETERS: c_int = 2
comptime ZSTD_RESET_SESSION_AND_PARAMETERS: c_int = 3

comptime ZSTD_E_CONTINUE: c_int = 0
comptime ZSTD_E_FLUSH: c_int = 1
comptime ZSTD_E_END: c_int = 2

comptime _ZSTD_ERR_WINDOW_TOO_LARGE: UInt64 = 16
comptime _ZSTD_SCRATCH_BYTES: Int = 16384

comptime _ZstdOpaque = MutOpaquePointer[MutUntrackedOrigin]
comptime _ZstdImmOpaque = ImmOpaquePointer[ImmUntrackedOrigin]
comptime _ZstdOpaqueOpt = Optional[_ZstdOpaque]
comptime _ZstdImmOpaqueOpt = Optional[_ZstdImmOpaque]


@fieldwise_init
struct ZstdInBuffer(Copyable, Defaultable, Movable):
    """C-ABI mirror of `ZSTD_inBuffer` (`struct ZSTD_inBuffer_s`)."""

    var src: _ZstdImmOpaqueOpt
    var size: c_size_t
    var pos: c_size_t

    @inline(.always)
    def __init__(out self):
        self.src = None
        self.size = 0
        self.pos = 0


@fieldwise_init
struct ZstdOutBuffer(Copyable, Defaultable, Movable):
    """C-ABI mirror of `ZSTD_outBuffer` (`struct ZSTD_outBuffer_s`)."""

    var dst: _ZstdOpaqueOpt
    var size: c_size_t
    var pos: c_size_t

    @inline(.always)
    def __init__(out self):
        self.dst = None
        self.size = 0
        self.pos = 0


# ===-----------------------------------------------------------------------===#
# Cached C-ABI Function Pointer Types
# ===-----------------------------------------------------------------------===#


comptime _FnZstdVersionNumber = def() thin abi(.c) -> c_uint
comptime _FnZstdIsError = def(c_size_t) thin abi(.c) -> c_uint
comptime _FnZstdCreateCtx = def() thin abi(.c) -> _ZstdOpaqueOpt
comptime _FnZstdFreeCtx = def(_ZstdOpaque) thin abi(.c) -> c_size_t
comptime _FnZstdCtxReset = def(_ZstdOpaque, c_int) thin abi(.c) -> c_size_t
comptime _FnZstdCtxSetParam = def(_ZstdOpaque, c_int, c_int) thin abi(
    .c
) -> c_size_t
comptime _FnZstdCompressStream2 = def(
    _ZstdOpaque,
    MutPointer[ZstdOutBuffer, MutUntrackedOrigin],
    MutPointer[ZstdInBuffer, MutUntrackedOrigin],
    c_int,
) thin abi(.c) -> c_size_t
comptime _FnZstdDecompressStream = def(
    _ZstdOpaque,
    MutPointer[ZstdOutBuffer, MutUntrackedOrigin],
    MutPointer[ZstdInBuffer, MutUntrackedOrigin],
) thin abi(.c) -> c_size_t
comptime _FnZstdStreamSize = def() thin abi(.c) -> c_size_t


# ===-----------------------------------------------------------------------===#
# Lazy Process-Wide Singleton Slots (Zero-Init BSS, LD-5 Safe)
# ===-----------------------------------------------------------------------===#


comptime _ZSTD_ZERO_U64: UInt64 = 0
comptime _ZSTD_LOAD_FAILED: UInt64 = 1


@inline(.never)
def _shared_zstd_lock_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_compress_zstd_lock"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZSTD_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.never)
def _shared_zstd_ptr_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_compress_zstd_ptr"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZSTD_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.always)
def _pin_lib(ref lib: ZstdLib):
    """Prevents ASAP destruction of `ZstdLib` across indirect C-ABI calls."""
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](Pointer(to=lib).unsafe_bitcast[NoneType]())


@inline(.always)
def _pin_addr[T: AnyType](ref val: T):
    """Prevents Mojo ASAP destruction / LLVM dead-store elimination of C-ABI stack buffers.
    """
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](Pointer(to=val).unsafe_bitcast[NoneType]())


# ===-----------------------------------------------------------------------===#
# ZstdLib (`Send + Sync`, Owns `OwnedDLHandle` + Cached Symbols)
# ===-----------------------------------------------------------------------===#


struct ZstdLib(Deinitable, Movable, Send, Sync):
    """Owns the versioned `libzstd.1` `OwnedDLHandle` and cached C-ABI symbols.

    Use `ZstdLib.shared()` in production for lazy process-wide sharing, or
    construct `ZstdLib()` directly for non-singleton ASan/LSan lifecycle tests.
    """

    var _dl: OwnedDLHandle
    var _version: UInt32
    var _fn_version_number: _FnZstdVersionNumber
    var _fn_is_error: _FnZstdIsError
    var _fn_create_cctx: _FnZstdCreateCtx
    var _fn_free_cctx: _FnZstdFreeCtx
    var _fn_create_dctx: _FnZstdCreateCtx
    var _fn_free_dctx: _FnZstdFreeCtx
    var _fn_cctx_reset: _FnZstdCtxReset
    var _fn_dctx_reset: _FnZstdCtxReset
    var _fn_cctx_set_param: _FnZstdCtxSetParam
    var _fn_dctx_set_param: _FnZstdCtxSetParam
    var _fn_compress_stream2: _FnZstdCompressStream2
    var _fn_decompress_stream: _FnZstdDecompressStream
    var _fn_cstream_out_size: _FnZstdStreamSize
    var _fn_dstream_out_size: _FnZstdStreamSize

    def __init__(out self) raises CompressError:
        """Loads `libzstd.1`, validates ABI `10500 <= ver < 20000`, and caches symbols.
        """
        comptime assert size_of[ZstdInBuffer]() == 24
        comptime assert align_of[ZstdInBuffer]() == 8
        comptime assert size_of[ZstdOutBuffer]() == 24
        comptime assert align_of[ZstdOutBuffer]() == 8

        var dl = open_dl_with_search(ZSTD_SONAME, RTLD.NOW | RTLD.LOCAL)
        var fn_ver = resolve_sym[_FnZstdVersionNumber](dl, "ZSTD_versionNumber")
        var ver = UInt32(fn_ver())
        if ver < UInt32(10500) or ver >= UInt32(20000):
            raise CompressError.codec_unavailable(
                "incompatible libzstd version (require >= 1.5, < 2.0)"
            )

        self._version = ver
        self._fn_version_number = fn_ver
        self._fn_is_error = resolve_sym[_FnZstdIsError](dl, "ZSTD_isError")
        self._fn_create_cctx = resolve_sym[_FnZstdCreateCtx](
            dl, "ZSTD_createCCtx"
        )
        self._fn_free_cctx = resolve_sym[_FnZstdFreeCtx](dl, "ZSTD_freeCCtx")
        self._fn_create_dctx = resolve_sym[_FnZstdCreateCtx](
            dl, "ZSTD_createDCtx"
        )
        self._fn_free_dctx = resolve_sym[_FnZstdFreeCtx](dl, "ZSTD_freeDCtx")
        self._fn_cctx_reset = resolve_sym[_FnZstdCtxReset](
            dl, "ZSTD_CCtx_reset"
        )
        self._fn_dctx_reset = resolve_sym[_FnZstdCtxReset](
            dl, "ZSTD_DCtx_reset"
        )
        self._fn_cctx_set_param = resolve_sym[_FnZstdCtxSetParam](
            dl, "ZSTD_CCtx_setParameter"
        )
        self._fn_dctx_set_param = resolve_sym[_FnZstdCtxSetParam](
            dl, "ZSTD_DCtx_setParameter"
        )
        self._fn_compress_stream2 = resolve_sym[_FnZstdCompressStream2](
            dl, "ZSTD_compressStream2"
        )
        self._fn_decompress_stream = resolve_sym[_FnZstdDecompressStream](
            dl, "ZSTD_decompressStream"
        )
        self._fn_cstream_out_size = resolve_sym[_FnZstdStreamSize](
            dl, "ZSTD_CStreamOutSize"
        )
        self._fn_dstream_out_size = resolve_sym[_FnZstdStreamSize](
            dl, "ZSTD_DStreamOutSize"
        )
        self._dl = dl^

    @staticmethod
    def shared() raises CompressError -> ArcPointer[Self]:
        """Returns the lazy process-wide `ArcPointer[ZstdLib]` singleton.

        Caches both successful load and load failure so missing native libraries
        never repeatedly re-probe the filesystem or contend on the init lock.
        """
        var ptr_slot = _shared_zstd_ptr_slot()
        var raw = ptr_slot[].load[ordering=.acquire]()
        if raw == _ZSTD_LOAD_FAILED:
            raise CompressError.codec_unavailable(
                "libzstd unavailable (cached load failure)"
            )
        if raw != UInt64(0):
            var p = MutPointer[ArcPointer[Self], MutUntrackedOrigin](
                unsafe_from_address=Int(raw)
            ).as_imm()
            return p[].copy()

        var lock = _shared_zstd_lock_slot()
        while True:
            var expected = UInt64(0)
            if lock[].compare_exchange[
                success_ordering=.acquire, failure_ordering=.relaxed
            ](expected, UInt64(1)):
                break
            while lock[].load[ordering=.relaxed]() != UInt64(0):
                cpu_relax()

        raw = ptr_slot[].load[ordering=.relaxed]()
        if raw == _ZSTD_LOAD_FAILED:
            lock[].store[ordering=.release](UInt64(0))
            raise CompressError.codec_unavailable(
                "libzstd unavailable (cached load failure)"
            )
        if raw != UInt64(0):
            var p = MutPointer[ArcPointer[Self], MutUntrackedOrigin](
                unsafe_from_address=Int(raw)
            ).as_imm()
            var cloned = p[].copy()
            lock[].store[ordering=.release](UInt64(0))
            return cloned^

        var arc: ArcPointer[Self]
        try:
            arc = ArcPointer(Self())
        except err:
            ptr_slot[].store[ordering=.release](_ZSTD_LOAD_FAILED)
            lock[].store[ordering=.release](UInt64(0))
            raise err^

        var mem = alloc(Layout[ArcPointer[Self]].single())
        var box_ptr = mem^.into_thin().unsafe_leak()
        box_ptr.unsafe_write(arc.copy())
        ptr_slot[].store[ordering=.release](UInt64(Int(box_ptr)))
        lock[].store[ordering=.release](UInt64(0))
        return arc^

    @staticmethod
    def is_available() -> Bool:
        """Returns `True` iff `libzstd.1` loaded (or loads) cleanly.

        Result is cached process-wide on first call.
        """
        var raw = _shared_zstd_ptr_slot()[].load[ordering=.acquire]()
        if raw == _ZSTD_LOAD_FAILED:
            return False
        if raw != UInt64(0):
            return True
        try:
            _ = Self.shared()
            return True
        except:
            return False

    @inline(.always)
    def version_number(self) -> UInt32:
        return self._version

    @inline(.always)
    def is_error(self, code: c_size_t) -> Bool:
        var r = self._fn_is_error(code)
        _pin_lib(self)
        return r != 0

    @inline(.always)
    def create_cctx(self) -> _ZstdOpaqueOpt:
        var r = self._fn_create_cctx()
        _pin_lib(self)
        return r

    @inline(.always)
    def free_cctx(self, cctx: _ZstdOpaque):
        _ = self._fn_free_cctx(cctx)
        _pin_lib(self)

    @inline(.always)
    def create_dctx(self) -> _ZstdOpaqueOpt:
        var r = self._fn_create_dctx()
        _pin_lib(self)
        return r

    @inline(.always)
    def free_dctx(self, dctx: _ZstdOpaque):
        _ = self._fn_free_dctx(dctx)
        _pin_lib(self)

    @inline(.always)
    def cctx_reset(self, cctx: _ZstdOpaque, directive: c_int) -> c_size_t:
        var r = self._fn_cctx_reset(cctx, directive)
        _pin_lib(self)
        return r

    @inline(.always)
    def dctx_reset(self, dctx: _ZstdOpaque, directive: c_int) -> c_size_t:
        var r = self._fn_dctx_reset(dctx, directive)
        _pin_lib(self)
        return r

    @inline(.always)
    def cctx_set_param(
        self, cctx: _ZstdOpaque, param: c_int, value: c_int
    ) -> c_size_t:
        var r = self._fn_cctx_set_param(cctx, param, value)
        _pin_lib(self)
        return r

    @inline(.always)
    def dctx_set_param(
        self, dctx: _ZstdOpaque, param: c_int, value: c_int
    ) -> c_size_t:
        var r = self._fn_dctx_set_param(dctx, param, value)
        _pin_lib(self)
        return r

    @inline(.always)
    def compress_stream2(
        self,
        cctx: _ZstdOpaque,
        mut output: ZstdOutBuffer,
        mut input: ZstdInBuffer,
        end_op: c_int,
    ) -> c_size_t:
        var r = self._fn_compress_stream2(
            cctx,
            Pointer(to=output).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=input).unsafe_origin_cast[MutUntrackedOrigin](),
            end_op,
        )
        _pin_lib(self)
        _pin_addr(output)
        _pin_addr(input)
        return r

    @inline(.always)
    def decompress_stream(
        self,
        dctx: _ZstdOpaque,
        mut output: ZstdOutBuffer,
        mut input: ZstdInBuffer,
    ) -> c_size_t:
        var r = self._fn_decompress_stream(
            dctx,
            Pointer(to=output).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=input).unsafe_origin_cast[MutUntrackedOrigin](),
        )
        _pin_lib(self)
        _pin_addr(output)
        _pin_addr(input)
        return r

    @inline(.always)
    def cstream_out_size(self) -> Int:
        var r = Int(self._fn_cstream_out_size())
        _pin_lib(self)
        return r

    @inline(.always)
    def dstream_out_size(self) -> Int:
        var r = Int(self._fn_dstream_out_size())
        _pin_lib(self)
        return r


# ===-----------------------------------------------------------------------===#
# Shard-Local (`!Send`) Pooled ZstdEncoder & ZstdDecoder (`alloc_spy == 0`)
# ===-----------------------------------------------------------------------===#


struct ZstdEncoder(Deinitable, Movable):
    """Shard-local (`!Send`) reusable Zstandard streaming encoder.

    Defaults to web-tier level `3`; reuses its `ZSTD_CCtx` via
    `ZSTD_CCtx_reset(..., ZSTD_reset_session_only)` for `alloc_spy == 0`
    steady-state operation.
    """

    var _lib: ArcPointer[ZstdLib]
    var _cctx: _ZstdOpaqueOpt
    var _level: Int
    var _window_log: Int
    var _scratch: List[UInt8]
    var _finished: Bool

    def __init__(
        out self, level: Int = ZSTD_DEFAULT_LEVEL, window_log: Int = 0
    ) raises CompressError:
        var lib = ZstdLib.shared()
        self = Self(lib^, level=level, window_log=window_log)

    def __init__(
        out self,
        var lib: ArcPointer[ZstdLib],
        level: Int = ZSTD_DEFAULT_LEVEL,
        window_log: Int = 0,
    ) raises CompressError:
        var cctx_opt = lib[].create_cctx()
        guard case .some(cctx) = cctx_opt else:
            raise CompressError.internal("ZSTD_createCCtx failed")

        var r_lvl = lib[].cctx_set_param(
            cctx, ZSTD_C_COMPRESSION_LEVEL, c_int(level)
        )
        if lib[].is_error(r_lvl):
            lib[].free_cctx(cctx)
            raise CompressError.invalid_config("invalid zstd compression level")

        if window_log < 0:
            lib[].free_cctx(cctx)
            raise CompressError.invalid_config("invalid zstd windowLog")

        # Cap encoder windowLog at <= 23 (8 MiB) for every level (RFC 9659 §3).
        # Levels 20..22 default to windowLog 25..27 in libzstd, which browsers
        # and HTTP zstd decoders (windowLogMax=23) reject.
        var effective_window_log = window_log
        if effective_window_log > ZSTD_WINDOW_LOG_MAX:
            effective_window_log = ZSTD_WINDOW_LOG_MAX
        elif effective_window_log == 0 and level > 19:
            effective_window_log = ZSTD_WINDOW_LOG_MAX

        if effective_window_log > 0:
            var r_wl = lib[].cctx_set_param(
                cctx, ZSTD_C_WINDOW_LOG, c_int(effective_window_log)
            )
            if lib[].is_error(r_wl):
                lib[].free_cctx(cctx)
                raise CompressError.invalid_config("invalid zstd windowLog")

        var scratch = List[UInt8]()
        scratch.resize(_ZSTD_SCRATCH_BYTES, UInt8(0))

        self._lib = lib^
        self._cctx = Optional(cctx)
        self._level = level
        self._window_log = effective_window_log
        self._scratch = scratch^
        self._finished = False

    def __init__(out self, *, deinit move: Self):
        self._lib = move._lib^
        self._cctx = move._cctx
        self._level = move._level
        self._window_log = move._window_log
        self._scratch = move._scratch^
        self._finished = move._finished

    def __deinit__(deinit self):
        if case .some(cctx) = self._cctx:
            self._lib[].free_cctx(cctx)

    def reset(mut self) raises CompressError:
        """Resets the current compression session while retaining allocated `ZSTD_CCtx` tables.
        """
        guard case .some(cctx) = self._cctx else:
            raise CompressError.internal("ZstdEncoder context missing")
        var r = self._lib[].cctx_reset(cctx, ZSTD_RESET_SESSION_ONLY)
        if self._lib[].is_error(r):
            raise CompressError.internal("ZSTD_CCtx_reset failed")
        self._finished = False

    def _drive(
        mut self,
        src: Span[UInt8, _],
        mut out: BytesMut,
        end_op: c_int,
    ) raises CompressError:
        guard case .some(cctx) = self._cctx else:
            raise CompressError.internal("ZstdEncoder context missing")

        var ib = ZstdInBuffer(
            src=Optional(
                src.unsafe_ptr()
                .unsafe_bitcast[NoneType]()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUntrackedOrigin]()
            ) if len(src)
            > 0 else None,
            size=c_size_t(len(src)),
            pos=c_size_t(0),
        )
        var sptr = (
            self._scratch.unsafe_ptr()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        var slen = c_size_t(len(self._scratch))

        while True:
            var ob = ZstdOutBuffer(
                dst=Optional(sptr),
                size=slen,
                pos=c_size_t(0),
            )
            var ret = self._lib[].compress_stream2(cctx, ob, ib, end_op)
            if self._lib[].is_error(ret):
                raise CompressError.internal("ZSTD_compressStream2 failed")
            var produced = Int(ob.pos)
            if produced > 0:
                out.extend(
                    Span(self._scratch).unsafe_subspan(
                        offset=0, length=produced
                    )
                )
            if end_op == ZSTD_E_CONTINUE:
                if ib.pos >= ib.size:
                    break
            else:
                if ib.pos >= ib.size and ret == c_size_t(0):
                    break

    def write(
        mut self, chunk: Span[UInt8, _], mut out: BytesMut
    ) raises CompressError:
        if self._finished:
            self.reset()
        if len(chunk) > 0:
            self._drive(chunk, out, ZSTD_E_CONTINUE)

    def flush(mut self, mut out: BytesMut) raises CompressError:
        if self._finished:
            return
        var empty = StaticString("").as_bytes()
        self._drive(empty, out, ZSTD_E_FLUSH)

    def finish(mut self, mut out: BytesMut) raises CompressError:
        if self._finished:
            return
        var empty = StaticString("").as_bytes()
        self._drive(empty, out, ZSTD_E_END)
        self._finished = True

    def encode_into(
        mut self, src: Span[UInt8, _], mut out: BytesMut
    ) raises CompressError:
        """Encodes `src` as a complete Zstd frame into `out` (`alloc_spy == 0` steady state).
        """
        self.reset()
        self._drive(src, out, ZSTD_E_END)
        self._finished = True

    @staticmethod
    def encode(
        src: Span[UInt8, _], level: Int = ZSTD_DEFAULT_LEVEL
    ) raises CompressError -> Bytes:
        var enc = Self(level=level)
        var est = len(src) // 2 + 64
        if est < 64:
            est = 64
        var out = BytesMut(capacity=est)
        enc.encode_into(src, out)
        return out^.freeze()


struct ZstdDecoder(Deinitable, Movable):
    """Shard-local (`!Send`) reusable Zstandard streaming decoder.

    Enforces `ZSTD_d_windowLogMax = 23` (8 MiB default), NEVER pre-allocates
    from `ZSTD_getFrameContentSize()`, checks `DecompressionLimits` on EVERY
    output chunk, and achieves `alloc_spy == 0` in steady state.
    """

    var _lib: ArcPointer[ZstdLib]
    var _dctx: _ZstdOpaqueOpt
    var _window_log_max: Int
    var _scratch: List[UInt8]
    var _total_in: Int
    var _total_out: Int
    var _frame_finished: Bool
    var _saw_input: Bool

    def __init__(
        out self, window_log_max: Int = ZSTD_WINDOW_LOG_MAX
    ) raises CompressError:
        var lib = ZstdLib.shared()
        self = Self(lib^, window_log_max=window_log_max)

    def __init__(
        out self,
        var lib: ArcPointer[ZstdLib],
        window_log_max: Int = ZSTD_WINDOW_LOG_MAX,
    ) raises CompressError:
        var dctx_opt = lib[].create_dctx()
        guard case .some(dctx) = dctx_opt else:
            raise CompressError.internal("ZSTD_createDCtx failed")

        var r_wl = lib[].dctx_set_param(
            dctx, ZSTD_D_WINDOW_LOG_MAX, c_int(window_log_max)
        )
        if lib[].is_error(r_wl):
            lib[].free_dctx(dctx)
            raise CompressError.invalid_config(
                "invalid zstd ZSTD_d_windowLogMax"
            )

        var scratch = List[UInt8]()
        scratch.resize(_ZSTD_SCRATCH_BYTES, UInt8(0))

        self._lib = lib^
        self._dctx = Optional(dctx)
        self._window_log_max = window_log_max
        self._scratch = scratch^
        self._total_in = 0
        self._total_out = 0
        self._frame_finished = False
        self._saw_input = False

    def __init__(out self, *, deinit move: Self):
        self._lib = move._lib^
        self._dctx = move._dctx
        self._window_log_max = move._window_log_max
        self._scratch = move._scratch^
        self._total_in = move._total_in
        self._total_out = move._total_out
        self._frame_finished = move._frame_finished
        self._saw_input = move._saw_input

    def __deinit__(deinit self):
        if case .some(dctx) = self._dctx:
            self._lib[].free_dctx(dctx)

    def reset(mut self) raises CompressError:
        """Resets the decompression session while retaining allocated `ZSTD_DCtx` buffers and `windowLogMax`.
        """
        guard case .some(dctx) = self._dctx else:
            raise CompressError.internal("ZstdDecoder context missing")
        var r = self._lib[].dctx_reset(dctx, ZSTD_RESET_SESSION_ONLY)
        if self._lib[].is_error(r):
            raise CompressError.internal("ZSTD_DCtx_reset failed")
        self._total_in = 0
        self._total_out = 0
        self._frame_finished = False
        self._saw_input = False

    def write(
        mut self,
        chunk: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        guard case .some(dctx) = self._dctx else:
            raise CompressError.internal("ZstdDecoder context missing")
        var n = len(chunk)
        if n == 0:
            return
        self._saw_input = True
        self._total_in += n
        if (
            limits.max_compressed_bytes >= 0
            and self._total_in > limits.max_compressed_bytes
        ):
            raise CompressError.input_too_large(
                "zstd compressed input exceeds max_compressed_bytes"
            )
        var basis = (
            compressed_basis if compressed_basis >= 0 else self._total_in
        )

        var ib = ZstdInBuffer(
            src=Optional(
                chunk.unsafe_ptr()
                .unsafe_bitcast[NoneType]()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUntrackedOrigin]()
            ),
            size=c_size_t(n),
            pos=c_size_t(0),
        )
        var sptr = (
            self._scratch.unsafe_ptr()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        var slen = c_size_t(len(self._scratch))

        while True:
            var ob = ZstdOutBuffer(
                dst=Optional(sptr),
                size=slen,
                pos=c_size_t(0),
            )
            var ret = self._lib[].decompress_stream(dctx, ob, ib)
            if self._lib[].is_error(ret):
                var err_code = UInt64(0) - UInt64(ret)
                if err_code == _ZSTD_ERR_WINDOW_TOO_LARGE:
                    raise CompressError.bomb(
                        "zstd frame windowLog exceeds ZSTD_d_windowLogMax"
                    )
                raise CompressError.corrupt("zstd decompression error")
            var produced = Int(ob.pos)
            if produced > 0:
                check_decompression_limits(
                    self._total_out + produced, basis, limits
                )
                out.extend(
                    Span(self._scratch).unsafe_subspan(
                        offset=0, length=produced
                    )
                )
                self._total_out += produced
            self._frame_finished = ret == c_size_t(0)
            if ib.pos >= ib.size and (ob.pos < ob.size or ret == c_size_t(0)):
                break

    def finish(
        mut self,
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        _ = out
        _ = limits
        _ = compressed_basis
        if not self._saw_input or not self._frame_finished:
            raise CompressError.corrupt("truncated zstd frame")

    def decode_into(
        mut self,
        data: Span[UInt8, _],
        mut out: BytesMut,
        limits: DecompressionLimits = DecompressionLimits(),
        compressed_basis: Int = -1,
    ) raises CompressError:
        """Decompresses a Zstd frame into `out` (`alloc_spy == 0` steady state).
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
    ) raises CompressError -> Bytes:
        var dec = Self()
        var init_cap = len(data) * 2
        if init_cap > 65536:
            init_cap = 65536
        if init_cap < 64:
            init_cap = 64
        var out = BytesMut(capacity=init_cap)
        dec.decode_into(data, out, limits, compressed_basis=compressed_basis)
        return out^.freeze()
