"""Zero-allocation connection read slab (`ConnReadSlab`) and reusable write buffer (`ConnWriteBuf`)."""

from std.collections import Span

from perno.bytes import BufChain, Bytes, BytesBatch, BytesMut


struct ConnReadSlab(Defaultable, Deinitable, Movable):
    """Per-connection read slab recycling its `BytesMut` block when `refcount == 1`.

    When request/header `Bytes` slices are dropped (e.g. after handler
    completion and `HeaderMap.clear()`), the underlying block refcount returns
    to `1`, allowing `prepare_read()` -> `BytesMut.reserve()` to reclaim the
    exact same backing allocation in place (`alloc_spy == 0`).
    """

    comptime DEFAULT_SLAB_SIZE: Int = 65536
    comptime DEFAULT_MIN_READ_CHUNK: Int = 4096
    comptime DEFAULT_MAX_RETAINED_FACTOR: Int = 2

    var buf: BytesMut
    var slab_size: Int
    var min_read_chunk: Int
    var max_retained_capacity: Int

    def __init__(out self):
        self.slab_size = Self.DEFAULT_SLAB_SIZE
        self.min_read_chunk = Self.DEFAULT_MIN_READ_CHUNK
        self.max_retained_capacity = (
            Self.DEFAULT_SLAB_SIZE * Self.DEFAULT_MAX_RETAINED_FACTOR
        )
        self.buf = BytesMut(capacity=Self.DEFAULT_SLAB_SIZE)

    def __init__(
        out self,
        *,
        slab_size: Int = Self.DEFAULT_SLAB_SIZE,
        min_read_chunk: Int = Self.DEFAULT_MIN_READ_CHUNK,
        max_retained_capacity: Int = 0,
    ):
        var sz = slab_size if slab_size > 0 else Self.DEFAULT_SLAB_SIZE
        var chunk = min_read_chunk if min_read_chunk > 0 else 1024
        if chunk > sz:
            chunk = sz
        var max_ret = (
            max_retained_capacity if max_retained_capacity
            >= sz else sz * Self.DEFAULT_MAX_RETAINED_FACTOR
        )
        self.slab_size = sz
        self.min_read_chunk = chunk
        self.max_retained_capacity = max_ret
        self.buf = BytesMut(capacity=sz)

    @inline(.always)
    def shrink_if_oversized(mut self) -> Bool:
        """Shrinks the backing block to `slab_size` when idle, unique, and oversized.
        """
        if (
            len(self.buf) == 0
            and self.buf.reclaim_if_unique()
            and self.buf.capacity() > self.max_retained_capacity
        ):
            self.buf = BytesMut(capacity=self.slab_size)
            return True
        return False

    @inline(.always)
    def prepare_read(mut self):
        """Ensures at least `min_read_chunk` spare bytes (reclaiming or shrinking if idle).
        """
        if len(self.buf) == 0:
            _ = self.shrink_if_oversized()
        if self.buf.spare_capacity() < self.min_read_chunk:
            _ = self.buf.reclaim_if_unique()
            if self.buf.spare_capacity() < self.min_read_chunk:
                self.buf.reserve(self.min_read_chunk)

    @inline(.always)
    def prepare_read(mut self, min_bytes: Int):
        var need = min_bytes if min_bytes > 0 else 1
        if len(self.buf) == 0 and need <= self.slab_size:
            _ = self.shrink_if_oversized()
        if self.buf.spare_capacity() < need:
            _ = self.buf.reclaim_if_unique()
            if self.buf.spare_capacity() < need:
                self.buf.reserve(need)

    @inline(.always)
    def writable_span(mut self) -> Span[mut=True, UInt8, origin_of(self)]:
        return self.buf.writable_spare_span().unsafe_origin_cast[
            origin_of(self)
        ]()

    @inline(.always)
    def commit_read(mut self, n: Int):
        self.buf.commit_written(n)

    @inline(.always)
    def readable_len(self) -> Int:
        return len(self.buf)

    @inline(.always)
    def readable_span(ref self) -> Span[UInt8, ImmOrigin(origin_of(self))]:
        return self.buf.as_span().unsafe_origin_cast[
            ImmOrigin(origin_of(self))
        ]()

    @inline(.always)
    def split_to(mut self, n: Int) -> Bytes:
        """Splits off `n` bytes from the front as an O(1) refcounted `Bytes`."""
        return self.buf.split_to(n).freeze()

    @inline(.always)
    def split_to_batch(mut self, head_len: Int, slice_count: Int) -> BytesBatch:
        """Splits off `head_len` bytes as a batched-refcount `BytesBatch` (1 atomic RMW).
        """
        return self.buf.split_to_batch(head_len, slice_count)

    @inline(.always)
    def consume(mut self, n: Int):
        """Discards `n` bytes from the front without creating a `Bytes` handle.
        """
        self.buf.advance(n)

    @inline(.always)
    def spare_capacity(self) -> Int:
        return self.buf.spare_capacity()

    @inline(.always)
    def capacity(self) -> Int:
        return self.buf.capacity()

    @inline(.always)
    def clear(mut self):
        self.buf.clear()
        _ = self.shrink_if_oversized()


struct ConnWriteBuf(Defaultable, Deinitable, Movable):
    """Per-connection reusable `BufChain` + `BytesMut` scratch buffer.

    Serializes headers/frames into `scratch`, splits them into `chain`, writes
    via `write_chain`, and calls `reset_after_write()` (`chain.clear()` +
    `scratch.clear()`). Because `chain.clear()` retains `List[Bytes]` capacity
    and drops segment refs, `scratch` regains `refcount == 1` and recycles in
    place (`alloc_spy == 0`). When an oversized message grows `scratch` past
    `max_retained_scratch`, `reset_after_write()` shrinks it back to
    `scratch_size` to avoid permanent peak RSS retention.
    """

    comptime DEFAULT_SCRATCH_SIZE: Int = 16384
    comptime DEFAULT_CHAIN_CAP: Int = 16
    comptime DEFAULT_MAX_RETAINED_SCRATCH: Int = 65536

    var chain: BufChain
    var scratch: BytesMut
    var scratch_size: Int
    var max_retained_scratch: Int

    def __init__(out self):
        self.scratch_size = Self.DEFAULT_SCRATCH_SIZE
        self.max_retained_scratch = Self.DEFAULT_MAX_RETAINED_SCRATCH
        self.chain = BufChain(capacity=Self.DEFAULT_CHAIN_CAP)
        self.scratch = BytesMut(capacity=Self.DEFAULT_SCRATCH_SIZE)

    def __init__(
        out self,
        *,
        scratch_size: Int = Self.DEFAULT_SCRATCH_SIZE,
        chain_capacity: Int = Self.DEFAULT_CHAIN_CAP,
        max_retained_scratch: Int = 0,
    ):
        var sz = scratch_size if scratch_size > 0 else Self.DEFAULT_SCRATCH_SIZE
        var cc = chain_capacity if chain_capacity > 0 else 4
        var default_max = sz * 4
        if default_max < Self.DEFAULT_MAX_RETAINED_SCRATCH:
            default_max = Self.DEFAULT_MAX_RETAINED_SCRATCH
        var max_ret = (
            max_retained_scratch if max_retained_scratch >= sz else default_max
        )
        self.scratch_size = sz
        self.max_retained_scratch = max_ret
        self.chain = BufChain(capacity=cc)
        self.scratch = BytesMut(capacity=sz)

    @inline(.always)
    def shrink_if_oversized(mut self) -> Bool:
        """Shrinks `scratch` back to `scratch_size` when empty, unique, and oversized.
        """
        if (
            len(self.scratch) == 0
            and self.scratch.reclaim_if_unique()
            and self.scratch.capacity() > self.max_retained_scratch
        ):
            self.scratch = BytesMut(capacity=self.scratch_size)
            return True
        return False

    @inline(.always)
    def prepare_scratch(mut self, min_bytes: Int):
        var need = min_bytes if min_bytes > 0 else 1
        if self.scratch.spare_capacity() < need:
            self.scratch.reserve(need)

    @inline(.always)
    def finish_scratch_into_chain(mut self):
        if len(self.scratch) > 0:
            self.chain.push(self.scratch.split().freeze())

    @inline(.always)
    def push_bytes(mut self, var b: Bytes):
        self.chain.push(b^)

    @inline(.always)
    def total_len(self) -> Int:
        return len(self.chain)

    @inline(.always)
    def reset_after_write(mut self):
        """Clears `chain` (retaining vector capacity) and reclaims or shrinks `scratch`.
        """
        self.chain.clear()
        self.scratch.clear()
        if self.shrink_if_oversized():
            return
        _ = self.scratch.reclaim_if_unique()
        if self.scratch.spare_capacity() < self.scratch_size:
            self.scratch.reserve(self.scratch_size)
