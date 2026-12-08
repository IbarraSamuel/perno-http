"""Shard/server-owned RFC 9110 IMF-fixdate `Date` header formatter & 1-second cache.

Zero ambient TLS (`LD-5`), zero global/thread-local statics, zero `libc`
`gmtime_r`/`strftime` calls, and zero heap allocations on hit or miss.
"""

from std.collections import Array, Span
from std.memory import Pointer
from std.reflection import reflect

from perno.bytes import Bytes
from perno.fiber.executor import FiberIo
from perno.io.traits import Io, ProactorIo
from perno.mem.clock import WallClock
from perno.proactor.sim import SimProactor


comptime IMF_FIXDATE_LEN: Int = 29

comptime _WEEKDAYS: StaticString = "SunMonTueWedThuFriSat"
comptime _MONTHS: StaticString = "JanFebMarAprMayJunJulAugSepOctNovDec"


@inline(.always)
def _http_wall_now_secs[I: Io](mut io: I) -> UInt64:
    """Reads Unix wall-clock seconds from injected `SimProactor` or OS `WallClock`.
    """
    comptime if I == FiberIo[SimProactor]:
        var ns = (
            Pointer(to=io)
            .unsafe_bitcast[FiberIo[SimProactor]]()[]
            .proactor_ptr()[]
            .wall_now_ns()
        )
        return UInt64(ns // 1_000_000_000) if ns > 0 else UInt64(0)
    elif reflect[I].base_name() == "ProactorIo":
        if io.io_is_simulated():
            var ns = (
                Pointer(to=io)
                .unsafe_bitcast[
                    ProactorIo[origin=MutUntrackedOrigin, P=SimProactor]
                ]()[]
                .proactor_ptr()[]
                .wall_now_ns()
            )
            return UInt64(ns // 1_000_000_000) if ns > 0 else UInt64(0)
        return WallClock.now_unix_secs()
    else:
        return WallClock.now_unix_secs()


@inline(.always)
def _write_2digits(mut dst: Array[UInt8, IMF_FIXDATE_LEN], off: Int, val: Int):
    dst[off] = UInt8(ord("0")) + UInt8((val // 10) % 10)
    dst[off + 1] = UInt8(ord("0")) + UInt8(val % 10)


@inline(.always)
def _write_4digits(mut dst: Array[UInt8, IMF_FIXDATE_LEN], off: Int, val: Int):
    dst[off] = UInt8(ord("0")) + UInt8((val // 1000) % 10)
    dst[off + 1] = UInt8(ord("0")) + UInt8((val // 100) % 10)
    dst[off + 2] = UInt8(ord("0")) + UInt8((val // 10) % 10)
    dst[off + 3] = UInt8(ord("0")) + UInt8(val % 10)


def format_imf_fixdate(
    epoch_secs: UInt64, mut out_buf: Array[UInt8, IMF_FIXDATE_LEN]
):
    """Formats `epoch_secs` into exact 29-byte RFC 9110 §5.6.7 IMF-fixdate.

    Uses Howard Hinnant's pure-integer `civil_from_days` decomposition with
    zero libc calls and zero heap allocations.
    Format: `Day, DD Mon YYYY HH:MM:SS GMT`
    """
    var sec = Int(epoch_secs % UInt64(60))
    var total_min = epoch_secs // UInt64(60)
    var minute = Int(total_min % UInt64(60))
    var total_hr = total_min // UInt64(60)
    var hour = Int(total_hr % UInt64(24))
    var days = Int64(total_hr // UInt64(24))

    # 1970-01-01 (days == 0) was Thursday (4)
    var dow = Int((days + 4) % 7)
    if dow < 0:
        dow += 7

    # Howard Hinnant civil_from_days(z)
    var z = days + 719468
    var era = (z if z >= 0 else z - 146096) // 146097
    var doe = z - era * 146097
    var yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    var y = yoe + era * 400
    var doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    var mp = (5 * doy + 2) // 153
    var day = Int(doy - (153 * mp + 2) // 5 + 1)
    var month = Int(mp + Int64(3 if mp < 10 else -9))
    if month <= 2:
        y += 1
    var year = Int(y)

    var w_sp = _WEEKDAYS.as_bytes()
    var w_off = dow * 3
    out_buf[0] = w_sp[w_off]
    out_buf[1] = w_sp[w_off + 1]
    out_buf[2] = w_sp[w_off + 2]
    out_buf[3] = UInt8(ord(","))
    out_buf[4] = UInt8(ord(" "))
    _write_2digits(out_buf, 5, day)
    out_buf[7] = UInt8(ord(" "))

    var m_sp = _MONTHS.as_bytes()
    var m_off = (month - 1) * 3
    out_buf[8] = m_sp[m_off]
    out_buf[9] = m_sp[m_off + 1]
    out_buf[10] = m_sp[m_off + 2]
    out_buf[11] = UInt8(ord(" "))
    _write_4digits(out_buf, 12, year)
    out_buf[16] = UInt8(ord(" "))
    _write_2digits(out_buf, 17, hour)
    out_buf[19] = UInt8(ord(":"))
    _write_2digits(out_buf, 20, minute)
    out_buf[22] = UInt8(ord(":"))
    _write_2digits(out_buf, 23, sec)
    out_buf[25] = UInt8(ord(" "))
    out_buf[26] = UInt8(ord("G"))
    out_buf[27] = UInt8(ord("M"))
    out_buf[28] = UInt8(ord("T"))


struct DateCache(Defaultable, Deinitable, Movable):
    """Shard/server-owned (`!Sync`) 1-second cached RFC 9110 `Date` formatter.

    Reads the injected clock (`SimProactor.wall_now_ns()` or `WallClock`) and
    recomputes the 29-byte IMF-fixdate string at most once per Unix second.
    """

    var _last_sec: UInt64
    var _has_cached: Bool
    var _buf: Array[UInt8, IMF_FIXDATE_LEN]
    var _hdr_line: Array[UInt8, 37]  # "date: " + 29 bytes + "\r\n"

    def __init__(out self):
        self._last_sec = 0
        self._has_cached = False
        self._buf = Array[UInt8, IMF_FIXDATE_LEN](fill=UInt8(0))
        self._hdr_line = Array[UInt8, 37](fill=UInt8(0))
        self._hdr_line[0] = UInt8(ord("d"))
        self._hdr_line[1] = UInt8(ord("a"))
        self._hdr_line[2] = UInt8(ord("t"))
        self._hdr_line[3] = UInt8(ord("e"))
        self._hdr_line[4] = UInt8(ord(":"))
        self._hdr_line[5] = UInt8(ord(" "))
        self._hdr_line[35] = UInt8(13)
        self._hdr_line[36] = UInt8(10)

    @inline(.always)
    def _refresh(mut self, epoch_secs: UInt64):
        if not self._has_cached or epoch_secs != self._last_sec:
            format_imf_fixdate(epoch_secs, self._buf)
            for i in range(IMF_FIXDATE_LEN):
                self._hdr_line[6 + i] = self._buf[i]
            self._last_sec = epoch_secs
            self._has_cached = True

    @inline(.always)
    def get_span_for_secs(
        mut self, epoch_secs: UInt64
    ) -> Span[UInt8, ImmOrigin(origin_of(self))]:
        self._refresh(epoch_secs)
        return Span[UInt8, ImmOrigin(origin_of(self))](
            unsafe_ptr=Pointer(to=self._buf[0]).as_imm(),
            length=IMF_FIXDATE_LEN,
        )

    @inline(.always)
    def get_span[
        I: Io
    ](mut self, mut io: I) -> Span[UInt8, ImmOrigin(origin_of(self))]:
        return self.get_span_for_secs(_http_wall_now_secs(io))

    @inline(.always)
    def get_header_line_span[
        I: Io
    ](mut self, mut io: I) -> Span[UInt8, ImmOrigin(origin_of(self))]:
        """Returns pre-formatted `"date: Day, DD Mon YYYY HH:MM:SS GMT\\r\\n"`.
        """
        self._refresh(_http_wall_now_secs(io))
        return Span[UInt8, ImmOrigin(origin_of(self))](
            unsafe_ptr=Pointer(to=self._hdr_line[0]).as_imm(),
            length=37,
        )

    @inline(.always)
    def get_bytes[I: Io](mut self, mut io: I) -> Bytes:
        return Bytes.copy_from(self.get_span(io))

    @inline(.always)
    def last_cached_epoch_sec(self) -> Optional[UInt64]:
        if self._has_cached:
            return Optional(self._last_sec)
        return None
