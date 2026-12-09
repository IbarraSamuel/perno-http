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


# ===-----------------------------------------------------------------------===#
# RFC 9110 §5.6.7 HTTP-date Parser (IMF-fixdate, RFC 850, ANSI C asctime)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _trim_date_ows[o: Origin](raw: Span[UInt8, o]) -> Span[UInt8, o]:
    var start = 0
    var end = len(raw)
    while start < end and (raw[start] == 0x20 or raw[start] == 0x09):
        start += 1
    while end > start and (raw[end - 1] == 0x20 or raw[end - 1] == 0x09):
        end -= 1
    return raw.unsafe_subspan(offset=start, length=end - start)


@inline(.always)
def _date_lower(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


@inline(.always)
def _date_eq_lower3(sp: Span[UInt8, _], off: Int, lit: StaticString) -> Bool:
    if off + 3 > len(sp):
        return False
    var lb = lit.as_bytes()
    return (
        _date_lower(sp[off]) == lb[0]
        and _date_lower(sp[off + 1]) == lb[1]
        and _date_lower(sp[off + 2]) == lb[2]
    )


@inline(.always)
def _parse_2d(sp: Span[UInt8, _], off: Int) -> Int:
    if off + 2 > len(sp):
        return -1
    var a = sp[off]
    var b = sp[off + 1]
    if (
        a < UInt8(ord("0"))
        or a > UInt8(ord("9"))
        or b < UInt8(ord("0"))
        or b > UInt8(ord("9"))
    ):
        return -1
    return Int(a - UInt8(ord("0"))) * 10 + Int(b - UInt8(ord("0")))


@inline(.always)
def _parse_4d(sp: Span[UInt8, _], off: Int) -> Int:
    var hi = _parse_2d(sp, off)
    var lo = _parse_2d(sp, off + 2)
    if hi < 0 or lo < 0:
        return -1
    return hi * 100 + lo


def _parse_month3(sp: Span[UInt8, _], off: Int) -> Int:
    if _date_eq_lower3(sp, off, "jan"):
        return 1
    if _date_eq_lower3(sp, off, "feb"):
        return 2
    if _date_eq_lower3(sp, off, "mar"):
        return 3
    if _date_eq_lower3(sp, off, "apr"):
        return 4
    if _date_eq_lower3(sp, off, "may"):
        return 5
    if _date_eq_lower3(sp, off, "jun"):
        return 6
    if _date_eq_lower3(sp, off, "jul"):
        return 7
    if _date_eq_lower3(sp, off, "aug"):
        return 8
    if _date_eq_lower3(sp, off, "sep"):
        return 9
    if _date_eq_lower3(sp, off, "oct"):
        return 10
    if _date_eq_lower3(sp, off, "nov"):
        return 11
    if _date_eq_lower3(sp, off, "dec"):
        return 12
    return -1


@inline(.always)
def _days_in_month(year: Int, month: Int) -> Int:
    if month == 2:
        var leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
        return 29 if leap else 28
    if month == 4 or month == 6 or month == 9 or month == 11:
        return 30
    return 31


@inline(.always)
def _days_from_civil(year: Int, month: Int, day: Int) -> Int64:
    var y = Int64(year) - Int64(1 if month <= 2 else 0)
    var era = (y if y >= 0 else y - 399) // 400
    var yoe = y - era * 400
    var m = Int64(month)
    var doy = (153 * (m + Int64(-3 if m > 2 else 9)) + 2) // 5 + Int64(day) - 1
    var doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _civil_to_epoch(
    year: Int, month: Int, day: Int, hour: Int, minute: Int, sec: Int
) -> Optional[UInt64]:
    if year < 1970 or month < 1 or month > 12:
        return None
    if day < 1 or day > _days_in_month(year, month):
        return None
    if (
        hour < 0
        or hour > 23
        or minute < 0
        or minute > 59
        or sec < 0
        or sec > 59
    ):
        return None
    var days = _days_from_civil(year, month, day)
    if days < 0:
        return None
    return Optional(
        UInt64(days) * UInt64(86400) + UInt64(hour * 3600 + minute * 60 + sec)
    )


def parse_http_date(raw: Span[UInt8, _]) -> Optional[UInt64]:
    """Parses an RFC 9110 §5.6.7 HTTP-date into Unix epoch seconds (zero allocs).

    Supports IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), obsolete RFC 850
    (`Sunday, 06-Nov-94 08:49:37 GMT`), and ANSI C `asctime()`
    (`Sun Nov  6 08:49:37 1994`).
    """
    var sp = _trim_date_ows(raw)
    var n = len(sp)

    # 1. Preferred IMF-fixdate: "Day, DD Mon YYYY HH:MM:SS GMT" (29 bytes)
    if (
        n == 29
        and sp[3] == UInt8(ord(","))
        and sp[4] == UInt8(ord(" "))
        and sp[7] == UInt8(ord(" "))
        and sp[11] == UInt8(ord(" "))
        and sp[16] == UInt8(ord(" "))
        and sp[19] == UInt8(ord(":"))
        and sp[22] == UInt8(ord(":"))
        and sp[25] == UInt8(ord(" "))
        and _date_eq_lower3(sp, 26, "gmt")
    ):
        return _civil_to_epoch(
            _parse_4d(sp, 12),
            _parse_month3(sp, 8),
            _parse_2d(sp, 5),
            _parse_2d(sp, 17),
            _parse_2d(sp, 20),
            _parse_2d(sp, 23),
        )

    # 2. ANSI C asctime(): "Sun Nov  6 08:49:37 1994" (24 bytes)
    if (
        n == 24
        and sp[3] == UInt8(ord(" "))
        and sp[7] == UInt8(ord(" "))
        and sp[10] == UInt8(ord(" "))
        and sp[13] == UInt8(ord(":"))
        and sp[16] == UInt8(ord(":"))
        and sp[19] == UInt8(ord(" "))
    ):
        var day: Int
        if sp[8] == UInt8(ord(" ")):
            var d = sp[9]
            if d < UInt8(ord("0")) or d > UInt8(ord("9")):
                return None
            day = Int(d - UInt8(ord("0")))
        else:
            day = _parse_2d(sp, 8)
        return _civil_to_epoch(
            _parse_4d(sp, 20),
            _parse_month3(sp, 4),
            day,
            _parse_2d(sp, 11),
            _parse_2d(sp, 14),
            _parse_2d(sp, 17),
        )

    # 3. Obsolete RFC 850: "<Weekday>, DD-Mon-YY HH:MM:SS GMT"
    var comma = -1
    for i in range(n):
        if sp[i] == UInt8(ord(",")):
            comma = i
            break
    if comma >= 6 and comma + 24 == n:
        var base = comma + 2
        if (
            sp[comma + 1] == UInt8(ord(" "))
            and sp[base + 2] == UInt8(ord("-"))
            and sp[base + 6] == UInt8(ord("-"))
            and sp[base + 9] == UInt8(ord(" "))
            and sp[base + 12] == UInt8(ord(":"))
            and sp[base + 15] == UInt8(ord(":"))
            and sp[base + 18] == UInt8(ord(" "))
            and _date_eq_lower3(sp, base + 19, "gmt")
        ):
            var yy = _parse_2d(sp, base + 7)
            if yy < 0:
                return None
            var year = 1900 + yy if yy >= 70 else 2000 + yy
            return _civil_to_epoch(
                year,
                _parse_month3(sp, base + 3),
                _parse_2d(sp, base),
                _parse_2d(sp, base + 10),
                _parse_2d(sp, base + 13),
                _parse_2d(sp, base + 16),
            )

    return None
