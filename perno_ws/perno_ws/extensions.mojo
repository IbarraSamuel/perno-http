"""RFC 7692 `permessage-deflate` WebSocket extension configuration and header negotiation."""

from std.collections import List, Span

from perno.bytes import Bytes
from perno.spi import Send
from perno_http import HeaderId, HeaderMap
from perno_http.spi import ascii_eq_ignore_case, trim_ows
from perno_ws.error import WsError, WsErrorCode


struct PerMessageDeflateConfig(
    Copyable, Defaultable, Equatable, Movable, Send, TrivialRegisterPassable
):
    """Configuration for RFC 7692 `permessage-deflate` compression.

    Defaults to safe `no_context_takeover=True` on both directions and enforces
    decompression bomb caps (`max_decompressed_message_bytes == 0` inherits
    `WsConfig.max_message_bytes`, default `16 MiB`).
    """

    var enabled: Bool
    var server_no_context_takeover: Bool
    var client_no_context_takeover: Bool
    var server_max_window_bits: Int
    var client_max_window_bits: Int
    var compression_level: Int
    var min_compress_bytes: Int
    var max_decompressed_message_bytes: Int
    var max_expansion_ratio: Int
    var ratio_floor_bytes: Int

    @inline(.always)
    def __init__(
        out self,
        enabled: Bool = False,
        server_no_context_takeover: Bool = True,
        client_no_context_takeover: Bool = True,
        server_max_window_bits: Int = 15,
        client_max_window_bits: Int = 15,
        compression_level: Int = 6,
        min_compress_bytes: Int = 64,
        max_decompressed_message_bytes: Int = 0,
        max_expansion_ratio: Int = 100,
        ratio_floor_bytes: Int = 65536,
    ):
        self.enabled = enabled
        self.server_no_context_takeover = server_no_context_takeover
        self.client_no_context_takeover = client_no_context_takeover
        self.server_max_window_bits = server_max_window_bits
        self.client_max_window_bits = client_max_window_bits
        self.compression_level = compression_level
        self.min_compress_bytes = min_compress_bytes
        self.max_decompressed_message_bytes = max_decompressed_message_bytes
        self.max_expansion_ratio = max_expansion_ratio
        self.ratio_floor_bytes = ratio_floor_bytes

    @staticmethod
    @inline(.always)
    def default_enabled() -> Self:
        """Returns safe default enabled `permessage-deflate` config (`no_context_takeover=True`).
        """
        return Self(enabled=True)

    def __eq__(self, other: Self) -> Bool:
        return (
            self.enabled == other.enabled
            and self.server_no_context_takeover
            == other.server_no_context_takeover
            and self.client_no_context_takeover
            == other.client_no_context_takeover
            and self.server_max_window_bits == other.server_max_window_bits
            and self.client_max_window_bits == other.client_max_window_bits
            and self.compression_level == other.compression_level
            and self.min_compress_bytes == other.min_compress_bytes
            and self.max_decompressed_message_bytes
            == other.max_decompressed_message_bytes
            and self.max_expansion_ratio == other.max_expansion_ratio
            and self.ratio_floor_bytes == other.ratio_floor_bytes
        )


struct NegotiatedPerMessageDeflate(
    Copyable, Defaultable, Equatable, Movable, Send, TrivialRegisterPassable
):
    """Active negotiated RFC 7692 `permessage-deflate` parameters."""

    var server_no_context_takeover: Bool
    var client_no_context_takeover: Bool
    var server_max_window_bits: Int
    var client_max_window_bits: Int
    var echo_server_max_window_bits: Bool

    @inline(.always)
    def __init__(
        out self,
        server_no_context_takeover: Bool = True,
        client_no_context_takeover: Bool = True,
        server_max_window_bits: Int = 15,
        client_max_window_bits: Int = 15,
        echo_server_max_window_bits: Bool = False,
    ):
        self.server_no_context_takeover = server_no_context_takeover
        self.client_no_context_takeover = client_no_context_takeover
        self.server_max_window_bits = server_max_window_bits
        self.client_max_window_bits = client_max_window_bits
        self.echo_server_max_window_bits = echo_server_max_window_bits

    @inline(.always)
    def local_no_context_takeover(self, is_server: Bool) -> Bool:
        return (
            self.server_no_context_takeover if is_server else self.client_no_context_takeover
        )

    @inline(.always)
    def peer_no_context_takeover(self, is_server: Bool) -> Bool:
        return (
            self.client_no_context_takeover if is_server else self.server_no_context_takeover
        )

    def __eq__(self, other: Self) -> Bool:
        return (
            self.server_no_context_takeover == other.server_no_context_takeover
            and self.client_no_context_takeover
            == other.client_no_context_takeover
            and self.server_max_window_bits == other.server_max_window_bits
            and self.client_max_window_bits == other.client_max_window_bits
            and self.echo_server_max_window_bits
            == other.echo_server_max_window_bits
        )


def _strip_optional_quotes(sp: Span[UInt8, _]) -> Span[UInt8, sp.origin]:
    var s = trim_ows(sp)
    var n = len(s)
    if n >= 2 and s[0] == UInt8(ord('"')) and s[n - 1] == UInt8(ord('"')):
        return s.unsafe_subspan(offset=1, length=n - 2)
    return s


def _parse_window_bits(sp: Span[UInt8, _]) -> Int:
    """Parses decimal integer in `8..15` (RFC 7692 §7.1.2); returns `-1` if invalid.
    """
    var inner = _strip_optional_quotes(sp)
    var n = len(inner)
    if n == 0 or n > 2:
        return -1
    var val = 0
    for i in range(n):
        var c = inner[i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return -1
        # Reject leading zero (RFC 7692 §7.1.2.1: decimal integer without leading zero)
        if i == 0 and c == UInt8(ord("0")):
            return -1
        val = val * 10 + Int(c - UInt8(ord("0")))
    if val < 8 or val > 15:
        return -1
    return val


struct _ParsedOffer(Copyable, Defaultable, Movable):
    var valid: Bool
    var server_no_context_takeover: Bool
    var client_no_context_takeover: Bool
    var has_server_max_window_bits: Bool
    var server_max_window_bits: Int
    var has_client_max_window_bits: Bool
    var client_max_window_bits: Int

    def __init__(out self):
        self.valid = False
        self.server_no_context_takeover = False
        self.client_no_context_takeover = False
        self.has_server_max_window_bits = False
        self.server_max_window_bits = 15
        self.has_client_max_window_bits = False
        self.client_max_window_bits = 15


def _parse_single_extension_item(
    item: Span[UInt8, _], is_response: Bool
) -> _ParsedOffer:
    var out = _ParsedOffer()
    var n = len(item)
    var pos = 0

    # Split on ';' respecting quoted strings
    var parts_start = List[Int](capacity=6)
    var parts_end = List[Int](capacity=6)
    var in_quotes = False
    var seg_start = 0
    while pos < n:
        var b = item[pos]
        if b == UInt8(ord('"')):
            in_quotes = not in_quotes
        elif b == UInt8(ord(";")) and not in_quotes:
            parts_start.append(seg_start)
            parts_end.append(pos)
            seg_start = pos + 1
        pos += 1
    if in_quotes:
        return out^
    parts_start.append(seg_start)
    parts_end.append(n)

    if len(parts_start) == 0:
        return out^
    var ext_name = trim_ows(
        item.unsafe_subspan(
            offset=parts_start[0], length=parts_end[0] - parts_start[0]
        )
    )
    if not ascii_eq_ignore_case(ext_name, "permessage-deflate"):
        return out^

    var seen_snct = False
    var seen_cnct = False
    var seen_smwb = False
    var seen_cmwb = False

    for i in range(1, len(parts_start)):
        var seg = trim_ows(
            item.unsafe_subspan(
                offset=parts_start[i], length=parts_end[i] - parts_start[i]
            )
        )
        if len(seg) == 0:
            return out^

        var eq = -1
        for k in range(len(seg)):
            if seg[k] == UInt8(ord("=")):
                eq = k
                break

        var key = (
            trim_ows(seg.unsafe_subspan(offset=0, length=eq)) if eq
            >= 0 else seg
        )
        var has_val = eq >= 0
        var val = trim_ows(
            seg.unsafe_subspan(offset=eq + 1, length=len(seg) - eq - 1)
        ) if has_val else Span[UInt8, seg.origin]()

        if ascii_eq_ignore_case(key, "server_no_context_takeover"):
            if seen_snct or has_val:
                return out^
            seen_snct = True
            out.server_no_context_takeover = True
        elif ascii_eq_ignore_case(key, "client_no_context_takeover"):
            if seen_cnct or has_val:
                return out^
            seen_cnct = True
            out.client_no_context_takeover = True
        elif ascii_eq_ignore_case(key, "server_max_window_bits"):
            if seen_smwb or not has_val:
                return out^
            var bits = _parse_window_bits(val)
            if bits < 0:
                return out^
            seen_smwb = True
            out.has_server_max_window_bits = True
            out.server_max_window_bits = bits
        elif ascii_eq_ignore_case(key, "client_max_window_bits"):
            if seen_cmwb:
                return out^
            seen_cmwb = True
            out.has_client_max_window_bits = True
            if has_val:
                var bits = _parse_window_bits(val)
                if bits < 0:
                    return out^
                out.client_max_window_bits = bits
            else:
                if is_response:
                    # RFC 7692 §7.1.2.2: server response MUST include value if parameter is present
                    return out^
                out.client_max_window_bits = 15
        else:
            # Unknown extension parameter -> reject this offer
            return out^

    out.valid = True
    return out^


def _split_extension_items(
    sp: Span[UInt8, _],
    mut starts: List[Int],
    mut ends: List[Int],
) -> Bool:
    var n = len(sp)
    var in_quotes = False
    var seg_start = 0
    for i in range(n):
        var b = sp[i]
        if b == UInt8(ord('"')):
            in_quotes = not in_quotes
        elif b == UInt8(ord(",")) and not in_quotes:
            starts.append(seg_start)
            ends.append(i)
            seg_start = i + 1
    if in_quotes:
        return False
    starts.append(seg_start)
    ends.append(n)
    return True


def negotiate_server_permessage_deflate(
    headers: HeaderMap, cfg: PerMessageDeflateConfig
) -> Optional[NegotiatedPerMessageDeflate]:
    """Negotiates RFC 7692 `permessage-deflate` from client `Sec-WebSocket-Extensions` headers.

    Returns `None` if `cfg.enabled == False` or no compatible offer is found.
    """
    if not cfg.enabled:
        return None
    var vals = List[Bytes]()
    headers.get_all_into(HeaderId.SEC_WEBSOCKET_EXTENSIONS, vals)
    for vi in range(len(vals)):
        var sp = vals[vi].as_span()
        var starts = List[Int](capacity=4)
        var ends = List[Int](capacity=4)
        if not _split_extension_items(sp, starts, ends):
            continue
        for idx in range(len(starts)):
            var item = trim_ows(
                sp.unsafe_subspan(
                    offset=starts[idx], length=ends[idx] - starts[idx]
                )
            )
            if len(item) == 0:
                continue
            var offer = _parse_single_extension_item(item, is_response=False)
            if not offer.valid:
                continue
            # Our pure-Mojo deflate encoder uses a 32 KiB window (15 bits),
            # so if client demands server_max_window_bits < 15, only accept if
            # our configured window matches or fall back to next offer; in practice
            # accept 15 (and if client requests < 15, accept only when no_context_takeover
            # or skip if unsupported). To remain strictly RFC 7692 compliant with a 15-bit
            # LZ77 encoder, require offered server_max_window_bits == 15 when specified.
            if (
                offer.has_server_max_window_bits
                and offer.server_max_window_bits < 15
            ):
                continue
            var snct = (
                offer.server_no_context_takeover
                or cfg.server_no_context_takeover
            )
            var cnct = (
                offer.client_no_context_takeover
                or cfg.client_no_context_takeover
            )
            var cmwb = 15
            if offer.has_client_max_window_bits:
                cmwb = (
                    offer.client_max_window_bits if offer.client_max_window_bits
                    < cfg.client_max_window_bits else cfg.client_max_window_bits
                )
            return Optional(
                NegotiatedPerMessageDeflate(
                    server_no_context_takeover=snct,
                    client_no_context_takeover=cnct,
                    server_max_window_bits=15,
                    client_max_window_bits=cmwb,
                    echo_server_max_window_bits=offer.has_server_max_window_bits,
                )
            )
    return None


def format_client_permessage_deflate_offer(
    cfg: PerMessageDeflateConfig,
) raises WsError -> String:
    """Formats client `Sec-WebSocket-Extensions` offer header value for RFC 7692.

    Rejects `client_max_window_bits != 15` because the pure-Mojo DEFLATE encoder
    uses a fixed 15-bit (32 KiB) LZ77 window.
    """
    if cfg.client_max_window_bits != 15:
        raise WsError.simple(
            WsErrorCode.INVALID_CONFIG,
            (
                "client_max_window_bits below 15 is not supported by the"
                " 15-bit DEFLATE encoder"
            ),
        )
    if cfg.server_max_window_bits < 8 or cfg.server_max_window_bits > 15:
        raise WsError.simple(
            WsErrorCode.INVALID_CONFIG,
            "server_max_window_bits must be in 8..15",
        )
    var out = String("permessage-deflate")
    if cfg.client_no_context_takeover:
        out += "; client_no_context_takeover"
    if cfg.server_no_context_takeover:
        out += "; server_no_context_takeover"
    if cfg.server_max_window_bits < 15:
        out += "; server_max_window_bits="
        out += String(cfg.server_max_window_bits)
    return out^


def format_server_permessage_deflate_response(
    neg: NegotiatedPerMessageDeflate,
) -> String:
    """Formats server `Sec-WebSocket-Extensions` response header value for RFC 7692.

    Echoes `server_max_window_bits=15` whenever the client's offer included
    `server_max_window_bits` (RFC 7692 §7.1.2.1).
    """
    var out = String("permessage-deflate")
    if neg.server_no_context_takeover:
        out += "; server_no_context_takeover"
    if neg.client_no_context_takeover:
        out += "; client_no_context_takeover"
    if neg.echo_server_max_window_bits or (
        neg.server_max_window_bits >= 8 and neg.server_max_window_bits < 15
    ):
        out += "; server_max_window_bits="
        out += String(neg.server_max_window_bits)
    if neg.client_max_window_bits >= 8 and neg.client_max_window_bits < 15:
        out += "; client_max_window_bits="
        out += String(neg.client_max_window_bits)
    return out^


def parse_server_permessage_deflate_response(
    headers: HeaderMap, offered: PerMessageDeflateConfig
) raises WsError -> Optional[NegotiatedPerMessageDeflate]:
    """Validates server `Sec-WebSocket-Extensions` response against client `offered` config.
    """
    var vals = List[Bytes]()
    headers.get_all_into(HeaderId.SEC_WEBSOCKET_EXTENSIONS, vals)
    if len(vals) == 0:
        return None
    if not offered.enabled:
        raise WsError.simple(
            WsErrorCode.HANDSHAKE_FAILED,
            "server returned unrequested Sec-WebSocket-Extensions",
        )

    var result: Optional[NegotiatedPerMessageDeflate] = None
    for vi in range(len(vals)):
        var sp = vals[vi].as_span()
        var starts = List[Int](capacity=4)
        var ends = List[Int](capacity=4)
        if not _split_extension_items(sp, starts, ends):
            raise WsError.simple(
                WsErrorCode.HANDSHAKE_FAILED,
                "malformed Sec-WebSocket-Extensions header",
            )
        for idx in range(len(starts)):
            var item = trim_ows(
                sp.unsafe_subspan(
                    offset=starts[idx], length=ends[idx] - starts[idx]
                )
            )
            if len(item) == 0:
                continue
            if result:
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "unexpected duplicate extension in server response",
                )
            var parsed = _parse_single_extension_item(item, is_response=True)
            if not parsed.valid:
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "invalid or unoffered Sec-WebSocket-Extensions response",
                )
            # If client demanded server_no_context_takeover, server MUST echo it
            if (
                offered.server_no_context_takeover
                and not parsed.server_no_context_takeover
            ):
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "server omitted required server_no_context_takeover",
                )
            # If client demanded server_max_window_bits < 15, server MUST echo <= offered
            if offered.server_max_window_bits < 15 and (
                not parsed.has_server_max_window_bits
                or parsed.server_max_window_bits
                > offered.server_max_window_bits
            ):
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "server did not honor requested server_max_window_bits",
                )
            # Our client deflate encoder uses a fixed 15-bit window; unconditionally
            # reject any server response demanding client_max_window_bits < 15.
            if offered.client_max_window_bits != 15:
                raise WsError.simple(
                    WsErrorCode.INVALID_CONFIG,
                    "client_max_window_bits below 15 is not supported",
                )
            if (
                parsed.has_client_max_window_bits
                and parsed.client_max_window_bits < 15
            ):
                raise WsError.simple(
                    WsErrorCode.HANDSHAKE_FAILED,
                    "server requested unsupported client_max_window_bits < 15",
                )
            result = Optional(
                NegotiatedPerMessageDeflate(
                    server_no_context_takeover=parsed.server_no_context_takeover,
                    client_no_context_takeover=(
                        parsed.client_no_context_takeover
                        or offered.client_no_context_takeover
                    ),
                    server_max_window_bits=parsed.server_max_window_bits,
                    client_max_window_bits=parsed.client_max_window_bits,
                )
            )
    return result
