"""Tier-2 Sans-I/O SIMD codecs (`perno_http.spi`).

Exports SIMD byte scanners, incremental HTTP/1.1 parser & encoder, RFC 7541
HPACK encoder/decoder & tables, and RFC 9113 HTTP/2 frame & state codecs.
"""

from perno_http.body import BodySender
from perno_http.cookie_jar import (
    COOKIE_JAR_DEFAULT_MAX_COOKIE_BYTES,
    COOKIE_JAR_DEFAULT_MAX_PER_DOMAIN,
    COOKIE_JAR_DEFAULT_MAX_TOTAL,
    CookieJar,
    CookieJarConfig,
)
from perno_http.date_cache import (
    IMF_FIXDATE_LEN,
    format_imf_fixdate,
    parse_http_date,
)
from perno_http.h1_client import H1ClientConn
from perno_http.h2_client import (
    H2ClientConn,
    H2StreamIo,
    H2StreamReadHalf,
    H2StreamWriteHalf,
)
from perno_http.headers import validate_header_name, validate_header_value
from perno_http.server import HTTP_DEFAULT_FIBER_STACK_BYTES
from perno_http.server_config import NoopUpgradeHandler
from perno_http.spi.h1_codec import H1Encoder, H1Head, H1Limits, H1Parser
from perno_http.spi.h2_codec import (
    H2Codec,
    H2Config,
    H2Role,
    H2StepEvent,
    H2StepEventKind,
    H2StreamState,
)
from perno_http.spi.h2_frame import (
    H2_DEFAULT_INITIAL_WINDOW_SIZE,
    H2_DEFAULT_MAX_FRAME_SIZE,
    H2_FRAME_HEADER_LEN,
    H2_MAX_FRAME_SIZE_CEILING,
    H2_MAX_WINDOW_SIZE,
    H2Flags,
    H2FrameHeader,
    H2FrameType,
    H2GoawayPayload,
    H2Setting,
    H2SettingId,
    encode_data_frame_header,
    encode_frame_header,
    encode_goaway,
    encode_headers_and_continuations,
    encode_ping,
    encode_rst_stream,
    encode_settings_ack,
    encode_settings_frame,
    encode_window_update,
)
from perno_http.spi.hpack import (
    H2ExtendedConnectProtocol,
    HpackDecoder,
    HpackDynamicTable,
    HpackEncoder,
    HpackPseudoHeaders,
)
from perno_http.spi.hpack_tables import (
    HPACK_STATIC_TABLE_LEN,
    hpack_huffman_decode,
    hpack_huffman_encode,
    hpack_huffman_encoded_len,
    hpack_static_find,
    hpack_static_header_id,
    hpack_static_name,
    hpack_static_value,
)
from perno_http.spi.multipart import (
    MULTIPART_DEFAULT_MAX_BYTES,
    MULTIPART_DEFAULT_MAX_FIELD_BYTES,
    MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES,
    MULTIPART_DEFAULT_MAX_PART_HEADERS,
    MULTIPART_DEFAULT_MAX_PARTS,
    MultipartEvent,
    MultipartForm,
    MultipartLimits,
    MultipartPart,
    MultipartPartMeta,
    MultipartParser,
    PartHeader,
    parse_multipart_boundary,
    validate_multipart_boundary,
)
from perno_http.spi.simd_scan import (
    H2_CLIENT_PREFACE,
    SIMD_WIDTH,
    PrefaceMatch,
    ascii_eq_ignore_case_simd,
    ascii_tolower_inplace_simd,
    ascii_tolower_simd,
    find_byte,
    find_cr_or_lf,
    find_crlf,
    find_crlf_crlf,
    is_h2_preface_prefix,
    scan_header_name_end,
    validate_header_name_simd,
    validate_header_value_simd,
)
from perno_http.uri import (
    QueryPair,
    QueryPairIter,
    parse_query_pairs,
    percent_decode_into,
    percent_decode_span,
)
from perno_http.wire import (
    ByteRangeSpec,
    Cookie,
    CookiePair,
    EncodingPreference,
    MediaType,
    MediaTypeParam,
    SameSite,
    ascii_eq_ignore_case,
    ascii_starts_with_ignore_case,
    etag_strong_eq,
    etag_weak_eq,
    format_content_range,
    format_unsatisfied_content_range,
    if_match_matches,
    if_none_match_matches,
    if_range_matches,
    is_http_tchar,
    parse_accept_encoding,
    parse_byte_range,
    parse_byte_range_from_headers,
    parse_content_encoding_tokens,
    parse_cookie_header,
    parse_media_type,
    select_accept_encoding,
    trim_ows,
    validate_cookie_domain,
    validate_cookie_name,
    validate_cookie_path,
    validate_cookie_value,
    weaken_etag,
)
