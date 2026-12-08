"""Tier-2 Sans-I/O SIMD codecs (`perno_http.spi`).

Exports SIMD byte scanners, incremental HTTP/1.1 parser & encoder, RFC 7541
HPACK encoder/decoder & tables, and RFC 9113 HTTP/2 frame & state codecs.
"""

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
from perno_http.spi.simd_scan import (
    H2_CLIENT_PREFACE,
    SIMD_WIDTH,
    PrefaceMatch,
    ascii_eq_ignore_case_simd,
    ascii_tolower_inplace_simd,
    ascii_tolower_simd,
    find_byte,
    find_crlf,
    find_crlf_crlf,
    is_h2_preface_prefix,
    scan_header_name_end,
    validate_header_value_simd,
)
