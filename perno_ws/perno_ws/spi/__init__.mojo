"""Tier-2 Systems Interface (`perno_ws.spi`): Sans-I/O codec, crypto, transport & handshake helpers."""

from perno_ws.client import (
    WsServerHandshake,
    validate_h1_ws_upgrade,
    validate_h2_ws_connect,
)
from perno_ws.codec import (
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
    WsFrameCodec,
)
from perno_ws.crypto import (
    WS_GUID,
    base64_decode,
    base64_encode,
    base64_encode_into,
    base64_encoded_len,
    compute_ws_accept,
    sha1,
    validate_ws_key,
)
from perno_ws.error import WsCodecError
from perno_ws.extensions import (
    format_client_permessage_deflate_offer,
    format_server_permessage_deflate_response,
    negotiate_server_permessage_deflate,
    parse_server_permessage_deflate_response,
)
from perno_ws.transport import WsReadTransport, WsTransport, WsWriteTransport
