"""Perno-HTTP — High-performance HTTP/1.1 and HTTP/2 protocol engine in Mojo.

### Three-Tier API Stability
- **Tier 1 (`perno_http`)**: Curated application prelude (`<= 55` symbols) —
  `HttpServer`, `ClosingHttpConnection`, `ServerConfig`, `H2SettingsConfig`,
  `LimitsConfig`, `MakeService`, `SharedMakeService`, `LayeredMakeService`,
  `http_service_fn`, `HttpClient`, `ClosingClient`, `ClientHandle`, `ClientConfig`, `ClientBuilder`,
  `ClientConnection`, `ClosingClientConnection`, `ClientConnectionHandle`,
  `PoolConfig`, `RedirectPolicy`, `TimeoutConfig`, `PoolKey`, `Request`,
  `RequestBuilder`, `Response`, `ResponseBuilder`, `Body`, `BodyChannel`,
  `BodyEvent`, `BodyStream`, `LinearBody`, `HeaderId`, `HeaderEntry`, `HeaderMap`, `Uri`,
  `Method`, `StatusCode`, `Version`, `Extensions`, `ConnectionInfo`,
  `ArcConnectionInfo`, `DateCache`, `UpgradedIo`, `ClosingUpgradedIo`, and
  `HttpError`/`HttpErrorCode`/`H2ErrorCode`.
- **Tier 2 (`perno_http.spi`)**: Sans-I/O SIMD codecs (`H1Parser`, `H1Encoder`,
  `HpackDecoder`, `HpackEncoder`, `H2Codec`, `H2FrameHeader`, SIMD scanners).
- **Tier 3 (`perno_http.experimental`)**: Evolving runtime/diagnostic previews.
- **Internal (`perno_http._compat`)**: Isolated Mojo nightly compatibility shims.
"""

from perno_http._compat import PERNO_HTTP_VERSION
from perno_http.body import Body, BodyChannel, BodyEvent, BodyStream, LinearBody
from perno_http.client import (
    ClientConnection,
    ClientConnectionHandle,
    ClientHandle,
    ClosingClient,
    ClosingClientConnection,
    HttpClient,
)
from perno_http.client_config import ClientBuilder, ClientConfig
from perno_http.client_pool import (
    PoolConfig,
    PoolKey,
    RedirectPolicy,
    TimeoutConfig,
)
from perno_http.connection_info import ArcConnectionInfo, ConnectionInfo
from perno_http.date_cache import DateCache
from perno_http.error import H2ErrorCode, HttpError, HttpErrorCode
from perno_http.extensions import Extensions
from perno_http.headers import HeaderEntry, HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request, RequestBuilder
from perno_http.response import Response, ResponseBuilder
from perno_http.server import ClosingHttpConnection, HttpServer
from perno_http.server_config import (
    H2SettingsConfig,
    LimitsConfig,
    ServerConfig,
    UpgradeHandler,
)
from perno_http.service import (
    FnService,
    LayeredMakeService,
    MakeService,
    SharedMakeService,
    TryFnService,
    http_service_fn,
    try_http_service_fn,
)
from perno_http.status import StatusCode
from perno_http.upgrade import (
    ClosingUpgradedIo,
    ClosingUpgradedReadHalf,
    ClosingUpgradedWriteHalf,
    UpgradedIo,
    UpgradedReadHalf,
    UpgradedWriteHalf,
)
from perno_http.uri import Uri
from perno_http.version import Version
