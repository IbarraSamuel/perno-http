"""HTTP `Response` and `ResponseBuilder` primitives."""

from perno.bytes import Bytes
from perno.core.traits import Send
from perno_http.body import Body
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import HttpError
from perno_http.extensions import Extensions
from perno_http.headers import HeaderId, HeaderMap
from perno_http.status import StatusCode
from perno_http.version import Version


struct Response(Defaultable, Deinitable, Movable):
    """Zero-copy HTTP response carrying `StatusCode`, `Version`, `HeaderMap`, `Body`, and `Extensions`.
    """

    var status: StatusCode
    var version: Version
    var headers: HeaderMap
    var body: Body
    var extensions: Extensions
    var connection_info: Optional[ArcConnectionInfo]

    def __init__(out self):
        self.status = StatusCode.OK
        self.version = Version.HTTP_1_1
        self.headers = HeaderMap()
        self.body = Body.empty()
        self.extensions = Extensions()
        self.connection_info = None

    def __init__(
        out self,
        status: StatusCode = StatusCode.OK,
        version: Version = Version.HTTP_1_1,
        var headers: HeaderMap = HeaderMap(),
        var body: Body = Body.empty(),
        var extensions: Extensions = Extensions(),
        var connection_info: Optional[ArcConnectionInfo] = None,
    ):
        self.status = status
        self.version = version
        self.headers = headers^
        self.body = body^
        self.extensions = extensions^
        self.connection_info = connection_info^

    @staticmethod
    def builder() -> ResponseBuilder:
        return ResponseBuilder()

    @staticmethod
    def ok(var body: Body = Body.empty()) -> Self:
        return Self(status=StatusCode.OK, body=body^)

    @staticmethod
    def text(text: StaticString, status: StatusCode = StatusCode.OK) -> Self:
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("text/plain; charset=utf-8"),
        )
        return Self(
            status=status,
            headers=hdrs^,
            body=Body.from_static(text),
        )

    @staticmethod
    def with_status(status: StatusCode, var body: Body = Body.empty()) -> Self:
        return Self(status=status, body=body^)

    @inline(.always)
    def header(self, id: HeaderId) -> Optional[Bytes]:
        return self.headers.get(id)

    @inline(.always)
    def header(self, name: StringSpan) -> Optional[Bytes]:
        return self.headers.get(name)

    @inline(.always)
    def take_body(mut self) -> Body:
        var out = self.body^
        self.body = Body.empty()
        return out^


struct ResponseBuilder(Defaultable, Deinitable, Movable):
    """Fluent builder for constructing `Response` instances."""

    var _resp: Response

    def __init__(out self):
        self._resp = Response()

    def status(deinit self, s: StatusCode) -> Self:
        var out = self^
        out._resp.status = s
        return out^

    def status(deinit self, code: UInt16) raises HttpError -> Self:
        var out = self^
        out._resp.status = StatusCode.from_u16(code)
        return out^

    def version(deinit self, v: Version) -> Self:
        var out = self^
        out._resp.version = v
        return out^

    def header(
        deinit self, name: StaticString, value: StaticString
    ) raises HttpError -> Self:
        var out = self^
        out._resp.headers.append(name, value)
        return out^

    def header(
        deinit self, id: HeaderId, value: StaticString
    ) raises HttpError -> Self:
        var out = self^
        out._resp.headers.append(id, value)
        return out^

    def header(
        deinit self, id: HeaderId, var value: Bytes
    ) raises HttpError -> Self:
        var out = self^
        out._resp.headers.append(id, value^)
        return out^

    def body(deinit self, var b: Body) -> Self:
        var out = self^
        out._resp.body = b^
        return out^

    def body(deinit self, s: StaticString) -> Self:
        var out = self^
        out._resp.body = Body.from_static(s)
        return out^

    def extension[T: Send & Deinitable](deinit self, var val: T) -> Self:
        var out = self^
        _ = out._resp.extensions.insert(val^)
        return out^

    def connection_info(deinit self, var info: ArcConnectionInfo) -> Self:
        var out = self^
        out._resp.connection_info = Optional(info^)
        return out^

    def build(deinit self) -> Response:
        return self._resp^
