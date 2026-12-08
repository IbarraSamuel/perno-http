"""HTTP `Request` and `RequestBuilder` primitives."""

from perno.bytes import Bytes
from perno.core.traits import Send
from perno_http.body import Body
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import HttpError
from perno_http.extensions import Extensions
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.uri import Uri
from perno_http.version import Version


struct Request(Defaultable, Deinitable, Movable):
    """Zero-copy HTTP request carrying `Method`, `Uri`, `Version`, `HeaderMap`, `Body`, `Extensions`, and `ConnectionInfo`.
    """

    var method: Method
    var uri: Uri
    var version: Version
    var headers: HeaderMap
    var body: Body
    var extensions: Extensions
    var connection_info: Optional[ArcConnectionInfo]

    def __init__(out self):
        self.method = Method.GET
        self.uri = Uri()
        self.version = Version.HTTP_1_1
        self.headers = HeaderMap()
        self.body = Body.empty()
        self.extensions = Extensions()
        self.connection_info = None

    def __init__(
        out self,
        var method: Method = Method.GET,
        var uri: Uri = Uri(),
        version: Version = Version.HTTP_1_1,
        var headers: HeaderMap = HeaderMap(),
        var body: Body = Body.empty(),
        var extensions: Extensions = Extensions(),
        var connection_info: Optional[ArcConnectionInfo] = None,
    ):
        self.method = method^
        self.uri = uri^
        self.version = version
        self.headers = headers^
        self.body = body^
        self.extensions = extensions^
        self.connection_info = connection_info^

    @staticmethod
    def builder() -> RequestBuilder:
        return RequestBuilder()

    @staticmethod
    def get(uri: StaticString) raises HttpError -> Self:
        return Self(method=Method.GET, uri=Uri.from_static(uri))

    @staticmethod
    def post(
        uri: StaticString, var body: Body = Body.empty()
    ) raises HttpError -> Self:
        return Self(method=Method.POST, uri=Uri.from_static(uri), body=body^)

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


struct RequestBuilder(Defaultable, Deinitable, Movable):
    """Fluent builder for constructing validated `Request` instances."""

    var _req: Request

    def __init__(out self):
        self._req = Request()

    def method(deinit self, var m: Method) -> Self:
        var out = self^
        out._req.method = m^
        return out^

    def method(deinit self, m: StaticString) raises HttpError -> Self:
        var out = self^
        out._req.method = Method.from_static(m)
        return out^

    def uri(deinit self, var u: Uri) -> Self:
        var out = self^
        out._req.uri = u^
        return out^

    def uri(deinit self, u: StaticString) raises HttpError -> Self:
        var out = self^
        out._req.uri = Uri.from_static(u)
        return out^

    def version(deinit self, v: Version) -> Self:
        var out = self^
        out._req.version = v
        return out^

    def header(
        deinit self, name: StaticString, value: StaticString
    ) raises HttpError -> Self:
        var out = self^
        out._req.headers.append(name, value)
        return out^

    def header(
        deinit self, id: HeaderId, value: StaticString
    ) raises HttpError -> Self:
        var out = self^
        out._req.headers.append(id, value)
        return out^

    def header(
        deinit self, id: HeaderId, var value: Bytes
    ) raises HttpError -> Self:
        var out = self^
        out._req.headers.append(id, value^)
        return out^

    def body(deinit self, var b: Body) -> Self:
        var out = self^
        out._req.body = b^
        return out^

    def body(deinit self, s: StaticString) -> Self:
        var out = self^
        out._req.body = Body.from_static(s)
        return out^

    def extension[T: Send & Deinitable](deinit self, var val: T) -> Self:
        var out = self^
        _ = out._req.extensions.insert(val^)
        return out^

    def connection_info(deinit self, var info: ArcConnectionInfo) -> Self:
        var out = self^
        out._req.connection_info = Optional(info^)
        return out^

    def build(deinit self) -> Request:
        return self._req^
