"""`perno.service.Service` integration, re-exported `MakeService`/`SharedMakeService`/`LayeredMakeService`, and `FnService`."""

from perno import StopToken
from perno.service import (
    LayeredMakeService,
    MakeService,
    Service,
    SharedMakeService,
)
from perno.spi import Io, Send
from perno_http.error import HttpError
from perno_http.request import Request
from perno_http.response import Response


# ===-----------------------------------------------------------------------===#
# FnService / TryFnService (Copyable & Send HTTP Function Wrappers)
# ===-----------------------------------------------------------------------===#


comptime HttpHandlerFn = def(var Request) thin -> Response
comptime TryHttpHandlerFn = def(
    var Request, StopToken
) thin raises HttpError -> Response


struct FnService(Copyable, Deinitable, Movable, Send, Service):
    """Zero-alloc `Copyable + Send` `Service` wrapping a pure `thin` handler."""

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _f: HttpHandlerFn

    @inline(.always)
    def __init__(out self, f: HttpHandlerFn):
        self._f = f

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        return self._f(req^)


@inline(.always)
def http_service_fn(f: HttpHandlerFn) -> FnService:
    """Lifts a pure `def(var Request) thin -> Response` into a `Copyable + Send` `Service`.
    """
    return FnService(f)


struct TryFnService(Copyable, Deinitable, Movable, Send, Service):
    """Zero-alloc `Copyable + Send` `Service` wrapping a fallible `thin` handler.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _f: TryHttpHandlerFn

    @inline(.always)
    def __init__(out self, f: TryHttpHandlerFn):
        self._f = f

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        return self._f(req^, tok)


@inline(.always)
def try_http_service_fn(f: TryHttpHandlerFn) -> TryFnService:
    """Lifts a fallible `def(var Request, StopToken) thin raises HttpError -> Response` into a `Copyable + Send` `Service`.
    """
    return TryFnService(f)
