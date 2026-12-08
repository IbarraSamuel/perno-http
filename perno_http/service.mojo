"""`perno.service.Service` integration, `MakeService`, `SharedMakeService`, and `FnService`."""

from perno.core.stop import StopToken
from perno.core.traits import Send, Sync
from perno.io.traits import Io
from perno.service import Service
from perno_http.error import HttpError
from perno_http.request import Request
from perno_http.response import Response


# ===-----------------------------------------------------------------------===#
# MakeService & SharedMakeService
# ===-----------------------------------------------------------------------===#


trait MakeService(Movable):
    """Per-shard factory creating a shard-confined `Svc: Service & Copyable`.

    Invoked once per P-core shard inside `HttpServer.serve_all_shards`; the
    returned `Svc` may be `!Send` and is destroyed on that same shard thread
    after `IoGroup.wait_all(io)` drains all active connections.
    """

    comptime Svc: Service & Copyable & Deinitable

    def make_service(mut self, shard_idx: Int) raises -> Self.Svc:
        ...


struct SharedMakeService[S: Service & Copyable & Deinitable & Send](
    Copyable, Deinitable, MakeService, Movable, Send, Sync
):
    """Ergonomic `MakeService` cloning a `Copyable + Send` `Service` onto every shard.
    """

    comptime Svc = Self.S

    var _svc: Self.S

    def __init__(out self, var svc: Self.S):
        self._svc = svc^

    def __init__(out self, *, copy: Self):
        self._svc = copy._svc.copy()

    @inline(.always)
    def make_service(mut self, shard_idx: Int) raises -> Self.S:
        _ = shard_idx
        return self._svc.copy()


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
