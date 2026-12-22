"""Connection-scoped metadata (`ConnectionInfo` + `ArcConnectionInfo`)."""

from std.memory import ArcPointer

from perno import SockAddr
from perno.spi import Send
from perno_tls import TlsConnectionInfo


struct ConnectionInfo(
    Copyable, Defaultable, Deinitable, Movable, Send, Writable
):
    """Immutable per-connection transport and TLS metadata."""

    var peer_addr: SockAddr
    var local_addr: SockAddr
    var tls: Optional[TlsConnectionInfo]
    var is_tls: Bool
    var alpn: Optional[String]

    def __init__(out self):
        self.peer_addr = SockAddr()
        self.local_addr = SockAddr()
        self.tls = None
        self.is_tls = False
        self.alpn = None

    def __init__(
        out self,
        peer_addr: SockAddr,
        local_addr: SockAddr,
        var tls: Optional[TlsConnectionInfo] = None,
        is_tls: Bool = False,
        alpn: Optional[String] = None,
    ):
        self.peer_addr = peer_addr.copy()
        self.local_addr = local_addr.copy()
        self.is_tls = True if Bool(tls) else is_tls
        if case .some(ref info) = tls:
            self.alpn = info.alpn
        else:
            self.alpn = alpn
        self.tls = tls^

    def __init__(out self, *, copy: Self):
        self.peer_addr = copy.peer_addr.copy()
        self.local_addr = copy.local_addr.copy()
        self.tls = copy.tls.copy()
        self.is_tls = copy.is_tls
        self.alpn = copy.alpn

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "ConnectionInfo(peer=",
            self.peer_addr,
            ", local=",
            self.local_addr,
            ", is_tls=",
            self.is_tls,
        )
        if case .some(ref proto) = self.alpn:
            writer.write(", alpn=", proto)
        writer.write(")")


struct ArcConnectionInfo(
    Copyable, Defaultable, Deinitable, Movable, Send, Writable
):
    """Atomic refcounted O(1)-clonable `Send` handle to `ConnectionInfo`.

    Allocated once per accepted or connected transport connection and cloned
    onto every `Request` / `Response` on that connection.
    """

    var _inner: ArcPointer[ConnectionInfo]

    def __init__(out self):
        self._inner = ArcPointer(ConnectionInfo())

    def __init__(out self, var info: ConnectionInfo):
        self._inner = ArcPointer(info^)

    @staticmethod
    def create(
        peer_addr: SockAddr,
        local_addr: SockAddr,
        var tls: Optional[TlsConnectionInfo] = None,
        is_tls: Bool = False,
        alpn: Optional[String] = None,
    ) -> Self:
        return Self(
            ConnectionInfo(
                peer_addr, local_addr, tls^, is_tls=is_tls, alpn=alpn
            )
        )

    @inline(.always)
    def get(ref self) -> ref[self] ConnectionInfo:
        return self._inner[]

    @inline(.always)
    def peer_addr(self) -> SockAddr:
        return self._inner[].peer_addr.copy()

    @inline(.always)
    def local_addr(self) -> SockAddr:
        return self._inner[].local_addr.copy()

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._inner[].is_tls

    @inline(.always)
    def alpn(self) -> Optional[String]:
        return self._inner[].alpn

    @inline(.always)
    def tls(self) -> Optional[TlsConnectionInfo]:
        return self._inner[].tls.copy()

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self._inner[])
