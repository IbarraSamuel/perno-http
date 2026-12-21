from perno.spi import Io

from perno_ws import ClosingWebSocket


def _escape_websocket_handle[
    io_origin: MutOrigin, I: Io
](var g: ClosingWebSocket[io_origin=io_origin, I=I]) raises:
    var h = g.__enter__()
    g^.close()
    _ = h.is_h2()


def main() raises:
    pass
