from perno.spi import Io

from perno_ws import ClosingWebSocket


def _may_fail() raises:
    raise Error("boom")


def _raise_over_closing_websocket[
    io_origin: MutOrigin, I: Io
](var g: ClosingWebSocket[io_origin=io_origin, I=I]) raises:
    _may_fail()
    g^.close()


def main() raises:
    pass
