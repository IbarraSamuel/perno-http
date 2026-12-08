from perno.io.traits import Io

from perno_http import ClosingClient


def _escape_client_handle[
    I: Io, io_origin: MutOrigin
](var g: ClosingClient[I=I, io_origin=io_origin]):
    var h = g.__enter__()
    g^.close()
    _ = h.total_conns()


def main():
    pass
