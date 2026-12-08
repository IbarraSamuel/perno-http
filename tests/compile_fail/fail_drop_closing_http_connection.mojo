from perno.io.traits import Io

from perno_http import ClosingHttpConnection


def _drop_closing_http_conn[
    io_origin: MutOrigin, I: Io
](var g: ClosingHttpConnection[io_origin=io_origin, I=I]):
    pass


def main():
    pass
