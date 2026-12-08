from perno.io.traits import Io

from perno_http import ClosingClientConnection


def _drop_closing_client_connection[
    I: Io, io_origin: MutOrigin
](var g: ClosingClientConnection[I=I, io_origin=io_origin]):
    pass


def main():
    pass
