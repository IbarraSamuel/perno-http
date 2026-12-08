from perno.io.traits import Io

from perno_http import ClosingClient


def _drop_closing_client[
    I: Io, io_origin: MutOrigin
](var g: ClosingClient[I=I, io_origin=io_origin]):
    pass


def main():
    pass
