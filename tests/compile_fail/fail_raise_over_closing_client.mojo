from perno.io.traits import Io

from perno_http import ClosingClient


def _may_fail() raises:
    raise Error("boom")


def _raise_over_closing_client[
    I: Io, io_origin: MutOrigin
](var g: ClosingClient[I=I, io_origin=io_origin]) raises:
    _may_fail()
    g^.close()


def main() raises:
    pass
