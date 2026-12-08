from perno.io.traits import Io

from perno_http import ClosingUpgradedIo


def _drop_closing_upgraded_io[
    io_origin: MutOrigin, I: Io
](var g: ClosingUpgradedIo[io_origin=io_origin, I=I]):
    pass


def main():
    pass
