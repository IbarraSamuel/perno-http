from perno_http import Extensions


struct _NotSend(Deinitable, Movable):
    var x: Int

    def __init__(out self, x: Int):
        self.x = x


def main():
    var ext = Extensions()
    _ = ext.insert(_NotSend(1))
