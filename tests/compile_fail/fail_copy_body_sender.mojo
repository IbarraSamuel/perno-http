from perno_http import BodyChannel


def main():
    var tx, body = BodyChannel.create(capacity=4)
    var tx_dup = tx.copy()
    _ = tx_dup^
    tx.close()
    _ = body^
