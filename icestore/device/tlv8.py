"""TLV8: type byte, length byte, value. Longer values go in pieces of 255 bytes with the same type."""

METHOD, IDENTIFIER, SALT, PUBLIC_KEY, PROOF, SEALED, STATE, ERROR = range(8)
SIGNATURE, INFO = 10, 17


def encode(items: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for kind, value in items:
        for at in range(0, max(len(value), 1), 255):
            piece = value[at:at + 255]
            out += bytes((kind, len(piece))) + piece
    return bytes(out)


def decode(data: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    at = 0
    while at < len(data):
        if at + 2 > len(data) or at + 2 + data[at + 1] > len(data):
            raise ValueError("the pairing data is cut off")
        kind, end = data[at], at + 2 + data[at + 1]
        found[kind] = found.get(kind, b"") + data[at + 2:end]
        at = end
    return found
