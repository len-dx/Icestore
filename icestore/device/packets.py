"""TCP segments in IPv6 packets."""

import struct
from dataclasses import dataclass

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
TCP = 6
MSS_OPTION, SCALE_OPTION = 2, 3


@dataclass
class Segment:
    source: int
    target: int
    seq: int
    ack: int
    flags: int
    window: int
    data: bytes = b""
    options: bytes = b""

    def option(self, kind: int) -> int | None:
        at = 0
        while at + 1 < len(self.options) and self.options[at] != 0:
            if self.options[at] == 1:
                at += 1
                continue
            size = self.options[at + 1]
            if size < 2:
                return None
            if self.options[at] == kind:
                return int.from_bytes(self.options[at + 2:at + size], "big")
            at += size
        return None


def _sum(data: bytes) -> int:
    """The Internet checksum adds 16-bit words with their carry. That is the whole number modulo 65535."""
    return int.from_bytes(data + b"\0" if len(data) % 2 else data, "big") % 0xFFFF


def build(source: bytes, target: bytes, s: Segment) -> bytes:
    size = 20 + len(s.options) + len(s.data)
    head = bytearray(struct.pack(">HHIIBBHHH", s.source, s.target, s.seq, s.ack, (5 + len(s.options) // 4) << 4,
                                 s.flags, s.window, 0, 0))
    pseudo = source + target + struct.pack(">II", size, TCP)
    struct.pack_into(">H", head, 16, 0xFFFF - _sum(b"".join((pseudo, head, s.options, s.data))))
    return b"".join((struct.pack(">IHBB", 6 << 28, size, TCP, 64), source, target, head, s.options, s.data))


def parse(packet: bytes, target: bytes) -> Segment | None:
    """None for anything but a TCP segment to `target`.

    The checksum is not looked at: TLS already proves every byte, and iOS may leave it out inside a tunnel."""
    if len(packet) < 60 or packet[0] >> 4 != 6 or packet[24:40] != target:
        return None
    kind, at = packet[6], 40
    while kind in (0, 43, 60) and len(packet) >= at + 8:  # what may come between the IPv6 and the TCP header
        kind, at = packet[at], at + (packet[at + 1] + 1) * 8
    tcp = packet[at:]
    if kind != TCP or len(tcp) < 20:
        return None
    source, to, seq, ack, start, flags, window = struct.unpack_from(">HHIIBBH", tcp)
    start = (start >> 4) * 4
    if not 20 <= start <= len(tcp):
        return None
    return Segment(source, to, seq, ack, flags, window, tcp[start:], tcp[20:start])


class Splitter:
    """Cuts the tunnel's stream into packets."""

    def __init__(self):
        self._rest = b""

    def add(self, data: bytes) -> list[bytes]:
        data = self._rest + data
        at, found = 0, []
        while len(data) - at >= 40:
            end = at + 40 + int.from_bytes(data[at + 4:at + 6], "big")
            if end > len(data):
                break
            found.append(data[at:end])
            at = end
        self._rest = data[at:]
        return found
