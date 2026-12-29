"""Bonjour packets: what makes Icestore show up in Settings, and what finds the device's own service."""

import socket
import struct
from dataclasses import dataclass

from .record import HostIdentity

PORT = 5353
PAIRABLE = "_remotepairing-pairable-host._tcp.local"
DEVICE = "_remotepairing._tcp.local"
A, PTR, TXT, SRV = 1, 12, 16, 33
UNIQUE = 0x8000  # replaces what was known before


@dataclass
class Record:
    owner: str
    kind: int
    ttl: int
    data: bytes
    target: str = ""  # the name a PTR or SRV record leads to
    port: int = 0


def announcement(identity: HostIdentity, name: str, address: str, port: int, ttl: int) -> bytes:
    """`ttl` 0 takes it back."""
    full = "%s.%s" % (identity.identifier, PAIRABLE)
    host = "icestore-%s.local" % identity.identifier.replace("-", "").lower()[:8]
    text = b"".join(bytes((len(t),)) + t for t in (("%s=%s" % pair).encode()[:255] for pair in identity.txt(name)))
    return struct.pack(">6H", 0, 0x8400, 0, 4, 0, 0) + b"".join((
        _record(PAIRABLE, PTR, 1, ttl, _name(full)),
        _record(full, SRV, 1 | UNIQUE, ttl, struct.pack(">HHH", 0, 0, port) + _name(host)),
        _record(full, TXT, 1 | UNIQUE, ttl, text),
        _record(host, A, 1 | UNIQUE, ttl, socket.inet_aton(address))))


def query(service: str, unicast: bool = False) -> bytes:
    return struct.pack(">6H", 0, 0, 1, 0, 0, 0) + _name(service) + struct.pack(">HH", PTR, 1 | (UNIQUE if unicast else 0))


def parse(packet: bytes) -> list[Record]:
    """The answers of any mDNS packet. Raises ValueError."""
    try:
        _, _, questions, *counts = struct.unpack_from(">6H", packet)
        at, records = 12, []
        for _ in range(questions):
            at = _read_name(packet, at)[1] + 4
        for _ in range(sum(counts)):
            owner, at = _read_name(packet, at)
            kind, _, ttl, size = struct.unpack_from(">HHIH", packet, at)
            at += 10
            r = Record(owner, kind, ttl, packet[at:at + size])
            if len(r.data) != size:
                raise ValueError("the mDNS packet is cut off")
            if kind == PTR:
                r.target = _read_name(packet, at)[0]
            elif kind == SRV:
                r.port = struct.unpack_from(">H", packet, at + 4)[0]
                r.target = _read_name(packet, at + 6)[0]
            records.append(r)
            at += size
        return records
    except (struct.error, IndexError) as e:
        raise ValueError("the mDNS packet is damaged") from e


def _name(name: str) -> bytes:
    return b"".join(bytes((len(p),)) + p for p in name.encode().split(b".")) + b"\0"


def _record(owner: str, kind: int, cls: int, ttl: int, data: bytes) -> bytes:
    return _name(owner) + struct.pack(">HHIH", kind, cls, ttl, len(data)) + data


def _read_name(packet: bytes, at: int) -> tuple[str, int]:
    """The name and where the next thing starts."""
    labels, end = [], None
    for _ in range(128):  # a name that points to itself would never end
        n = packet[at]
        if n >= 0xC0:
            end = end or at + 2
            at = (n & 0x3F) << 8 | packet[at + 1]
        elif n:
            labels.append(packet[at + 1:at + 1 + n].decode("utf-8", "replace"))
            at += 1 + n
        else:
            return ".".join(labels), end or at + 1
    raise ValueError("the mDNS packet has an endless name")
