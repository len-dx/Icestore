"""The part of ASN.1 DER that certificates and signatures need."""

from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_DEPTH = 32
INTEGER, BITS, OCTETS, NULL, OID, UTF8, PRINTABLE, SEQUENCE, SET = 2, 3, 4, 5, 6, 12, 19, 0x30, 0x31
UTC_TIME, GENERAL_TIME = 23, 24
COMMON_NAME, ORG_UNIT = "2.5.4.3", "2.5.4.11"


class DerError(ValueError):
    pass


def wrap(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def seq(*items: bytes) -> bytes:
    return wrap(SEQUENCE, b"".join(items))


def set_of(*items: bytes) -> bytes:
    return wrap(SET, b"".join(sorted(items)))


def integer(n: int) -> bytes:
    return wrap(INTEGER, n.to_bytes((n if n >= 0 else ~n).bit_length() // 8 + 1, "big", signed=True))


def oid(text: str) -> bytes:
    first, second, *rest = map(int, text.split("."))
    body = b""
    for n in (first * 40 + second, *rest):
        part = [n & 0x7F]
        while n := n >> 7:
            part.append(n & 0x7F | 0x80)
        body += bytes(reversed(part))
    return wrap(OID, body)


def octets(b: bytes) -> bytes:
    return wrap(OCTETS, b)


def bits(b: bytes) -> bytes:
    return wrap(BITS, b"\0" + b)


def utf8(s: str) -> bytes:
    return wrap(UTF8, s.encode())


def printable(s: str) -> bytes:
    return wrap(PRINTABLE, s.encode("ascii"))


def null() -> bytes:
    return wrap(NULL, b"")


def ctx(n: int, body: bytes, constructed: bool = True) -> bytes:
    return wrap(0x80 | (0x20 if constructed else 0) | n, body)


@dataclass
class Node:
    tag: int
    content: bytes
    raw: bytes
    children: list["Node"] = field(default_factory=list)

    def oid(self) -> str:
        if self.tag != OID or not self.content or self.content[-1] & 0x80:
            raise DerError("not an object identifier")
        numbers, n = [], 0
        for byte in self.content:
            n = n << 7 | byte & 0x7F
            if not byte & 0x80:
                numbers.append(n)
                n = 0
        first = min(numbers[0] // 40, 2)
        return ".".join(map(str, [first, numbers[0] - 40 * first, *numbers[1:]]))

    def integer(self) -> int:
        if self.tag != INTEGER or not self.content:
            raise DerError("not a number")
        return int.from_bytes(self.content, "big", signed=True)

    def text(self) -> str:
        try:
            return self.content.decode({30: "utf-16-be", 20: "latin-1"}.get(self.tag, "utf-8"))
        except UnicodeDecodeError as e:
            raise DerError("unreadable text") from e


def parse(data: bytes) -> Node:
    """One value with everything in it; bytes behind it are refused."""
    node, end = _parse(bytes(data), 0, len(data), 0)
    if end != len(data):
        raise DerError("extra bytes at the end")
    return node


def _parse(data: bytes, at: int, end: int, depth: int) -> tuple[Node, int]:
    if depth > MAX_DEPTH:
        raise DerError("nested too deeply")
    if end - at < 2:
        raise DerError("cut off")
    tag, size, body = data[at], data[at + 1], at + 2
    if tag & 0x1F == 0x1F:
        raise DerError("unsupported tag")
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or end - body < count:
            raise DerError("unsupported length")
        size = int.from_bytes(data[body:body + count], "big")
        body += count
    stop = body + size
    if stop > end:
        raise DerError("cut off")
    node = Node(tag, data[body:stop], data[at:stop])
    if tag & 0x20:
        while body < stop:
            child, body = _parse(data, body, stop, depth + 1)
            node.children.append(child)
    return node, stop


@dataclass
class CertInfo:
    serial: int
    common_name: str
    org_unit: str
    issuer_der: bytes
    not_before: datetime
    not_after: datetime
    spki: bytes


def cert_info(der: bytes) -> CertInfo:
    try:
        fields = parse(der).children[0].children
        if fields[0].tag == 0xA0:  # version
            fields = fields[1:]
        serial, _, issuer, valid, subject, spki = fields[:6]
        names = {}
        for part in subject.children:
            for pair in part.children:
                kind, value = pair.children
                names.setdefault(kind.oid(), value.text())
        before, after = valid.children
        return CertInfo(serial.integer(), names.get(COMMON_NAME, ""), names.get(ORG_UNIT, ""), issuer.raw,
                        _time(before), _time(after), spki.raw)
    except (IndexError, ValueError) as e:
        raise DerError("this is not a certificate") from e


def _time(node: Node) -> datetime:
    text = node.content.decode("ascii")
    if node.tag == UTC_TIME:
        text = ("20" if text[:2] < "50" else "19") + text
    elif node.tag != GENERAL_TIME:
        raise DerError("not a time")
    return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
