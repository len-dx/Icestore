"""This device's networks, read from what `ifconfig` prints."""

import ipaddress
import re
import socket
from dataclasses import dataclass


@dataclass
class Interface:
    name: str
    up: bool
    ipv4: str = ""
    mask: str = ""
    ipv6: str = ""  # the link-local address
    global_ipv6: bool = False
    broadcast_addr: str = ""
    ifindex: int = 0

    @property
    def broadcast(self) -> str:
        if self.broadcast_addr:
            return self.broadcast_addr
        net = ipaddress.ip_network("%s/%s" % (self.ipv4, self.mask or "255.255.255.0"), strict=False)
        return str(net.broadcast_address)


def parse(text: str) -> list[Interface]:
    found: list[Interface] = []
    # Some versions forget the line break after hwassist.
    for line in re.sub(r"(hwassist=\w+<[^>]*>)(?=\S)", r"\1\n", text).splitlines():
        if m := re.match(r"([\w.-]+): flags=\w+<([^>]*)>", line):
            found.append(Interface(m[1], "UP" in m[2].split(",")))
            continue
        words = line.split()
        if not found or len(words) < 2:
            continue
        now = found[-1]
        if words[0] == "inet" and not now.ipv4 and _usable(words[1]):
            now.ipv4 = words[1]
            if "netmask" in words[:-1]:
                now.mask = _mask(words[words.index("netmask") + 1])
            if "broadcast" in words[:-1]:
                now.broadcast_addr = words[words.index("broadcast") + 1]
        elif words[0] == "inet6":
            address = words[1].partition("%")[0].lower()
            if address.startswith("fe80"):
                now.ipv6 = now.ipv6 or address
            else:
                now.global_ipv6 = True
    return found


def route_address() -> str | None:
    """The address the system would send from towards the local network."""
    for target in ("192.168.1.1", "10.255.255.255", "172.16.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 9))
                addr = s.getsockname()[0]
            if addr != "0.0.0.0" and not addr.startswith(("127.", "169.254.")):
                return addr
        except OSError:
            pass
    return None


def shown(addr: str) -> str:
    """An address as a log may show it: private IPv4 whole, others by prefix."""
    a = addr.split("%")[0]
    if ":" in a:
        return a if a == "::1" else ":".join(a.split(":")[:2]) + ":…"
    private = a.startswith(("10.", "192.168.", "127.", "169.254.", "198.18.", "198.19.")) or \
        re.match(r"172\.(1[6-9]|2\d|3[01])\.", a) or re.match(r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.", a)
    return a if private else ".".join(a.split(".")[:2]) + ".…"


def _usable(address: str) -> bool:
    try:
        a = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local)


def _mask(text: str) -> str:
    try:
        return socket.inet_ntoa(int(text, 16).to_bytes(4, "big")) if text.startswith("0x") else text
    except (ValueError, OverflowError):
        return ""


def wifi(interfaces: list[Interface], route: str | None = None) -> Interface | None:
    """Mostly en0, but on some iPhones another one."""
    found = [i for i in interfaces if re.fullmatch(r"en\d+", i.name) and i.up and i.ipv4]
    chosen = (next((i for i in found if route and i.ipv4 == route), None)
              or next((i for i in found if i.name == "en0"), None)
              or (found[0] if found else None))
    if not chosen and not interfaces and route and not route.startswith("10.7."):
        chosen = Interface("?", True, route, "255.255.255.0")
    if chosen and not chosen.ifindex and chosen.name != "?":
        try:
            chosen.ifindex = socket.if_nametoindex(chosen.name)
        except (OSError, ValueError, AttributeError):
            chosen.ifindex = 0
    return chosen


def has_vpn(interfaces: list[Interface]) -> bool:
    return any(i.name.startswith(("utun", "ipsec")) and i.up and i.ipv4 for i in interfaces)


def has_cellular(interfaces: list[Interface]) -> bool:
    return any(i.name.startswith("pdp_ip") and i.up and (i.ipv4 or i.global_ipv6) for i in interfaces)
