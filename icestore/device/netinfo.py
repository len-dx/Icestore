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

    @property
    def broadcast(self) -> str:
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
        elif words[0] == "inet6":
            address = words[1].partition("%")[0].lower()
            if address.startswith("fe80"):
                now.ipv6 = now.ipv6 or address
            else:
                now.global_ipv6 = True
    return found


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


def wifi(interfaces: list[Interface]) -> Interface | None:
    """Mostly en0, but on some iPhones another one."""
    found = [i for i in interfaces if re.fullmatch(r"en\d+", i.name) and i.up and i.ipv4]
    return min(found, key=lambda i: i.name != "en0", default=None)


def has_vpn(interfaces: list[Interface]) -> bool:
    return any(i.name.startswith(("utun", "ipsec")) and i.up and i.ipv4 for i in interfaces)


def has_cellular(interfaces: list[Interface]) -> bool:
    return any(i.name.startswith("pdp_ip") and i.up and (i.ipv4 or i.global_ipv6) for i in interfaces)
