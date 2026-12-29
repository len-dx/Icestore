"""Tells this device's own Bonjour service that Icestore can be paired with.

iOS lets a-Shell send neither multicast nor to 255.255.255.255. What arrives: datagrams to the Wi-Fi
network's broadcast address and to the device's own Wi-Fi addresses. iOS believes those only while Settings
shows its Developer Mode page, which is why the announcement is repeated all the time."""

import socket
from typing import Callable

from icestore.core import log
from icestore.core.store import Store

from . import mdns
from .netinfo import Interface

LEFT = "announced.bin"


class Announcer:
    def __init__(self, store: Store, make: Callable[[str, int], bytes]):
        """`make`: Wi-Fi address and time to live -> packet."""
        self.store, self.make = store, make
        self.wifi: Interface | None = None
        self._ways: list[tuple[str, socket.socket, tuple]] = []
        self._told: set[str] = set()

    def open(self, wifi: Interface) -> bool:
        """Whether there is any way to announce."""
        self._shut()
        self.wifi = wifi
        self._ways = _ways(wifi)
        if self._ways:
            try:
                self.store.write(LEFT, self.make(wifi.ipv4, 0))
            except Exception as e:  # only the clean-up after a crash is lost
                log.line("announcement not noted: %s" % e)
        return bool(self._ways)

    def send(self, ttl: int) -> None:
        packet = self.make(self.wifi.ipv4, ttl)
        for name, sock, to in self._ways:
            try:
                sock.sendto(packet, to)
            except OSError as e:
                if name not in self._told:
                    self._told.add(name)
                    log.line("announcing by %s: %s" % (name, e.strerror or e))

    def withdraw(self) -> None:
        for _ in range(2):
            self.send(0)
        self._shut()
        self.store.remove(LEFT)

    def _shut(self) -> None:
        for _, sock, _ in self._ways:
            sock.close()
        self._ways = []


def withdraw_leftover(store: Store, wifi: Interface) -> None:
    """An entry from a run that was cut off leads nowhere."""
    packet = store.read(LEFT)
    if packet:
        a = Announcer(store, lambda address, ttl: packet)
        a.open(wifi)
        a.withdraw()


def _ways(wifi: Interface) -> list[tuple[str, socket.socket, tuple]]:
    """The independent paths a-Shell can announce through on iOS: own Wi-Fi address, the same
    from a socket bound to it, the subnet's broadcast address, and the Wi-Fi IPv6 link-local."""
    found = []
    for name, family, address, bind in (
            ("uni-wifi", socket.AF_INET, wifi.ipv4, None),
            ("bound-wifi", socket.AF_INET, wifi.ipv4, wifi.ipv4),
            ("bc-subnet", socket.AF_INET, wifi.broadcast, None),
            ("uni6", socket.AF_INET6, wifi.ipv6, None)):
        if not address:
            continue
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            if bind:
                sock.bind((bind, 0))
            to = (address, mdns.PORT)
            if name == "bc-subnet":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if family == socket.AF_INET6:
                to += (0, socket.if_nametoindex(wifi.name))
            found.append((name, sock, to))
        except OSError as e:
            log.line("announcing by %s: %s" % (name, e.strerror or e))
            if sock:
                sock.close()
    return found
