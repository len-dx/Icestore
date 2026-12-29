"""The way to this device's own services: a loopback VPN hands back what is sent to 10.7.0.1.

iOS offers its services only while it is on Wi-Fi, or while there is no mobile data (Airplane Mode)."""

import errno
import os
import selectors
import socket
import threading
import time
from typing import Callable, Literal

from icestore.core import log
from icestore.core.tasks import UserError
from icestore.host.base import Host

from . import mdns, netinfo
from .control import knock

LOOPBACK = "10.7.0.1"
USUAL = 49152
LAST = 65535
LOCKDOWN = 62078
VPN_WAIT = 5       # a VPN that was just turned on needs a moment
RATE = 250         # connections a second; iOS leaves more unanswered
AT_ONCE = 64

Kind = Literal["ready", "no_vpn", "other_vpn", "no_network", "mobile_data"]
PROBLEMS = {
    "no_vpn": "The loopback VPN is off. Turn it on and try again.",
    "other_vpn": "Another VPN is on. Icestore needs its loopback VPN: turn that one on instead and try again.",
    "no_network": "No network. Join Wi-Fi, turn on the loopback VPN and try again.",
    "mobile_data": "iOS does not allow this over mobile data. Join Wi-Fi or turn on Airplane Mode, "
                   "keep the loopback VPN on and try again."}
SILENT = "The device does not answer. Turn the loopback VPN off and on again, then try again."
NOT_FOUND = "The device's pairing service was not found. Restart the device and try again."


def check(host: Host, wait: float = VPN_WAIT) -> Kind:
    networks = netinfo.parse(host.interfaces())
    wifi, mobile = netinfo.wifi(networks), netinfo.has_cellular(networks)
    end = time.monotonic() + wait
    while not _comes_back(0.6):
        if time.monotonic() >= end:
            if netinfo.has_vpn(networks):
                return "other_vpn"
            return "no_vpn" if wifi or mobile or not networks else "no_network"
        time.sleep(0.2)
    return "mobile_data" if mobile and not wifi else "ready"


def require(host: Host) -> None:
    kind = check(host)
    if kind != "ready":
        log.line("route: %s" % kind)
        raise UserError(PROBLEMS[kind], "setup")


def _comes_back(wait: float) -> bool:
    """Some VPN apps reflect every packet, others only TCP, so both are tried."""
    word = os.urandom(16)
    back = threading.Event()
    open_ways = [threading.Thread(target=way, args=(word, wait, back), daemon=True) for way in (_udp, _tcp)]
    for t in open_ways:
        t.start()
    end = time.monotonic() + wait + 0.2
    while not back.is_set() and any(t.is_alive() for t in open_ways) and time.monotonic() < end:
        back.wait(0.02)
    return back.is_set()


def _own_port(s: socket.socket) -> int:
    for _ in range(20):
        port = USUAL + 1 + int.from_bytes(os.urandom(2), "big") % (LAST - USUAL)
        try:
            if port != LOCKDOWN:
                s.bind(("0.0.0.0", port))
                return port
        except OSError:
            pass
    raise OSError("no free port")


def _udp(word: bytes, wait: float, back: threading.Event) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((LOOPBACK, _own_port(s)))
            s.settimeout(wait)
            s.send(word)
            if s.recv(100) == word:
                back.set()
        except OSError:
            pass


def _tcp(word: bytes, wait: float, back: threading.Event) -> None:
    with socket.socket() as server, socket.socket() as client:
        try:
            port = _own_port(server)
            server.listen(1)
            server.settimeout(wait)
            client.settimeout(wait)
            client.connect((LOOPBACK, port))
            client.sendall(word)
            conn, _ = server.accept()
            with conn:
                conn.settimeout(wait)
                if conn.recv(100) == word:
                    back.set()
        except OSError:
            pass


def find_port(host: Host, saved: int | None, progress: Callable[[int, int], None] = lambda done, total: None) -> int:
    """Where the pairing service answers: mostly 49152, else any port iOS found free when it started."""
    tried = {LOCKDOWN}
    for port in dict.fromkeys((saved or USUAL, USUAL)):
        answer = knock(LOOPBACK, port)
        if answer:
            return port
        if answer is None:
            raise UserError(SILENT, "setup")
        tried.add(port)
    networks = netinfo.parse(host.interfaces())
    wifi = netinfo.wifi(networks)
    if networks and not wifi:  # iOS then refuses most connections, and a search would take very long
        raise UserError("The device refused the connection. Join Wi-Fi and try again.", "setup")
    for port in _advertised(wifi.ipv4) if wifi else []:
        if port not in tried and knock(LOOPBACK, port):
            return port
    log.line("route: searching the pairing service")
    port = _search([p for p in range(USUAL + 1, LAST + 1) if p not in tried], progress)
    if not port:
        raise UserError(NOT_FOUND, "log")
    log.line("route: found on port %d" % port)
    return port


def _advertised(address: str, wait: float = 1) -> list[int]:
    """What the device's own Bonjour says."""
    ports = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            asked, end = {mdns.DEVICE}, time.monotonic() + wait
            s.sendto(mdns.query(mdns.DEVICE), (address, mdns.PORT))
            while not ports and (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    records = mdns.parse(s.recv(9000))
                except ValueError:
                    continue
                ports += [r.port for r in records if r.kind == mdns.SRV and r.owner.lower().endswith(mdns.DEVICE)]
                for r in records:
                    if r.kind == mdns.PTR and r.target.lower().endswith(mdns.DEVICE) and r.target not in asked:
                        asked.add(r.target)
                        s.sendto(mdns.query(r.target, mdns.SRV), (address, mdns.PORT))
        except OSError as e:
            log.line("route: Bonjour does not say: %s" % e)
    return ports


def _search(ports: list[int], progress: Callable[[int, int], None], wait: float = 2) -> int | None:
    silent: list[int] = []
    any_answer = False
    for turn, rate in ((ports, RATE), (silent, RATE // 5)):
        turn = list(turn)
        for port, answer in _connect(turn, rate, wait, lambda n: progress(n, len(turn))):
            any_answer = any_answer or answer is not None
            if answer is None:
                silent.append(port)
            elif answer and knock(LOOPBACK, port):
                return port
    if not any_answer:
        raise UserError(SILENT, "setup")
    return None


def _connect(ports: list[int], rate: int, wait: float, progress: Callable[[int], None]):
    """Yields (port, True when it is open, False when closed, None without an answer)."""
    waiting: dict[socket.socket, tuple[int, float]] = {}
    left, started, begun = iter(ports), 0, time.monotonic()
    with selectors.DefaultSelector() as selector:
        try:
            while started < len(ports) or waiting:
                while len(waiting) < AT_ONCE and started < len(ports) and \
                        started < (time.monotonic() - begun) * rate + rate / 10:
                    port, s = next(left), socket.socket()
                    started += 1
                    s.setblocking(False)
                    code = s.connect_ex((LOOPBACK, port))
                    if code in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, getattr(errno, "WSAEWOULDBLOCK", 0)):
                        waiting[s] = port, time.monotonic() + wait
                        selector.register(s, selectors.EVENT_WRITE | selectors.EVENT_READ)
                    else:
                        s.close()
                        yield port, False if code == errno.ECONNREFUSED else None
                progress(started)
                ready = [k.fileobj for k, _ in selector.select(0.05)] if waiting else time.sleep(0.02) or []
                now = time.monotonic()
                for s in ready + [s for s, (_, end) in waiting.items() if now >= end and s not in ready]:
                    port, _ = waiting.pop(s)
                    selector.unregister(s)
                    code = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) if s in ready else errno.ETIMEDOUT
                    s.close()
                    yield port, True if code == 0 else False if code == errno.ECONNREFUSED else None
        finally:
            for s in waiting:
                s.close()
