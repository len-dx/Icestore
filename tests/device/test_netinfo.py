from icestore.device import netinfo

PARTS = {
    "lo0": "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
           "\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n",
    "pdp_ip0": "pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1450\n"
               "\tinet 10.33.1.2 --> 10.33.1.2 netmask 0xffffffff\n",
    "en2": "en2: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 hwassist=400<CHANNEL_IO>"
           "\tether 0a:0b:0c:0d:0e:0f\n\tinet6 fe80::1c2d:3e4f:5a6b:7c8d%en2 prefixlen 64 secured scopeid 0xb\n"
           "\tinet 192.168.1.127 netmask 0xfffffe00 broadcast 192.168.1.255\n",
    "en1": "en1: flags=8863<UP,BROADCAST> mtu 1500\n\tinet 169.254.7.7 netmask 0xffff0000 broadcast 169.254.255.255\n",
    "utun3": "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n"
             "\tinet 10.7.1.1 --> 10.7.1.1 netmask 0xffffff00\n",
}


def parse(without=""):
    return netinfo.parse("".join(text for name, text in PARTS.items() if name != without))


def test_wifi_on_en2():
    w = netinfo.wifi(parse())
    assert (w.name, w.ipv4, w.mask, w.ipv6) == ("en2", "192.168.1.127", "255.255.254.0", "fe80::1c2d:3e4f:5a6b:7c8d")
    assert w.broadcast == "192.168.1.255"


def test_vpn_and_cellular():
    assert netinfo.has_vpn(parse()) and netinfo.has_cellular(parse())
    assert not netinfo.has_vpn(parse("utun3")) and not netinfo.has_cellular(parse("pdp_ip0"))
    assert netinfo.wifi(parse("en2")) is None


def test_line_break_missing():
    text = PARTS["en2"].replace("\tether", "en9: flags=1<UP> mtu 1\n\tether")
    assert [i.name for i in netinfo.parse(text)] == ["en2", "en9"]


def test_nonsense():
    assert netinfo.parse("") == [] and netinfo.parse("inet 1.2.3.4\nx\n\n") == []
    assert netinfo.parse("en0: flags=1<UP>\n inet abc netmask\n inet 1.2.3.4 netmask 0xzz\n")[0].ipv4 == "1.2.3.4"


def test_direct_broadcast_and_route_preference(monkeypatch):
    parsed = netinfo.parse(
        "en0: flags=8863<UP,BROADCAST>\n\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.250\n"
        "en2: flags=8863<UP,BROADCAST>\n\tinet 10.0.0.5 netmask 0xffffff00\n"
    )
    monkeypatch.setattr(netinfo.socket, "if_nametoindex", lambda name: (_ for _ in ()).throw(OSError("no index")))
    w = netinfo.wifi(parsed, route="10.0.0.5")
    assert w.name == "en2" and w.ifindex == 0
    assert parsed[0].broadcast == "192.168.1.250"
    assert netinfo.wifi([], route="10.7.0.2") is None
    assert netinfo.wifi([], route="192.168.1.42").ipv4 == "192.168.1.42"


def test_shown_redaction():
    assert netinfo.shown("192.168.1.55") == "192.168.1.55"
    assert netinfo.shown("10.0.0.1") == "10.0.0.1"
    assert netinfo.shown("172.16.4.5") == "172.16.4.5"
    assert netinfo.shown("203.0.113.9") == "203.0.…"
    assert netinfo.shown("::1") == "::1"
    assert netinfo.shown("fe80::1c2d:3e4f:5a6b:7c8d%en0") == "fe80::…"
