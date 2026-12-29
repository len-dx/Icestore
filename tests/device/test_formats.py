import plistlib
import struct

import pytest

from icestore.device import mdns, opack, tlv8
from icestore.device.record import HostIdentity, PairingRecord, Peer, WrongPairingFile
from icestore.device.siphash import siphash24

HOST = HostIdentity(b"s" * 32, "A1B2C3D4-0000-1111-2222-333344445555", bytes(range(16)))


def test_tlv8():
    data = tlv8.encode([(6, b"\1"), (3, b"k" * 256), (9, b"")])
    assert data[:3] == b"\6\1\1" and data[3:5] == b"\3\xff" and len(data) == 3 + 257 + 3 + 2
    assert tlv8.decode(data) == {6: b"\1", 3: b"k" * 256, 9: b""}
    for bad in (b"\1", b"\1\5abc"):
        with pytest.raises(ValueError):
            tlv8.decode(bad)


@pytest.mark.parametrize("value", [
    True, False, None, 0, 39, 40, 255, 256, 70000, 1 << 40, 1.5, "", "a" * 32, "b" * 33, "c" * 300, b"", b"d" * 70000,
    [1] * 14, [2] * 15, {"a": [True, {"b": b"x"}]}, {str(i): i for i in range(20)}])
def test_opack_round_trip(value):
    assert opack.decode(opack.encode(value)) == value


def test_opack_points_back():
    # {"name": "iPhone", "model": -> "iPhone"}; "name" is 0, "iPhone" 1, "model" 2
    data = b"\xe2\x44name\x46iPhone\x45model\xa1"
    assert opack.decode(data) == {"name": "iPhone", "model": "iPhone"}


@pytest.mark.parametrize("bad", [b"", b"\x44ab", b"\xa0", b"\xd1" * 50, b"\xdf\x08", b"\x08\x08", b"\xe1\x08\x08", b"\x50" + b"\xff" * 16,
                                 b"\xff"])
def test_bad_opack(bad):
    with pytest.raises(ValueError):
        opack.decode(bad)


def test_siphash_reference():
    # from the paper of its makers
    assert siphash24(bytes(range(16)), bytes(range(15))) == struct.pack("<Q", 0xA129CA6149BE45E5)
    assert siphash24(bytes(range(16)), b"") == struct.pack("<Q", 0x726FDB47DD0E0E31)


def test_auth_tag():
    raw = siphash24(HOST.alt_irk, HOST.identifier.encode())
    assert HOST.auth_tag == bytes((raw[5], raw[4], raw[3], raw[2], raw[1], raw[0]))


def test_announcement():
    packet = mdns.announcement(HOST, "Icestore", "192.168.1.5", 50123, 120)
    ptr, srv, txt, a = mdns.parse(packet)
    full = HOST.identifier + "._remotepairing-pairable-host._tcp.local"
    assert (ptr.owner, ptr.kind, ptr.target) == ("_remotepairing-pairable-host._tcp.local", mdns.PTR, full)
    assert (srv.owner, srv.port, srv.target) == (full, 50123, a.owner) and a.data == bytes((192, 168, 1, 5))
    keys, at = [], 0
    while at < len(txt.data):
        keys.append(txt.data[at + 1:at + 1 + txt.data[at]].decode())
        at += 1 + txt.data[at]
    assert [k.partition("=")[0] for k in keys] == ["name", "identifier", "authTag", "model", "flags", "ver", "minVer"]
    assert keys[0] == "name=Icestore" and keys[3:] == ["model=Mac17,7", "flags=1", "ver=26", "minVer=17"]
    assert {r.ttl for r in (ptr, srv, txt, a)} == {120}
    assert mdns.parse(mdns.announcement(HOST, "Icestore", "1.2.3.4", 1, 0))[0].ttl == 0


def test_mdns_bad_packets():
    assert mdns.parse(mdns.query(mdns.DEVICE)) == []
    good = mdns.announcement(HOST, "Icestore", "192.168.1.5", 50123, 120)
    for n in range(len(good)):
        with pytest.raises(ValueError):
            mdns.parse(good[:n])
    with pytest.raises(ValueError, match="endless"):
        mdns.parse(struct.pack(">6H", 0, 0, 1, 0, 0, 0) + b"\xc0\x0c\0\0\0\0")


def test_record_round_trip():
    r = PairingRecord(HOST, Peer("UDID", "id", "My iPhone", "iPhone18,4", b"i" * 16, b"p" * 32))
    assert PairingRecord.from_plist(r.to_plist()) == r
    short = plistlib.loads(r.to_plist(with_peer=False))
    assert set(short) == {"public_key", "private_key", "identifier", "alt_irk"}
    assert PairingRecord.from_plist(r.to_plist(with_peer=False)) == PairingRecord(HOST, Peer())
    assert "ssss" not in repr(r)


def test_wrong_files():
    good = plistlib.loads(PairingRecord(HOST, Peer()).to_plist())
    for d in ({}, {**good, "private_key": b"x"}, {**good, "public_key": b"x" * 32}, [1]):
        with pytest.raises(WrongPairingFile):
            PairingRecord.from_plist(plistlib.dumps(d))
    with pytest.raises(WrongPairingFile, match="older kind"):
        PairingRecord.from_plist(plistlib.dumps({"HostID": "x"}))
    with pytest.raises(WrongPairingFile):
        PairingRecord.from_plist(b"nonsense")
