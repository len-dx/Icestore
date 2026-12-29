import os
import plistlib
import struct
import time
import uuid

import pytest

from icestore.core.store import Store
from icestore.core.tasks import Cancelled, UserError
from icestore.device import apps, xpc
from icestore.device.afc import Afc, AfcError
from icestore.device.apps import InstallFailed, InstallUnknown
from icestore.device.control import Control, ControlError, NotPaired
from icestore.device.record import HostIdentity, PairingRecord, Peer
from icestore.device.service import ServiceError, developer_mode
from icestore.device.session import Session
from icestore.device.tcp import ConnectionLost
from icestore.device.xpc import File, RemoteXpc, Signed, XpcError
from tests.mock.device import NAMES, UDID, MockXpc
from tests.sign import build


def opened(device, tmp_path, record=None):
    return Session.open(Store(tmp_path), record or device.record, device.port, "127.0.0.1")


# control channel

def test_pair_verify_with_mock(device):
    c = Control.open("127.0.0.1", device.port, device.record)
    assert len(c.secret) == 32 and c.create_listener() != c.create_listener()
    c.close()


def test_unknown_host_is_NotPaired(device):
    with pytest.raises(NotPaired):
        Control.open("127.0.0.1", device.port, PairingRecord(HostIdentity.new(), Peer()))


def test_other_device_key_is_only_noted(device):
    device.record.peer.public_key = b"x" * 32
    Control.open("127.0.0.1", device.port, device.record).close()


def test_nobody_there():
    with pytest.raises(ControlError):
        Control.open("127.0.0.1", 1, PairingRecord(HostIdentity.new(), Peer()))


# session

def test_rsd_lists_services(session, device):
    assert set(session.services) == set(NAMES) and session.udid == UDID and session.properties["OSVersion"] == "27.0.1"
    assert session.alive()


def test_same_host_uuid_every_time(device, tmp_path):
    for _ in range(2):
        opened(device, tmp_path).close()
    assert len(device.host_ids) == 2 and len(set(device.host_ids)) == 1


def test_missing_service_says_developer_mode(device, tmp_path):
    device.services.remove(NAMES[1])
    with opened(device, tmp_path) as s, pytest.raises(UserError, match="Developer Mode"):
        apps.installed(s)


def test_dropped_connection_is_noticed(session, device):
    device.drop()
    time.sleep(0.2)
    assert not session.alive()
    with pytest.raises(ConnectionLost):
        apps.installed(session)


def test_http2_flow_control(device, tmp_path):
    device.first_window = 100
    with opened(device, tmp_path) as s:
        assert s.udid == UDID


# XPC

@pytest.mark.parametrize("value", [
    None, True, False, 0, 1 << 63, -5, 1.5, b"", b"abc", "", "\u00e9\u00e9", uuid.UUID(int=5), [], [1, [2, "x"]],
    {"a": {"bcd": [None]}, "": 1}, File(3, 1 << 33)])
def test_xpc_round_trip(value):
    got = xpc.decode(xpc.encode(value))
    assert got == value and type(got) is type(value)


def test_xpc_bytes():
    """As Apple writes them."""
    assert xpc.encode({"abc": "x"}).hex() == (
        "42371342" "05000000" "00f00000" "14000000" "01000000" "61626300" "00900000" "02000000" "78000000")
    assert xpc.encode({}).hex() == "42371342" "05000000" "00f00000" "04000000" "00000000"
    assert xpc.encode(Signed(1)).hex()[16:] == "00300000" "0100000000000000"


def test_bad_xpc():
    good = xpc.encode({"a": [b"x", "y", 1, uuid.UUID(int=1)], "b": File(1, 2)})
    for n in range(len(good)):
        with pytest.raises(XpcError):
            xpc.decode(good[:n])
    deep = 1
    for _ in range(40):
        deep = [deep]
    with pytest.raises(XpcError, match="deeply"):
        xpc.decode(xpc.encode(deep))
    with pytest.raises(XpcError):
        xpc.decode(good[:8] + struct.pack("<III", 0xE000, 4, 0xFFFFFFFF))


def test_xpc_files_and_replies(device, tmp_path):
    data = os.urandom(300_000)
    seen = {}

    def service(c):
        x = MockXpc(c, 20_000)
        seen["message"] = x.receive()
        while not x.files:
            x.pump()
        seen["file"] = x.files
        x.send({"ok": True}, stream=3)
        c.read_exact(1 << 30)
    with opened(device, tmp_path) as s:
        device.stacks[-1].services[60000] = service
        x = RemoteXpc(s._tunnel.stack.connect(60000))
        x.send({"f": File(7, len(data))}, reply=True)
        x.send_file(7, [data[:100_000], data[100_000:]])
        assert x.receive() == {"ok": True}
    assert seen["message"] == {"f": File(7, len(data))}
    assert seen["file"][5] == xpc.wrap(0x100000, number=7) + data


# services

def test_checkin_error_text(session, device):
    device.checkin_error = "ServiceProhibited"
    with pytest.raises(ServiceError, match="ServiceProhibited"):
        apps.installed(session)


def test_developer_mode(session, device):
    assert developer_mode(session) is True
    device.developer_mode = False
    assert developer_mode(session) is False


def test_afc_upload_and_status_errors(session, device, tmp_path):
    big = tmp_path / "big"
    big.write_bytes(os.urandom(3_500_000))
    seen = []
    with Afc.open(session) as afc:
        afc.mkdir("Folder")
        afc.write_file("Folder/x", big, lambda a, b: seen.append((a, b)))
        assert afc.list("Folder") == ["x"] and afc.read_file("Folder/x", 1 << 30) == big.read_bytes()
        assert len(afc.read_file("Folder/x", 1000)) == 1000
        afc.remove("Folder/x")
        with pytest.raises(AfcError, match="no such file") as e:
            afc.read_file("Folder/x", 5)
        assert e.value.code == 8
        afc.write("Folder/y", b"small")
    assert bytes(device.files["Folder/y"]) == b"small"
    assert seen[0] == (0, 3_500_000) and seen[-1] == (3_500_000, 3_500_000)


def test_app_files(session, device):
    device.add_app("a.b")
    with Afc.container(session, "a.b") as afc:
        afc.write("Documents/x", b"1")
    assert "a.b/Documents/x" in device.files
    with pytest.raises(ServiceError, match="closed"):
        Afc.container(session, "c.d")


# apps

@pytest.fixture
def package(tmp_path):
    return build.write_ipa(tmp_path / "x.ipa", {"Payload/A.app/Info.plist": build.info("a.b", "A"),
                                                "Payload/A.app/big": os.urandom(2_000_000)})


def test_install_reports_progress(session, device, package):
    sent, done = [], []
    device.files["PublicStaging/icestore-old.ipa"] = b"left"
    device.files["PublicStaging/other.ipa"] = b"not ours"
    remote = apps.upload(session, package, lambda a, b: sent.append(a / b))
    assert bytes(device.files[remote]) == package.read_bytes() and "PublicStaging/icestore-old.ipa" not in device.files
    apps.install(session, remote, lambda a, b: done.append(a))
    assert sent[-1] == 1 and done == [5, 60]
    assert list(device.files) == ["PublicStaging/other.ipa"]
    app, = apps.installed(session)
    assert (app.identifier, app.name, app.version, app.build) == ("a.b", "A", "1.2", "34")
    apps.uninstall(session, "a.b")
    assert apps.installed(session) == []


def test_stopped_upload_is_removed(session, device, package):
    def stop(done, total):
        if done:
            raise Cancelled
    with pytest.raises(Cancelled):
        apps.upload(session, package, stop)
    assert not device.files


def test_full_device(session, device, package):
    device.refuse_write = 18
    with pytest.raises(UserError, match="free space"):
        apps.upload(session, package, lambda a, b: None)
    assert not device.files


def test_lost_reply_is_InstallUnknown_and_keeps_staging(session, device, package):
    device.add_app("a.b", "1.2", "34")
    before, = apps.installed(session)
    remote = apps.upload(session, package, lambda a, b: None)
    device.on_install = lambda path: device.accept(path)[:1]
    with pytest.raises(InstallUnknown):
        apps.install(session, remote)
    assert remote in device.files
    assert apps.landed(session, "a.b", "1.2", "34", before.path) and apps.landed(session, "a.b", "1.2", "34", "")
    now, = apps.installed(session)
    assert not apps.landed(session, "a.b", "1.2", "34", now.path) and not apps.landed(session, "a.b", "1.3", "34", before.path)
    assert not apps.landed(session, "a.c", "1.2", "34", "")


@pytest.mark.parametrize("answer, text", [
    ({"Error": "ApplicationVerificationFailed", "ErrorDescription": "x"}, "signature"),
    ({"Error": "DeviceOSVersionTooLow"}, "newer iOS"),
    ({"Error": "ApplicationVerificationFailed", "ErrorDescription":
        "This device has reached the maximum number of installed apps using a free developer profile"}, "3 sideloaded"),
    ({"Error": "InstallProhibited", "ErrorDescription": "not enough disk space"}, "free space"),
    ({"Error": "SomethingNew", "ErrorDescription": "Apple's own words"}, "Apple's own words"),
    ({"Error": "SomethingNew"}, "SomethingNew")])
def test_known_errors_have_plain_text(session, device, package, answer, text):
    device.on_install = lambda path: [{"Status": "Verifying"}, answer]
    remote = apps.upload(session, package, lambda a, b: None)
    with pytest.raises(InstallFailed, match=text):
        apps.install(session, remote)
    assert not device.files


def test_profiles(session, device):
    data = build.make_profile("a.b")
    apps.install_profile(session, data)
    assert apps.profiles(session) == [data]
    apps.remove_profile(session, plistlib.loads(data[data.find(b"<?xml"):data.rfind(b"</plist>") + 8])["UUID"])
    assert apps.profiles(session) == []


def test_profile_status_nonzero_raises(session):
    with pytest.raises(ServiceError, match="not installed"):
        apps.install_profile(session, b"nonsense")
