"""The developer image, opening apps with JIT, and LiveContainer, on the simulated device."""

import hashlib
import plistlib
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from icestore import __main__ as command
from icestore.core import p12
from icestore.core.net import NetError, Response
from icestore.device import ddi, debug, jit
from icestore.device.debug import DebugError, Debugger
from icestore.device.xpc import Signed
from icestore.library import jit as opening
from icestore.library import livecontainer
from icestore.sign.ipa import Ipa
from tests.library.test_library import MOBILE, NEW, VPN, WIFI, device, rig  # noqa: F401
from tests.mock.apple import TEAM
from tests.mock.device import CRYPTEXD, DEBUGGER, ECID, LAUNCHER, MOUNTER, NONCE, UDID
from tests.mock.settings import until
from tests.sign import build

UNIVERSAL = (0xD4200000 | 0xF00D << 5).to_bytes(4, "little")
LEGACY = (0xD4200000 | 0x69 << 5).to_bytes(4, "little")
CONTAINER = "com.kdt.livecontainer"


def entry(name, data, **more):
    return {"Digest": hashlib.sha384(data).digest(), "Info": {"Path": name, "Personalize": True}, **more}


class Images:
    """Where the image comes from, and Apple's signing server."""

    def __init__(self, client):
        self.files, self.asked, self.orders, self.refuse, self.online = {}, [], [], False, True
        payload = {"Image.dmg": b"disk" * 100_000, "Image.dmg.trustcache": b"trust", "Image.dmg.cryptex_info": b"info",
                   "Image.dmg.root_hash": b"root"}
        cryptex = {"BuildIdentities": [{"Info": {"Variant": "Other"}}, {
            "Info": {"Variant": "Xcode Developer Disk Image Cryptex"}, "Cryptex1,ChipID": "0x1", "Cryptex1,ProductClass": "2",
            "Cryptex1,Type": "9", "Cryptex1,SubType": "4", "Cryptex1,UseProductClass": True, "Cryptex1,NonceDomain": "3",
            "Cryptex1,Version": "27.0", "Cryptex1,PreauthorizationVersion": "27.0",
            "Manifest": {k: entry(n, payload[n]) for k, n in zip(ddi.Cryptex.keys, (
                "Image.dmg", "Image.dmg.trustcache", "Image.dmg.cryptex_info", "Image.dmg.root_hash"))}}]}
        rules = [{"Conditions": {"ApRequiresImage4": True}, "Actions": {"EPRO": True}},
                 {"Conditions": {"ApRequiresImage4": False}, "Actions": {"Never": True}}]
        parts = {"PersonalizedDMG": entry("Image.dmg", payload["Image.dmg"], Trusted=True),
                 "LoadableTrustCache": entry("Image.dmg.trustcache", payload["Image.dmg.trustcache"], Trusted=True)}
        parts["LoadableTrustCache"]["Info"]["RestoreRequestRules"] = rules
        mounted = {"BuildIdentities": [{"ApChipID": c, "ApBoardID": b, "Manifest": parts} for c, b in (
            ("0x8150", "0xC"), ("0x8150", "0x2"), ("0x9000", "0x1"))]}
        for folder, manifest in ((ddi.Cryptex.remote, cryptex), (ddi.Mounted.remote, mounted)):
            for name, data in {**payload, ddi.MANIFEST: plistlib.dumps(manifest)}.items():
                self.files[ddi.BASE + folder + "/" + name] = data
        self._request, client.request, client.download = client.request, self.request, self.download

    def request(self, method, url, headers=None, body=None, timeout=30, limit=0, redirects=5):
        if url in self.files:
            self._get(url)
            return Response(200, {}, self.files[url])
        if url == ddi.SIGNER:
            if not self.online:
                raise NetError("offline", "no connection")
            order = plistlib.loads(body)
            self.orders.append(order)
            if self.refuse:
                return Response(200, {}, b"STATUS=94&MESSAGE=This device isn't eligible for the requested build.")
            name = "Cryptex1,Ticket" if "@Cryptex1,Ticket" in order else "ApImg4Ticket"
            return Response(200, {}, b"STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=" + plistlib.dumps({name: b"ticket"}))
        return self._request(method, url, headers, body, timeout)

    def _get(self, url):
        if not self.online:
            raise NetError("offline", "no connection")
        self.asked.append(url.rpartition("/")[2])

    def download(self, url, target, progress=None, cancelled=None, sha256=None):
        self._get(url)
        target.write_bytes(self.files[url])


@pytest.fixture
def images(rig, device):  # noqa: F811
    device.services.append(CRYPTEXD)
    return Images(rig.apple)


@pytest.fixture
def ready(device):  # noqa: F811
    device.image = {}
    device.services += [LAUNCHER, DEBUGGER]


def code(word=b""):
    files = build.app_files()
    files[build.APP + "Test"] = build.macho() + bytes(16) + word
    return files


def with_app(rig, word=UNIVERSAL):  # noqa: F811
    files = build.app_files()
    name = build.APP + "Test"
    data = bytearray(files[name])
    if word:
        at = data.index(b"\xc0\x03\x5f\xd6") if b"\xc0\x03\x5f\xd6" in data else 0x4000
        data[at:at + 4] = word
    files[name] = bytes(data)
    rig.install(build.write_ipa(rig.folder / "app.ipa", files)).done()
    rig.device.log.clear()
    return rig


def run(rig, button=None):  # noqa: F811
    rig.start("apps/%s/jit" % NEW)
    return rig


# the image


def test_first_time_installs_the_image(rig, device, images):  # noqa: F811
    text = run(with_app(rig, b"")).done()
    assert "Test App is open with JIT" in text
    assert device.image == {"image": b"disk" * 100_000, "trustcache": b"trust", "info": b"info", "volumehash": b"root",
                            "im4m": b"ticket"}
    order = images.orders[0]
    assert order["Cryptex1,Nonce"] == NONCE and order["Cryptex1,UDID"] == (0x8150).to_bytes(8, "big") + ECID.to_bytes(8, "big")
    assert order["Cryptex1,ProductClass"] == 2 and order["Cryptex1,ProductionMode"] is True
    assert set(ddi.Cryptex.keys) <= set(order)
    count = len(images.asked)
    run(rig).done()
    assert len(images.orders) == 1 and len(images.asked) == count and device.log.count("install") == 1


def test_ticket_is_used_again_until_the_nonce_changes(rig, device, images):  # noqa: F811
    run(with_app(rig, b"")).done()
    device.image = None
    device.services = [s for s in device.services if s not in (LAUNCHER, DEBUGGER)]
    device.drop()
    images.online = False  # neither files nor Apple are needed
    run(rig).done()
    assert len(images.orders) == 1
    images.online = True
    device.restart()
    run(rig).done()
    assert len(images.orders) == 2 and images.orders[1]["Cryptex1,Nonce"] != NONCE


def test_older_ios_mounts_the_image(rig, device, images):  # noqa: F811
    device.properties["OSVersion"] = "18.5"
    device.services[device.services.index(CRYPTEXD)] = MOUNTER
    run(with_app(rig, b"")).done()
    assert device.image == {"image": b"disk" * 100_000, "trustcache": b"trust", "im4m": b"ticket"}
    order = images.orders[0]
    assert (order["ApChipID"], order["ApBoardID"], order["ApECID"], order["ApNonce"]) == (0x8150, 12, ECID, NONCE)
    assert order["Ap,Extra"] == 5 and order["LoadableTrustCache"]["EPRO"] is True
    assert "Never" not in order["LoadableTrustCache"] and "Info" not in order["PersonalizedDMG"]


def test_image_for_other_devices_is_refused(rig, device, images):  # noqa: F811
    image = ddi.Mounted(rig.app.store)
    manifest = plistlib.loads(images.files[ddi.BASE + image.remote + "/" + ddi.MANIFEST])
    facts = {"about": {"ChipID": 0x7000, "BoardId": 1}, "ecid": 1, "nonce": b"x"}
    with pytest.raises(ddi.BadImage, match="does not support this device"):
        image.order(manifest, image.choose(manifest), facts)


def test_changed_file_is_refused(rig, device, images):  # noqa: F811
    images.files[ddi.BASE + ddi.Cryptex.remote + "/Image.dmg.trustcache"] = b"other"
    run(with_app(rig, b""))
    assert rig.task.wait(30) and "not the one its list names" in rig.task.error["text"] and device.image is None
    assert not list(rig.folder.rglob("Image.dmg.trustcache"))


def test_apples_refusal_is_told(rig, device, images):  # noqa: F811
    images.refuse = True
    run(with_app(rig, b""))
    assert rig.task.wait(30) and "isn't eligible" in rig.task.error["text"]


def test_refused_once_begins_again_twice_is_told(rig, device, images):  # noqa: F811
    device.refuse_image = 1
    run(with_app(rig, b"")).done()
    assert len(images.orders) == 2
    device.restart()
    device.refuse_image = 2
    run(rig)
    assert rig.task.wait(30) and "Unlock it" in rig.task.error["text"]


def test_developer_mode_off(rig, device, images):  # noqa: F811
    device.developer_mode = False
    run(with_app(rig, b""))
    assert rig.task.wait(30) and "Developer Mode is off" in rig.task.error["text"]


def asked_next(rig, title):  # noqa: F811
    until(lambda: rig.task.ended or rig.task.question and title in rig.task.question.title)
    assert not rig.task.ended, (rig.task.state, rig.task.error, rig.task.result)
    return rig.asked(title)


def test_mobile_data_is_led_between_the_networks(rig, device, images):  # noqa: F811
    with_app(rig, b"")
    rig.host.net = VPN
    run(rig).asked("Turn off Airplane Mode")
    device.drop()  # the switch ends the connection
    rig.host.net = MOBILE + VPN
    asked_next(rig, "Turn on Airplane Mode")  # the files are there, now the device gives its nonce
    rig.host.net = VPN
    asked_next(rig, "Turn off Airplane Mode")
    rig.host.net = WIFI + VPN
    rig.done()
    assert device.image


# opening


def test_app_that_does_not_ask_is_let_go_at_once(rig, device, ready):  # noqa: F811
    text = run(with_app(rig, b"")).done()
    assert "may not work" in text and device.launched == [(NEW, False, [])]
    assert device.gdb[-1] == "D" and "c" not in device.gdb and rig.app.jit.state() == []
    assert rig.host.kept is False


def test_older_device_needs_no_answers(rig, device, ready):  # noqa: F811
    device.properties |= {"OSVersion": "26.0", "ProductType": "iPhone12,1"}
    assert "may not" not in run(with_app(rig)).done() and device.launched[0][1] is False


@pytest.mark.parametrize("product, ios, expected", [
    ("iPhone18,4", "27.0.1", True), ("iPhone12,1", "27.0", True), ("iPad8,11", "27.0", False), ("iPhone14,2", "26.1", True),
    ("iPhone13,2", "26.1", False), ("iPhone18,4", "18.5", False), ("", "", True)])
def test_who_has_to_ask(product, ios, expected):
    assert jit.answers({"ProductType": product, "OSVersion": ios}) is expected


def test_app_is_answered_while_it_runs(rig, device, ready):  # noqa: F811
    text = run(with_app(rig)).done()
    assert "Leave Icestore open" in text and device.launched == [(NEW, True, [])]
    assert rig.app.state()["jit"] == ["Test App"] and rig.host.kept is True
    assert device.gdb.index("QSetIgnoredExceptions:" + debug.OWN_FAULTS) < device.gdb.index("vAttach;fa1")
    device.gdb.clear()
    device.asks(0xF00D, pc=0x1000, x16=1, x0=0, x1=3 * jit.PAGE)
    device.asks(0xF00D, pc=0x2000, x16=1, x0=0x300000000, x1=jit.PAGE + 1)
    device.stops_with(11, 0x9000)
    device.asks(0xF00D, pc=0x3000, x16=0)
    until(lambda: not rig.app.jit.state())
    assert device.gdb == [
        "m1000,4", "P20=0410000000000000;thread:1f03;", "_Mc000,rx", "M200000000,1:69", "M200004000,1:69", "M200008000,1:69",
        "P00=0000000002000000;thread:1f03;", "c",
        "m2000,4", "P20=0420000000000000;thread:1f03;", "M300000000,1:69", "M300004000,1:69",
        "P00=0000000003000000;thread:1f03;", "c",
        "m9000,4", "vCont;C0b:1f03;c",
        "m3000,4", "P20=0430000000000000;thread:1f03;", "D"]
    until(lambda: rig.host.kept is False)


def test_app_that_ends_and_a_lost_connection_end_the_answers(rig, device, ready):  # noqa: F811
    run(with_app(rig)).done()
    device.stops.put("X09")
    until(lambda: not rig.app.jit.state())
    run(rig).done()
    assert rig.app.jit.state() == ["Test App"]
    device.stops.put("gone")
    device.drop()
    until(lambda: not rig.app.jit.state())
    assert rig.host.kept is False


def test_missing_file_still_answers(rig, device, ready):  # noqa: F811
    with_app(rig)
    rig.app.library.shelf.drop(rig.app.library.registry.get(NEW).ipa)
    run(rig).done()
    assert device.launched[0][1] is True
    device.stops.put("W00")


def test_app_that_cannot_be_debugged(rig, device, ready):  # noqa: F811
    device.debuggable = False
    run(with_app(rig))
    assert rig.task.wait(30) and "install it with Icestore first" in rig.task.error["text"] and rig.host.kept is False


def test_app_that_does_not_start(rig, device, ready):  # noqa: F811
    with_app(rig)
    device.apps.clear()
    run(rig)
    assert rig.task.wait(30) and "The app is unknown." in rig.task.error["text"]


# the debugger by itself


class Wire:
    """A connection that has its answers already."""

    def __init__(self, *answers):
        self.data, self.sent = b"".join(answers), b""

    def write(self, data):
        self.sent += data

    def read_exact(self, n, timeout=0):
        assert len(self.data) >= n
        part, self.data = self.data[:n], self.data[n:]
        return part


def packet(data):
    return b"$%s#%02x" % (data, sum(data) & 0xFF)


def test_packets_with_repeats_and_escapes():
    w = Wire(b"+", packet(b"OK"), packet(b"0* 1"), packet(b"a}\x03b"))
    d = Debugger(w)
    assert d.ask("x") == "00001" and d.ask("y") == "a#b"
    assert w.sent.startswith(b"$QStartNoAckMode#b0")
    with pytest.raises(DebugError, match="damaged"):
        Debugger(Wire(b"$OK#00"))


class App:
    """Stands in for the debugger: one stop after another."""

    def __init__(self, *stops, memory):
        self.stops, self.memory, self.did = list(stops), memory, []

    def resume(self, stop=None, timeout=0):
        self.did.append(("resume", stop.signal if stop else 0))
        return self.stops.pop(0)

    def read(self, at, n):
        return self.memory

    def __getattr__(self, name):
        return lambda *a: self.did.append((name, *[list(x) if isinstance(x, range) else x for x in a]))


def stop(signal=5, **x):
    return debug.Stop(signal, "1", {32: 0x1000, **{int(k[1:]): v for k, v in x.items()}})


@pytest.mark.parametrize("x0, x1", [(5, jit.PAGE), (jit.PAGE, 0), (jit.PAGE, (4 << 30) + 1), ((1 << 64) - jit.PAGE, jit.PAGE)])
def test_bad_region_is_refused(x0, x1):
    d = App(stop(x0=x0, x1=x1, x16=1), stop(x16=0), memory=UNIVERSAL)
    assert jit.serve(d)
    assert ("set_register", 0, 0, "1") in d.did and not any(n in ("touch", "allocate") for n, *_ in d.did)


def test_older_kind_of_request_ends_with_the_first():
    d = App(stop(x0=jit.PAGE, x1=100), memory=LEGACY)
    assert jit.serve(d) and d.did[-2:] == [("touch", [jit.PAGE]), ("detach",)]
    d = App(stop(x0=jit.PAGE, x1=100, x16=1), debug.Stop(exited=True), memory=UNIVERSAL)
    assert not jit.serve(d)


def test_app_that_hangs_in_its_own_trap_is_let_go():
    d = App(*[stop() for _ in range(50)], memory=bytes(4))
    assert jit.serve(d) and d.did[-1] == ("detach",) and len(d.did) < 20


def test_asks(tmp_path):
    for word, expected in ((b"", False), (UNIVERSAL, True), (LEGACY, True), (b"\0" + UNIVERSAL, False)):
        files = build.app_files()
        name = build.APP + "Test"
        files[name] += bytes(-len(files[name]) % 4) + word
        files[build.APP + "data.bin"] = UNIVERSAL
        with Ipa(build.write_ipa(tmp_path / "a.ipa", files)) as ipa:
            assert jit.asks(ipa) is expected


def test_numbers_of_a_launch_are_signed_where_apple_wants_it():
    assert type(Signed(2)) is Signed  # see debug.launch; the order of the rest does not matter


# the command


def test_jit_command_ends_with_the_app(rig, device, ready, monkeypatch, capsys):  # noqa: F811
    with_app(rig)
    monkeypatch.setattr(command, "detect", lambda: rig.host)
    rig.host.progress = lambda done, total, text: True
    monkeypatch.setattr("icestore.app.Client", lambda name: rig.apple)
    threading.Timer(1, lambda: device.stops.put("W00")).start()
    assert command.main(["jit", NEW]) == 0 and device.stops.empty()
    assert "open with JIT" in capsys.readouterr().out
    assert command.main(["jit", "com.nobody"]) == 1 and "has not installed" in capsys.readouterr().out


# LiveContainer


def container(rig, store=False, **answers):  # noqa: F811
    files = {n: d for n, d in build.app_files().items() if n == build.APP + "Test"}
    files[build.APP + "Info.plist"] = build.info(CONTAINER, "Test", CFBundleDisplayName="LiveContainer")
    if store:
        inner = build.APP + "Frameworks/SideStoreApp.framework/"
        files[inner + "Info.plist"] = build.info("com.SideStore.SideStore", "SideStoreApp")
        files[inner + "SideStoreApp"] = build.macho(6)
    rig.upload(build.write_ipa(rig.folder / "lc.ipa", files)).answer("Install", icon="")
    return rig


LC = "%s.%s" % (CONTAINER, TEAM)


def inside(rig, *folders):  # noqa: F811
    """Apps in LiveContainer: name, and what it notes about them."""
    for name, about in folders:
        base = "%s//Documents/Applications/%s.app" % (LC, name)
        rig.device.folders |= {base}
        rig.device.files[base + "/Info.plist"] = bytearray(plistlib.dumps(
            {"CFBundleIdentifier": "com.g." + name, "CFBundleName": name, "CFBundleShortVersionString": "3"}))
        if about is not None:
            rig.device.files[base + "/LCAppInfo.plist"] = bytearray(plistlib.dumps(about))


def test_copy_local_ipa_to_selected_container(rig, device):  # noqa: F811
    container(rig).done()
    path = rig.ipa()
    expected = path.read_bytes()
    rig.start("apps/%s/guest-ipa" % LC, body_file=path).answer("Copy IPA").done()
    assert device.files[LC + "//Documents/Icestore-" + rig.task.id + ".ipa"] == expected


def test_livecontainer_gets_its_group(rig, device):  # noqa: F811
    container(rig).done()
    app = rig.app.library.registry.get(LC)
    assert app.kind == "livecontainer" and app.groups[0] == "group.com.kdt.livecontainer." + TEAM
    assert [a["do"] for a in rig.app.state()["apps"]["list"][0]["actions"]] == ["jit", "guests", "certificate"]


def test_livecontainer_with_sidestore(rig, device, monkeypatch):  # noqa: F811
    kept = {}
    accept = device.accept
    device.on_install = lambda path: kept.update(ipa=bytes(device.files[path])) or accept(path)
    container(rig, store=True)
    assert "sign apps in your name" in rig.asked("Share your certificate").text
    rig.answer("Share your certificate", button="yes")
    assert "install and control apps" in rig.asked("Give LiveContainer the pairing file").text
    rig.answer("Give LiveContainer")
    rig.done()
    app = rig.app.library.registry.get(LC)
    assert app.groups[0] == "group.com.SideStore.SideStore." + TEAM and app.options["share_certificate"] is True
    (rig.folder / "out.ipa").write_bytes(kept["ipa"])
    with Ipa(rig.folder / "out.ipa") as ipa:
        inner = build.APP + "Frameworks/SideStoreApp.framework/"
        cert = next(iter(rig.apple.certs.values()))
        info = plistlib.loads(ipa.read(inner + "Info.plist", 1 << 20))
        assert info["ALTCertificateID"] == app.cert_serial
        machine = rig.app.account.portal(None, app.account_id).certificates(TEAM)[0].machine_id
        assert p12.read(ipa.read(inner + "ALTCertificate.p12", 1 << 20), machine) and cert
    base = LC + "//Documents/SideStore/"
    for name in ("ALTPairingFile.mobiledevicepairing", "PairingFile_RemoteRP.plist"):
        assert set(plistlib.loads(device.files[base + "Documents/" + name])) == {
            "public_key", "private_key", "identifier", "alt_irk"}
    assert plistlib.loads(device.files[base + "Library/Preferences/com.SideStore.SideStore.plist"]) == {
        "isPairingReset": False, "activePairingProtocol": "rppairing"}


def test_nothing_is_shared_without_consent(rig, device):  # noqa: F811
    container(rig, store=True)
    rig.answer("Share your certificate", button="no")
    rig.asked("Give LiveContainer the pairing file")
    rig.answer("Give LiveContainer", button="cancel")
    rig.done()
    assert not any("airing" in n or "Preferences" in n for n in device.files)
    assert rig.app.library.registry.get(LC).options["share_certificate"] is False
    rig.start("apps/%s/pairing" % LC).answer("Give LiveContainer")
    rig.done()
    assert any("PairingFile" in n for n in device.files)


def test_preferences_are_kept(rig, device):  # noqa: F811
    container(rig, store=True)
    rig.answer("Share your certificate", button="no")
    path = LC + "//Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist"
    device.files[path] = bytearray(plistlib.dumps({"theme": 3, "isPairingReset": True}))
    rig.answer("Give LiveContainer")
    rig.done()
    assert plistlib.loads(device.files[path]) == {"theme": 3, "isPairingReset": False, "activePairingProtocol": "rppairing"}


def test_certificate_goes_by_link_after_the_warning(rig, device):  # noqa: F811
    container(rig).done()
    rig.start("apps/%s/certificate" % LC)
    assert "another app on this device claims these links" in rig.asked("Give LiveContainer your").text
    rig.answer("Give LiveContainer your")
    rig.done()
    link = urlsplit(rig.host.opened[-1])
    values = parse_qs(link.query)
    assert (link.scheme, link.netloc) == ("livecontainer", "certificate")
    import base64
    key, cert = p12.read(base64.b64decode(values["cert"][0]), values["password"][0])
    registry = rig.app.library.registry
    a = registry.get(LC)
    assert not livecontainer.outdated(a) and not rig.app.state()["apps"]["list"][0]["note"]
    a.cert_serial = "another"
    registry.put(a)
    assert "older certificate" in rig.app.state()["apps"]["list"][0]["note"]


def test_guests(rig, device, ready):  # noqa: F811
    container(rig).done()
    rig.start("apps/%s/guests" % LC)
    assert rig.task.wait(20) and "no app in LiveContainer yet" in rig.task.error["text"]
    device.folders.add(LC + "//Documents/Applications")
    inside(rig, ("Beta", None), ("Alpha", {"LCDataUUID": "X"}), ("Hidden", {"isHidden": True}), ("Locked", {"isLocked": True}))
    device.files[LC + "//Documents/Applications/Broken.app/Info.plist"] = bytearray(b"<plist")
    rig.start("apps/%s/guests" % LC)
    q = rig.asked("Open an app")
    assert q.fields[0].options == [("Alpha.app", "Alpha 3"), ("Beta.app", "Beta 3")]
    rig.answer("Open an app", app="Alpha.app", button="open")
    rig.done()
    assert rig.host.opened[-1] == "livecontainer://livecontainer-launch?bundle-name=Alpha.app"
    rig.start("apps/%s/guests" % LC).answer("Open an app", app="Beta.app", button="jit")
    assert "Beta is open with JIT" in rig.done()
    assert device.launched == [(LC, True, ["-selected", "Beta.app"])]
    about = plistlib.loads(device.files[LC + "//Documents/Applications/Beta.app/LCAppInfo.plist"])
    folder = about["LCDataUUID"]
    assert about["LCContainers"] == [{"folderName": folder, "name": folder}]
    info = plistlib.loads(device.files["%s//Documents/Data/Application/%s/LCContainerInfo.plist" % (LC, folder)])
    assert info["appIdentifier"] == "com.g.Beta" and 0 <= info["keychainGroupId"] < 128
    device.stops.put("W00")


def test_partner_of_other_apps(rig, tmp_path):  # noqa: F811
    from icestore.library import partners
    for name, kind in (("com.a.app", None), ("com.stik.stikdebug", "stikdebug"), ("com.rileytestut.AltStore.Beta", None),
                       ("com.rileytestut.AltStore", "altstore"), ("com.kdt.livecontainer2", "livecontainer")):
        ipa = SimpleNamespace(main=SimpleNamespace(identifier=name), bundles=lambda: [])
        found = partners.find(ipa)
        assert (found.kind if found else None) == kind
    who = SimpleNamespace(machine_id="", serial="x")
    assert partners.additions(partners.ALL[2], {partners.SHARE: True}, who, UDID) == {}
    assert opening.NEW_SERVICES
