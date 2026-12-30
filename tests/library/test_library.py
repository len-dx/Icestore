"""Installing, refreshing and deleting, from the page's request to the simulated device."""

import datetime
import json
import shutil
import time

import pytest

from icestore.anisette import coreadi
from icestore.app import App
from icestore.core import log
from icestore.core.net import NetError
from icestore.core.store import Store
from icestore.core.tasks import Button, Question
from icestore.device import mdns, route
from icestore.device.session import Session
from icestore.library import install, refresh
from icestore.library.connection import Connection
from icestore.library.registry import Installed, Registry
from icestore.library.shelf import Shelf
from icestore.sign.profile import read as read_profile
from icestore.web.api import Request
from tests.mock.apple import TEAM, FakeProvider, MockApple
from tests.mock.device import UDID, MockDevice
from tests.mock.settings import until
from tests.sign import build
from tests.test_account import Rig as AccountRig
from tests.test_thisdevice import Host

WIFI = "en0: flags=8863<UP,BROADCAST>\n\tinet 192.168.1.5 netmask 0xffffff00\n"
MOBILE = "pdp_ip0: flags=8011<UP>\n\tinet 100.1.2.3 netmask 0xffffffff\n"
VPN = "utun3: flags=8051<UP>\n\tinet 10.7.0.0 netmask 0xffffffff\n"
NEW = "com.a.app." + TEAM


class Rig(AccountRig):
    """Signed in, paired, on Wi-Fi with the VPN on."""

    def __init__(self, folder, device):
        super().__init__(folder, MockApple())
        self.folder, self.device = folder, device
        self.host = Host(folder)
        self.host.net = WIFI + VPN
        self.host.interfaces = lambda: self.host.net
        self.open()
        self.sign_in()
        assert self.task.state == "done", self.task.error
        self.app.device._keep(device.record)

    def open(self):
        """A new run of Icestore."""
        self.app = App(self.host, Store(self.folder), self.apple)
        self.app.anisette = FakeProvider()
        self.app._library = True
        return self.app

    def ipa(self, **more):
        files = build.app_files()
        if more:
            name = more.pop("name", "Test App")
            files[build.APP + "Info.plist"] = build.info("com.a.app", "Test", CFBundleDisplayName=name, **more)
        return build.write_ipa(self.folder / "app.ipa", files)

    def upload(self, path):
        file = self.folder / "upload"
        shutil.copy(path, file)
        self.start("ipas", body_file=file, query={"name": path.name})
        return self

    def install(self, path=None, **values):
        self.upload(path or self.ipa())
        self.answer("Install", **{"icon": "", "extensions": "keep", **values})
        return self

    def done(self):
        assert self.task.wait(60), (self.task.state, self.task.stage, self.task.question)
        assert self.task.state == "done", self.task.error
        return self.task.result["text"]

    @property
    def signed(self):
        folder = self.folder / "signed"
        return list(folder.iterdir()) if folder.is_dir() else []


@pytest.fixture
def device(monkeypatch):
    d = MockDevice()
    monkeypatch.setattr(route, "LOOPBACK", "127.0.0.1")
    monkeypatch.setattr(Session.open.__func__, "__defaults__", ("127.0.0.1",))
    monkeypatch.setattr(route, "USUAL", d.port)
    yield d
    d.close()


@pytest.fixture
def rig(tmp_path, monkeypatch, device):
    monkeypatch.setattr(mdns, "PORT", 9)
    monkeypatch.setattr(coreadi, "ensure", lambda folder, fetch: folder)
    r = Rig(tmp_path, device)
    yield r
    for t in r.app.tasks.active():
        t.cancel()
    log._file = None


def example(identifier="com.x", name="X", **more):
    return Installed(identifier, identifier, name, "1", "1", "a", "T", "S", 5.0, **more)


# the registry and the shelf


def test_registry_round_trip_keeps_what_it_does_not_know(tmp_path):
    store = Store(tmp_path)
    app = example(options={"icon": {"120": "b" * 64}}, ipa="a" * 64, more={"future": 1})
    Registry(store).put(app)
    assert Registry(store).all() == [app] and json.loads(store.read("apps.json"))["apps"][0]["future"] == 1


def test_registry_sees_what_another_icestore_wrote(tmp_path):
    one, two = Registry(Store(tmp_path)), Registry(Store(tmp_path))
    one.put(example("com.x"))
    two.put(example("com.y"))
    assert [a.identifier for a in one.all()] == ["com.x", "com.y"]


def test_damaged_registry_is_kept_aside_and_told(tmp_path):
    (tmp_path / "apps.json").write_text("{")
    r = Registry(Store(tmp_path))
    assert r.damaged and r.all() == [] and (tmp_path / "apps.json.damaged").exists()
    Store(tmp_path).write_json("apps.json", {"apps": [{"identifier": 5}, "x"]})
    r = Registry(Store(tmp_path))
    assert r.damaged and r.all() == []


def test_shelf_holds_one_of_each_and_cleans(tmp_path):
    shelf = Shelf(Store(tmp_path))
    for name in ("a.ipa", "b.ipa"):
        (tmp_path / name).write_bytes(b"same")
    one = shelf.add(tmp_path / "a.ipa", "../a:b.ipa")
    assert shelf.add(tmp_path / "b.ipa", "b.ipa") == one and shelf.size() == 4
    assert shelf.path(one).name == "a_b.ipa" and not (tmp_path / "b.ipa").exists()
    assert shelf.path("../x") is None and shelf.path("") is None
    shelf.clean({one})
    assert shelf.path(one)
    shelf.clean(set())
    assert shelf.path(one) is None and shelf.size() == 0


# installing


def test_panel_grants_and_safe_mode(rig):
    rig.start("panels", data=b'{"name":"Today","permissions":["expiry","space"]}').answer("Allow panel", expiry="1").done()
    assert rig.app.library.state()["panels"] == [{"name": "Today", "values": {"expiry": 0}}]
    rig.app.set("preferences", {"safe": "1"})
    assert not rig.app.library.state()["panels"]
    rig.start("panels", data=b'{"name":"No","permissions":["accounts"]}')
    assert rig.task.wait(5) and rig.task.state == "failed"


def test_retain_through_manual_removal_and_reactivate(rig):
    rig.install(name="Kept").done()
    route = "apps/" + NEW + "/retain"
    rig.start(route).answer("Keep a reinstall copy").done()
    assert "still installed" in rig.start(route).done()
    rig.device.apps.clear()
    assert "Inactive" in rig.start(route).done()
    assert rig.open().library.state()["inactive"][0]["id"] == NEW
    rig.start("retained/" + NEW + "/activate")
    assert next(f.value for f in rig.asked("Install").fields if f.name == "name") == "Kept"
    rig.answer("Install", extensions="keep", identifier=NEW, name="Kept").done()
    assert NEW in rig.device.apps and not rig.app.library.state()["inactive"]


def test_manual_install_rejects_wrong_device(rig):
    from icestore.apple.identity import export_p12
    rig.upload(rig.ipa()).answer("Install", button="manual", extensions="keep")
    question = rig.asked("Sign with P12")
    route, params = rig.app.api.find("POST", "credentials/" + question.id)
    for data in (export_p12(build.make_identity(), "temporary"), build.make_profile(devices=["different"])):
        route.call(Request(params, data=data))
    rig.answer("Sign with P12", button="install", p12="0", profiles="1", password="temporary")
    assert rig.task.state == "failed" and "matching valid profile" in rig.task.error["text"]
    assert not rig.device.apps and not rig.app.library._credentials


def test_documents_roundtrip_never_overwrites(rig, tmp_path):
    rig.install().done()
    root = NEW + "//Documents"
    rig.device.folders.add(root + "/Folder")
    rig.device.files[root + "/Folder/data"] = b"before"
    rig.start("apps/" + NEW + "/backup").answer("Back up documents", password="example-pass").done()
    data = next(v for k, v in rig.host.saved.items() if k.endswith(".icedocs"))
    assert b"before" not in data
    upload = tmp_path / "import.icedocs"
    upload.write_bytes(data)
    rig.device.files[root + "/Folder/data"] = b"after"
    rig.start("apps/" + NEW + "/restore", body_file=upload).answer("Restore documents", password="example-pass").done()
    assert rig.device.files[root + "/Folder/data"] == b"after"
    assert rig.device.files[root + "/Restored-" + rig.task.id + "/Folder/data"] == b"before"


def test_preferences_dashboard_and_history(rig):
    rig.start("preferences").answer("Appearance", theme="oled", accent="mint", days="5", checks="day").done()
    assert rig.open().library.preferences()["theme"] == "oled"
    rig.install().done()
    rig.start("developer")
    assert rig.task.wait(5) and rig.task.state == "done"
    dashboard = rig.task.result
    assert NEW in [item["id"] for item in dashboard["ids"]]
    assert dashboard["apps"][0]["renewal"] == "IPA available"
    assert dashboard["devices"] >= 1 and dashboard["registered"]
    assert any(NEW in ids for ids in rig.app.settings["known_ids"].values())
    assert rig.app.library.due() == []
    rig.start("refresh").done()
    assert rig.app.state()["apps"]["history"][0]["done"] == 1


def test_preset_preview_and_delete(rig):
    rig.install(button="preview", save_as="Reader", UIRequiresFullScreen="off", file_sharing="1")
    rig.answer("Install", button="preview", extensions="keep", preset="Reader")
    values = {f.name: f.value for f in rig.asked("Install").fields}
    assert values["UIRequiresFullScreen"] == "off" and values["file_sharing"] == "1"
    rig.answer("Install", button="preview", extensions="keep", forget_preset="Reader")
    rig.answer("Install", extensions="keep", button="cancel")
    assert rig.app.settings["presets"] == {} and not rig.device.apps


def test_jit_preferences_and_registration_reset(rig):
    rig.install().done()
    rig.start("apps/" + NEW + "/jit-options").answer("JIT for", mode="detach").done()
    assert rig.open().library.registry.get(NEW).more["jit_mode"] == "detach"
    rig.start("anisette/reset").answer("Reset Anisette", button="reset").done()
    assert rig.app.device.record and not rig.app.state()["anisette"]["registered"]


def test_refresh_failure_can_be_retried(rig):
    rig.install().done()
    record = rig.app.device.record
    rig.app.device.record = None
    rig.start("refresh")
    assert rig.task.wait(5) and rig.task.state == "failed"
    assert rig.app.settings["retry"] == [NEW]
    rig.app.device.record = record
    rig.start("refresh/retry").done()
    assert rig.app.settings["retry"] == []
    assert [r["failed"] for r in rig.app.settings["history"]] == [0, 1]


def test_source_check_interval(rig):
    seen = []
    rig.app.shop.catalog.start_refresh = seen.append
    for prefs in ({}, {"checks": "day"}, {"checks": "off"}, {"safe": "1"}):
        rig.app.set("preferences", prefs)
        rig.app.shop._refresh_sources(Request({}, json={}))
    rig.app.shop._refresh_sources(Request({}, json={"now": True}))
    assert seen == [3600, 86400, 0]


@pytest.mark.parametrize("manual", [False, True])
def test_export_without_installing(rig, tmp_path, manual):
    from icestore.apple.identity import export_p12
    from icestore.sign.ipa import Ipa, peek
    out = tmp_path / "saved.ipa"
    rig.host.save = lambda name, path: shutil.copyfile(path, out).name
    rig.upload(rig.ipa()).answer("Install", button="manual" if manual else "export", extensions="keep",
                                 version="3.1", build="107", minimum="16.1", skip0="1", background="audio,fetch",
                                 UIRequiresFullScreen="on", documents="off", file_sharing="1")
    if manual:
        question = rig.asked("Sign with P12")
        route, params = rig.app.api.find("POST", "credentials/" + question.id)
        for data in (export_p12(build.make_identity(), "example"), build.make_profile()):
            route.call(Request(params, data=data))
        rig.answer("Sign with P12", button="export", p12="0", profiles="1", password="example")
    assert "Signed IPA saved" in rig.done()
    assert not rig.device.apps and not rig.app.library.registry.all() and not rig.signed
    assert not rig.app.library._credentials
    summary = peek(out)
    with Ipa(out) as ipa:
        assert ipa.main.info["UIRequiresFullScreen"] is True
        assert ipa.main.info["UIBackgroundModes"] == ["audio", "fetch"]
        assert ipa.main.info["UIFileSharingEnabled"] is True
        assert ipa.main.info["LSSupportsOpeningDocumentsInPlace"] is False
    assert (summary.version, summary.build, summary.min_os, summary.extensions) == ("3.1", "107", "16.1", [])


def test_install_end_to_end(rig, tmp_path):
    q = rig.upload(rig.ipa()).asked("Install Test App")
    assert "camera" in q.text and "Apple Watch" in q.text and "com.a.app" in q.text
    assert {f.name: f.value for f in q.fields if not f.more} == {
        "extensions": "keep", "increased_memory": "", "file_sharing": ""}
    text = rig.answer("Install", icon="", extensions="keep").done()
    assert "Test App is installed" in text and "Trust" in text
    app = rig.app.library.registry.get(NEW)
    assert rig.device.apps[NEW]["CFBundleDisplayName"] == "Test App"
    assert (app.original, app.version, app.build, app.team_id) == ("com.a.app", "1.2", "34", TEAM)
    assert 6.9 * 86400 < app.expires - time.time() <= 7 * 86400 and app.groups == ["group.com.a." + TEAM]
    assert rig.apple.udids == [UDID] and rig.signed == [] and not list((tmp_path / "tasks").glob("*"))
    shown = rig.app.state()["apps"]["list"]
    assert shown[0]["id"] == NEW and shown[0]["file"]
    assert "Trust" in rig.install().done()  # the only app of this developer
    assert len(rig.app.library.registry.all()) == 1 and len(rig.apple.named("submitDevelopmentCSR")) == 1


def test_memory_request_without_profile_grant(rig, monkeypatch):
    monkeypatch.setattr(install.Portal, "add_memory_limit", lambda *args: None)
    assert "did not grant" in rig.install(increased_memory="1").done()
    rig.app.set("install_defaults", {"extensions": "drop", "increased_memory": False})
    rig.start("apps/%s/change" % NEW)
    fields = {f.name: f.value for f in rig.asked("Install").fields}
    assert fields["increased_memory"] == "1" and fields["extensions"] == "keep"


def test_options_are_used_and_remembered(rig, tmp_path):
    (tmp_path / "x.dylib").write_bytes(build.macho(6))
    file = tmp_path / "up"
    shutil.copy(tmp_path / "x.dylib", file)
    handler, params = rig.app.api.find("POST", "files")
    ident = handler.call(Request(params, {"name": "x.dylib"}, body_file=file))["id"]
    rig.upload(rig.ipa()).answer("Install", identifier="nope", name="Mine", icon="", extensions="drop", libraries=ident)
    q = rig.asked("Install")
    assert "at least two parts" in q.text and next(f for f in q.fields if f.name == "name").value == "Mine"
    rig.answer("Install", identifier="com.mine.app", name="Mine", icon="", extensions="drop", libraries=ident,
               file_sharing="1")
    rig.done()
    app = rig.app.library.registry.get("com.mine.app")
    assert app.name == "Mine" and len(app.needs) == 1 and app.options["file_sharing"]
    rig.start("apps/com.mine.app/change")
    fields = {f.name: f for f in rig.asked("Install").fields}
    assert fields["name"].value == "Mine" and fields["extensions"].value == "drop" and fields["file_sharing"].value == "1"
    assert fields["libraries"].options == [(ident, "x.dylib")]


def test_all_of_apple_comes_before_the_device_on_mobile_data(rig, monkeypatch):
    rig.host.net = MOBILE + VPN
    rig.install()
    q = rig.asked("Turn on Airplane Mode")
    assert "Keep the loopback VPN on" in q.text and rig.apple.named("downloadTeamProvisioningProfile") and rig.signed
    assert rig.device.log == []
    count = len(rig.apple.requests)
    rig.host.net = VPN  # noticed without a tap
    rig.done()
    assert len(rig.apple.requests) == count and NEW in rig.device.apps


class Killed(BaseException):
    pass


def kill(rig, monkeypatch, name):
    """iOS ends Icestore there: nothing is cleaned up any more."""
    def stop(*a, **k):
        kept.append((rig.task.id, (rig.folder / "tasks" / (rig.task.id + ".json")).read_bytes(),
                     {p: p.read_bytes() for d in ("signed/*", "shelf/**/*", install.OWN) for p in rig.folder.glob(d)
                      if p.is_file()}))
        raise Killed
    kept = []
    with monkeypatch.context() as m:
        m.setattr(install.apps, name, stop)
        m.setattr("threading.excepthook", lambda args: None)
        rig.install()
        assert rig.task.wait(60)
    ident, task, files = kept[0]
    (rig.folder / "tasks" / (ident + ".json")).write_bytes(task)
    for path, data in files.items():
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    rig.open()
    return ident


def test_goes_on_after_signing_without_signing_again(rig, monkeypatch):
    ident = kill(rig, monkeypatch, "upload")
    left = rig.app.api._state(None)["interrupted"]
    assert left[0]["name"] == "Test App" and rig.signed
    count = len(rig.apple.requests)
    rig.start("interrupted/%s/resume" % ident).done()
    assert NEW in rig.device.apps and len(rig.apple.requests) == count
    assert rig.app.tasks.interrupted() == [] and rig.signed == []


def test_signs_again_when_the_signed_file_changed(rig, monkeypatch):
    ident = kill(rig, monkeypatch, "upload")
    rig.signed[0].write_bytes(b"cut")
    count = len(rig.apple.requests)
    rig.start("interrupted/%s/resume" % ident).done()
    assert NEW in rig.device.apps and len(rig.apple.requests) > count


def test_stopped_while_ios_installed_is_looked_up_not_sent_again(rig, monkeypatch):
    ident = kill(rig, monkeypatch, "install")
    rig.device.add_app(NEW, "1.2", "34", "Test App")
    rig.start("interrupted/%s/resume" % ident).done()
    assert "Install" not in rig.device.log and rig.app.library.registry.get(NEW)


def test_forgotten_install_leaves_nothing(rig, monkeypatch):
    ident = kill(rig, monkeypatch, "upload")
    rig.app.tasks.forget(ident)
    rig.open()
    assert rig.signed == [] and rig.app.library.shelf.size() == 0


def test_unknown_result_is_checked(rig, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s, real=time.sleep: real(min(s, 0.1)))

    def silent(path):
        rig.device.accept(path)
        rig.device.stacks[-1].stop()
        rig.device.drop()
        return []
    rig.device.on_install = silent
    monkeypatch.setattr(install.apps, "WAIT", 3)
    rig.install().done()
    assert rig.device.log.count("Install") == 1


def test_app_of_another_tool_is_only_replaced_after_asking(rig):
    rig.device.add_app(NEW, "0.9")
    rig.install()
    assert "its data stays" in rig.asked("Replace Test App").text
    rig.answer("Replace", button="cancel")
    assert rig.task.state == "cancelled" and "Install" not in rig.device.log and rig.signed == []
    assert rig.app.library.shelf.size() == 0


def test_three_app_limit(rig):
    rig.device.on_install = lambda path: [{"Error": "ApplicationVerificationFailed", "ErrorDescription":
                                           "This device has reached the maximum number of installed apps"}]
    rig.install()
    assert rig.task.wait(30) and "3 sideloaded apps" in rig.task.error["text"] and rig.signed == []


def test_refused_extension_can_be_left_out(rig):
    answers = [[{"Error": "ApplicationVerificationFailed", "ErrorDescription": "no"}]]
    rig.device.on_install = lambda path: answers.pop() if answers else rig.device.accept(path)
    rig.install().answer("Try without")
    rig.done()
    assert rig.app.library.registry.get(NEW).options["extensions"] == "drop"


def test_no_space_is_told_before_apple_is_asked(rig, monkeypatch):
    rig.upload(rig.ipa())
    rig.asked("Install")
    count = len(rig.apple.requests)
    monkeypatch.setattr(Store, "free_bytes", lambda self: 1000)
    rig.answer("Install", icon="", extensions="keep")
    assert rig.task.wait(10) and "Not enough free space" in rig.task.error["text"]
    assert len(rig.apple.requests) == count


def test_not_an_app(rig, tmp_path):
    (tmp_path / "x.ipa").write_bytes(b"hello")
    rig.upload(tmp_path / "x.ipa")
    assert rig.task.wait(5) and rig.task.state == "failed" and rig.app.library.shelf.size() == 0


def test_link(rig, monkeypatch):
    asked = []

    def download(url, target, progress, cancelled, sha256):
        asked.append(url)
        target.write_bytes(rig.ipa().read_bytes())
    rig.apple.download = download
    rig.start("ipas/link", json={"url": " https://example.com/A.ipa?x=1 "}).answer("Install", icon="", extensions="keep")
    rig.done()
    assert asked == ["https://example.com/A.ipa?x=1"]


# refreshing


def test_refresh_uses_only_profiles_while_the_certificate_is_valid(rig):
    rig.install().done()
    old = rig.app.library.registry.get(NEW)
    other, before = build.make_profile("com.other"), rig.apple.make_profile(next(iter(rig.apple.apps.values())))
    other_id, before_id = (read_profile(p).uuid for p in (other, before))
    rig.device.profiles = {other_id: other, before_id: before}
    rig.device.log.clear()
    rig.apple.now = rig.apple.now + datetime.timedelta(minutes=5)
    assert rig.start("refresh").done() == "1 app refreshed, valid for 7 days."
    assert "Install" not in rig.device.log and rig.signed == []
    new = rig.app.library.registry.get(NEW)
    uuid = new.profiles[NEW]["uuid"]
    assert new.expires > old.expires and set(rig.device.profiles) == {other_id, uuid}
    assert rig.device.log.index("profile Install") < rig.device.log.index("profile Remove")


def test_refresh_signs_again_when_expired_or_the_certificate_changed(rig):
    rig.install().done()
    registry = rig.app.library.registry
    app = registry.get(NEW)
    app.expires = time.time() - 5
    registry.put(app)
    rig.start("refresh").done()
    assert rig.device.log.count("Install") == 2 and registry.get(NEW).expires > time.time()
    rig.app.store.remove("keys/%s.der" % TEAM)
    rig.start("refresh").answer("Replace a certificate", button="replace", serial=next(iter(rig.apple.certs)))
    rig.done()
    assert rig.device.log.count("Install") == 3 and registry.get(NEW).cert_serial in rig.apple.certs


def test_missing_file_is_skipped_with_the_reason(rig):
    rig.install().done()
    registry = rig.app.library.registry
    app = registry.get(NEW)
    app.expires = 1
    registry.put(app)
    rig.app.library.shelf.drop(app.ipa)
    text = rig.start("refresh").done()
    assert text.startswith("No app was refreshed. Not refreshed: Test App (Icestore does not have its file")


def test_one_failure_and_a_deleted_app_do_not_stop_the_rest(rig):
    rig.install().done()
    rig.install(identifier="com.b.app", name="Second").done()
    rig.install(identifier="com.c.app", name="Third").done()
    del rig.device.apps["com.b.app"]
    rig.apple.portal_errors["downloadTeamProvisioningProfile"] = [None, NetError("offline", "x"), NetError("offline", "x"),
                                                                  NetError("offline", "x")]
    text = rig.start("refresh").done()
    assert text == "1 app refreshed, valid for 7 days. Not refreshed: Test App (the connection failed). " \
                   "Not on this device any more: Second."
    assert rig.app.library.registry.get("com.b.app") is None and len(rig.app.library.registry.all()) == 2


def test_airplane_mode_is_asked_for_once(rig):
    rig.install().done()
    rig.install(identifier="com.b.app", name="Second").done()
    rig.host.net = MOBILE + VPN
    rig.start("refresh").asked("Turn on Airplane Mode")
    rig.host.net = VPN
    assert rig.done().startswith("2 apps refreshed")
    rig.start("refresh")  # still in Airplane Mode
    assert "says when" in rig.asked("Turn off Airplane Mode").text
    rig.host.net = WIFI + VPN
    assert rig.done().startswith("2 apps refreshed")


def test_app_replaced_by_another_tool_is_left_alone(rig):
    rig.install().done()
    rig.device.add_app(NEW, "9.0")
    assert "another tool" in rig.start("refresh").done()


def test_covers():
    new = {"a": ["x", "y"], "b": True, "c": 1}
    assert refresh._covers(new, {"a": ["x"], "b": True}) and not refresh._covers(new, {"a": ["z"]})
    assert not refresh._covers(new, {"d": 1}) and not refresh._covers(new, None)


def test_delete_names_the_loss(rig):
    rig.install().done()
    rig.start("apps/%s/remove" % NEW)
    assert "all its data" in rig.asked("Delete Test App").text
    rig.answer("Delete")
    rig.done()
    assert rig.device.apps == {} and rig.app.state()["apps"]["list"] == [] and rig.app.library.shelf.size() == 0


def test_cleaning_asks_before_files_of_installed_apps(rig):
    rig.install().done()
    size = rig.app.library.shelf.size()
    rig.start("storage/clean").answer("Also remove", button="no")
    assert "nothing to remove" in rig.done() and rig.app.library.shelf.size() == size
    rig.start("storage/clean").answer("Also remove", button="yes")
    rig.done()
    assert not rig.app.state()["apps"]["list"][0]["file"]


# the connection


@pytest.mark.parametrize("net, vpn, for_apple, for_device", [
    (WIFI + VPN, True, None, None), (WIFI, False, None, "Turn on the loopback VPN"),
    (MOBILE + VPN, True, None, "Turn on Airplane Mode"), (VPN, True, "Turn off Airplane Mode", None),
    ("lo0: flags=1<UP>\n", False, "Connect to the internet", "Turn on the loopback VPN"),
    (WIFI + VPN, False, None, "Turn on the loopback VPN")])
def test_who_has_to_do_what(rig, monkeypatch, net, vpn, for_apple, for_device):
    monkeypatch.setattr(route, "_comes_back", lambda wait: vpn)
    monkeypatch.setattr(route.check, "__defaults__", (0,))
    rig.host.net = net

    def ask(work):
        rig.task = rig.app.tasks.start("x", {}, lambda t: work(Connection(rig.app, t)))
        until(lambda: rig.task.ended or rig.task.question)
        title = rig.task.question.title if rig.task.question else None
        rig.task.cancel()
        assert rig.task.wait(10) and rig.task.state == ("cancelled" if title else "done"), rig.task.error
        return title
    assert ask(lambda c: c.for_apple()) == for_apple and ask(lambda c: c.for_device() and None) == for_device


def test_dead_session_is_opened_again_and_forgotten_pairing_offers_to_pair(rig):
    seen = []

    def work(t):
        with Connection(rig.app, t) as c:
            one = c.for_device()
            assert c.for_device() is one
            rig.device.drop()
            until(lambda: not one.alive())
            seen.append(c.for_device() is not one)
            c.release()
            rig.device.known.clear()
            c.for_device()
    rig.task = rig.app.tasks.start("x", {}, work)
    assert "does not know Icestore" in rig.asked("Pair again").text and seen == [True]
    rig.answer("Pair again", button="cancel")
    assert rig.task.state == "cancelled"


def test_command_does_not_wait_for_an_answer(rig):
    app = App(rig.host, rig.app.store, rig.apple, page=False)
    t = app.tasks.start("x", {}, lambda t: t.ask(Question("Turn it on", buttons=[Button("a", "A")])))
    assert t.wait(5) and t.error["text"] == "Icestore needs you: Turn it on. Open Icestore for that."
