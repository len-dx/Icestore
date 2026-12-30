"""The store and updates, from the page's request to the simulated device."""

import hashlib
import threading
from email.message import Message

import pytest

from icestore import __main__ as command
from icestore.core.net import NetError, Response
from icestore.library.catalog import source_id
from icestore.web.api import Missing, Request
from tests.library.test_library import MOBILE, NEW, VPN, device, rig  # noqa: F401
from tests.library.test_sources import PNG, URL, app, src, version
from tests.mock.settings import until
from tests.sign import build

SID = source_id(URL)


class Web:
    """Files on the internet, next to the simulated Apple."""

    def __init__(self, rig, folder):  # noqa: F811
        self.rig, self.folder, self.files, self.loaded = rig, folder, {}, []
        real = rig.apple.request

        def request(method, url, *more, **named):
            if "example.com" not in url:
                return real(method, url, *more, **named)
            if url not in self.files:
                raise NetError("offline", "no connection")
            return Response(200, Message(), self.files[url])
        rig.apple.request, rig.apple.download = request, self.download

    def download(self, url, target, progress, cancelled, sha256=None, size=None):
        self.loaded.append(url)
        if sha256 and hashlib.sha256(self.files[url]).hexdigest() != sha256:
            raise NetError("mismatch", "another file")
        target.write_bytes(self.files[url])

    def app(self, number, identifier="com.a.app", **more):
        """Puts a version on the internet and returns its entry for a source."""
        files = build.app_files()
        files[build.APP + "Info.plist"] = build.info(identifier, "Test", CFBundleDisplayName="Test App",
                                                     CFBundleShortVersionString=number)
        data = build.write_ipa(self.folder / "web.ipa", files).read_bytes()
        name = "%s-%s" % (identifier, number)
        self.files["https://example.com/%s.ipa" % name] = data
        return version(number, downloadURL="https://example.com/%s.ipa" % name, size=len(data), **more)

    def source(self, *apps, url=URL, **more):
        self.files[url] = src(*apps, **more)
        catalog = self.rig.app.shop.catalog
        if source_id(url) in [s.id for s in catalog.sources()]:
            catalog.refresh()
        else:
            catalog.add(*catalog.preview(url))


@pytest.fixture
def web(rig, tmp_path):  # noqa: F811
    return Web(rig, tmp_path)


def get(rig, path, **query):  # noqa: F811
    handler, params = rig.app.api.find("GET", path)
    return handler.call(Request(params, query))


def test_source_is_shown_before_it_is_added(rig, web):  # noqa: F811
    web.files[URL] = src(app(), name="My Source")
    rig.start("sources", json={"text": URL + " https://example.com/none.json"})
    q = rig.asked("Add My Source?")
    assert "1 app\n" + URL in q.text and "none.json: no connection" in q.text and get(rig, "store")["total"] == 0
    rig.answer("Add")
    assert "My Source added" in rig.done() and get(rig, "store")["total"] == 1
    assert "already" in rig.start("sources", json={"text": URL}).done()
    rig.start("sources", json={"text": "https://example.com/none.json"})
    assert rig.task.wait(5) and "no connection" in rig.task.error["text"]


def test_collections_channels_and_ignore(rig, web):  # noqa: F811
    web.source(app("com.a.app", versions=[version("4-nightly"), version("3-beta"), version("2")]))
    rig.install().done()
    route, _ = rig.app.api.find("POST", "store/preferences")
    def set_pref(key, value):
        route.call(Request(json={"source": SID, "id": "com.a.app", "key": key, "value": value}))
    assert not get(rig, "store", view="favorite")["total"]
    set_pref("favorite", True)
    assert get(rig, "store", view="favorite")["total"] == 1
    for channel, expected in [("stable", "2"), ("beta", "3-beta"), ("nightly", "4-nightly")]:
        set_pref("channel", channel)
        assert rig.app.shop.updates()[0].version.version == expected
    set_pref("ignore", "4-nightly")
    assert not rig.app.shop.updates()


def test_lists_and_app_page(rig, web):  # noqa: F811
    web.source(*(app("com.x%d" % i, "App %03d" % i) for i in range(100)),
               app("com.a.app", "Mine", versions=[version("3.0", minOSVersion="99"), version("2.0")], iconURL="i.png",
                   developerName="Dev"), news=[{"title": "N", "appID": "com.a.app"}])
    first = get(rig, "store")
    assert first["total"] == 101 and len(first["list"]) == 40 and first["list"][0]["name"] == "App 000"
    assert [a["id"] for a in get(rig, "store", view="featured")["list"]] == ["com.a.app"]
    assert get(rig, "store", **{"from": "80"})["list"][-1]["name"] == "Mine"
    page = get(rig, "store/app", source=SID, id="com.a.app")
    assert page["best"] == 1 and page["version"] == "2.0" and [v["fits"] for v in page["versions"]] == [False, True]
    assert page["developer"] == "Dev" and page["installed"] == "" and get(rig, "store/news")[0]["known"]
    with pytest.raises(Missing):
        get(rig, "store/app", source=SID, id="nope")
    web.files["https://example.com/a/i.png"] = PNG
    assert get(rig, "store/picture", url=page["icon"]).type == "image/png"
    with pytest.raises(Missing):
        get(rig, "store/picture", url="https://example.com/a/other.png")


def test_install_an_older_version_then_update(rig, web):  # noqa: F811
    old, new = web.app("1.0"), web.app("2.0")
    web.source(app("com.a.app", versions=[new, old]))
    rig.start("store/install", json={"source": SID, "id": "com.a.app", "version": 1})
    rig.answer("Install", icon="", extensions="keep", name="Mine", file_sharing="1").done()
    a = rig.app.library.registry.get(NEW)
    assert (a.version, a.source, a.name) == ("1.0", URL, "Mine") and a.released > 0
    assert rig.app.state()["store"]["updates"] == [{"id": NEW, "version": "2.0", "source": "Src"}]
    old_file = a.ipa
    text = rig.start("update", json={"ids": [NEW]}).done()  # asks nothing
    a = rig.app.library.registry.get(NEW)
    assert text == "1 app updated, valid for 7 days." and (a.version, a.name) == ("2.0", "Mine")
    assert a.options["file_sharing"] and rig.device.apps[NEW]["CFBundleShortVersionString"] == "2.0"
    assert rig.app.library.shelf.path(old_file) is None and rig.app.library.shelf.path(a.ipa)
    assert rig.app.state()["store"]["updates"] == [] and rig.signed == []
    rig.start("update")
    assert rig.task.wait(5) and "no update" in rig.task.error["text"]


def test_decline_added_permission(rig, web):  # noqa: F811
    rig.install().done()
    release = web.app("2.0")
    data = rig.ipa(CFBundleShortVersionString="2.0", NSMicrophoneUsageDescription="Record audio").read_bytes()
    web.files[release["downloadURL"]] = data
    release["size"] = len(data)
    web.source(app("com.a.app", versions=[release]))
    rig.start("update")
    assert "Record audio" in rig.asked("New permissions").text
    assert "not accepted" in rig.answer("New permissions", button="skip").done()
    assert rig.app.library.registry.get(NEW).version != "2.0"


def test_manual_update_asks_for_credentials(rig, web):  # noqa: F811
    rig.install().done()
    old = rig.app.library.registry.get(NEW)
    old.more["manual_signing"] = True
    rig.app.library.registry.put(old)
    web.source(app("com.a.app", versions=[web.app("2.0")]))
    rig.start("update", json={"ids": [NEW]}).answer("Install", identifier=NEW, extensions="keep")
    rig.answer("Sign with P12", button="cancel")
    assert rig.task.state == "cancelled"
    assert rig.app.library.registry.get(NEW).version == old.version


def test_wrong_checksum_is_refused(rig, web):  # noqa: F811
    web.source(app("com.a.app", versions=[web.app("1.0", sha256="0" * 64)]))
    rig.start("store/install", json={"source": SID, "id": "com.a.app", "version": 0})
    assert rig.task.wait(5) and "checksum" in rig.task.error["text"] and rig.app.library.shelf.size() == 0


def test_other_app_than_promised_asks(rig, web):  # noqa: F811
    web.source(app("com.promised", versions=[web.app("1.0")]))
    rig.start("store/install", json={"source": SID, "id": "com.promised", "version": 0})
    assert "com.promised, the file is com.a.app" in rig.asked("not what the source promised").text
    rig.answer("not what", button="cancel")
    assert rig.task.state == "cancelled" and rig.app.library.shelf.size() == 0


def test_two_updates_need_airplane_mode_once(rig, web):  # noqa: F811
    web.source(app("com.a.app", versions=[web.app("1.0")]), app("com.b.app", versions=[web.app("1.0", "com.b.app")]))
    for name in ("com.a.app", "com.b.app"):
        rig.start("store/install", json={"source": SID, "id": name, "version": 0})
        rig.answer("Install", icon="", extensions="keep").done()
    web.source(app("com.a.app", versions=[web.app("1.1")]), app("com.b.app", versions=[web.app("1.1", "com.b.app")]))
    rig.host.net = MOBILE + VPN
    rig.start("update").asked("Turn on Airplane Mode")
    assert len(rig.signed) == 2
    rig.host.net = VPN
    assert rig.done().startswith("2 apps updated")
    assert all(a.version == "1.1" and rig.app.library.shelf.path(a.ipa) for a in rig.app.library.registry.all())


def test_stopping_an_update_leaves_nothing(rig, web):  # noqa: F811
    web.source(app("com.a.app", versions=[web.app("1.0")]))
    rig.start("store/install", json={"source": SID, "id": "com.a.app", "version": 0})
    rig.answer("Install", icon="", extensions="keep").done()
    size = rig.app.library.shelf.size()
    web.source(app("com.a.app", versions=[web.app("1.1")]))
    rig.host.net = MOBILE + VPN
    rig.start("update").answer("Turn on Airplane Mode", button="cancel")
    assert rig.task.state == "cancelled" and rig.signed == [] and rig.app.library.shelf.size() == size
    assert rig.app.library.registry.get(NEW).version == "1.0"


def test_file_that_is_not_the_update_is_only_skipped(rig, web):  # noqa: F811
    web.source(app("com.a.app", versions=[web.app("1.0")]))
    rig.start("store/install", json={"source": SID, "id": "com.a.app", "version": 0})
    rig.answer("Install", icon="", extensions="keep").done()
    web.source(app("com.a.app", versions=[{**web.app("1.0"), "version": "1.5"}]))
    rig.start("update").answer("not what", button="cancel")
    assert rig.done() == "No app was updated. Not updated: Test App (its file was not the promised one)."


def test_opened_links_ask_first(rig, web):  # noqa: F811
    web.app("1.0")
    address = "https://example.com/com.a.app-1.0.ipa"
    rig.start("open", json={"url": "sidestore://install?url=" + address})
    assert address in rig.asked("Download an app?").text and web.loaded == []
    rig.answer("Download", button="no")
    assert rig.task.state == "cancelled" and web.loaded == []
    web.files[URL] = src(app())
    rig.start("open", json={"url": "altstore://source?url=" + URL}).asked("Add Src?")
    rig.task.cancel()
    rig.start("open", json={"url": address}).asked("Download an app?")


def test_open_command(rig, web, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr(command, "detect", lambda: rig.host)
    monkeypatch.setattr(command, "App", lambda host, store, page=True: rig.app)
    web.files[URL] = src(app())
    thread = threading.Thread(target=command.main, args=(["open", "altstore://source?url=" + URL],), daemon=True)
    thread.start()
    until(lambda: rig.host.shown and any(t.question for t in rig.app.tasks.recent()))
    shown = len(rig.host.shown)
    assert command.main(["open", "https://example.com/x.ipa"]) == 0 and len(rig.host.shown) == shown + 1
    until(lambda: any(t.question and "Download" in t.question.title for t in rig.app.tasks.recent()))
    assert command.main(["open", "http://example.com"]) == 1 and command.main(["open"]) == 2
    command.main(["stop"])
    thread.join(10)
    assert not thread.is_alive()
