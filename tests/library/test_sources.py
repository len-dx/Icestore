import json
import time
from email.message import Message
from types import SimpleNamespace

import pytest

from icestore.core.net import NetError, Response
from icestore.core.store import Store
from icestore.core.tasks import Cancelled
from icestore.library import catalog as catalog_module
from icestore.library import source, updates
from icestore.library.catalog import Catalog, links
from icestore.library.registry import Installed
from icestore.library.source import BadSource, parse
from icestore.sign.ipa import Summary

URL = "https://example.com/a/apps.json"
PNG = b"\x89PNG\r\n\x1a\n" + bytes(20)


def version(number="1.0", **more):
    return {"version": number, "date": "2026-05-01", "downloadURL": "https://example.com/%s.ipa" % number, "size": 5, **more}


def app(identifier="com.a", name="An App", versions=None, **more):
    return {"bundleIdentifier": identifier, "name": name, "versions": versions or [version()], **more}


def src(*apps, **more):
    return json.dumps({"name": "Src", "identifier": "src", "apps": list(apps), **more}).encode()


def test_current_and_old_format():
    s = parse(src(
        app(iconURL="icon.png", screenshots={"iphone": ["https://e.com/1.png", {"imageURL": "2.png"}]}, category="Games",
            appPermissions={"privacy": {"NSCameraUsageDescription": "Photos"}},
            versions=[version("2.0", sha256="A" * 64, date="2026-05-01T10:00:00Z"), version("1.0")]),
        {"bundleIdentifier": "com.old", "name": "Old", "version": "3", "versionDate": "2020-01-02", "size": 9.0,
         "downloadURL": "https://example.com/o.ipa", "permissions": [{"type": "photos", "usageDescription": "x"}],
         "screenshotURLs": ["s.png"]},
        news=[{"title": "Hi", "caption": "c", "date": "2026-01-01", "appID": "com.a"}, {"caption": "none"}, 5]), URL)
    a, old = s.apps
    assert a.icon == "https://example.com/a/icon.png" and a.category == "games" and a.permissions == [("camera", "Photos")]
    assert a.screenshots == ["https://e.com/1.png", "https://example.com/a/2.png"] and a.versions[0].sha256 == "a" * 64
    assert a.versions[0].date > a.versions[1].date > 0 and [v.version for v in a.versions] == ["2.0", "1.0"]
    assert old.versions[0].size == 9 and old.permissions == [("photos", "x")] and len(s.news) == 1 and s.skipped == 0


@pytest.mark.parametrize("bad", [
    5, {}, app(identifier=None), app(identifier="../x"), app(name=[]), app(versions=[{"version": "1"}]),
    app(versions=[version(downloadURL="http://example.com/a.ipa")]), app(versions=[version(downloadURL="javascript:x")]),
    app(versions=[version(downloadURL="https://u:p@example.com/a.ipa")]), app(versions=[version(downloadURL="https://[x/")])])
def test_broken_app_is_skipped_and_counted(bad):
    s = parse(src(bad, app()), URL)
    assert s.skipped == 1 and len(s.apps) == 1


def test_wrong_types_do_not_raise():
    for value in (5, None, [], {}, True, 1.5, "x", ["x"], [[]], {"a": 1}):
        keys = ("developerName", "subtitle", "localizedDescription", "iconURL", "screenshots", "screenshotURLs",
                "permissions", "appPermissions", "category", "beta")
        v = {k: value for k in ("buildVersion", "date", "localizedDescription", "size", "sha256", "minOSVersion")}
        parse(src(app(versions=[version(**v)], **{k: value for k in keys}), news=value, name=value, iconURL=value), URL)
        parse(src(app(appPermissions={"privacy": value}, screenshots={"iphone": value}, versions=value)), URL)
    assert source.when("99999-01-01") == source.when("x") == 0


def test_not_a_source(monkeypatch):
    for data, why in ((b" <!doctype html>", "web page"), (b"{", "cannot be read"), (b"[]", "no list"), (b"\xff", "read"),
                      (b"[" * 100000, "read")):
        with pytest.raises(BadSource, match=why):
            parse(data, URL)
    monkeypatch.setattr(source, "MAX_SIZE", 5)
    with pytest.raises(BadSource, match="too big"):
        parse(src(), URL)


def test_text_that_hides_something():
    a = parse(src(app(name="Good\u202eapp\0\nx", subtitle="y" * 9999)), URL).apps[0]
    assert a.name == "Goodapp x" and len(a.subtitle) == 300


class Net:
    def __init__(self):
        self.files, self.asked, self.tag = {}, [], None

    def request(self, method, url, headers=None, body=None, timeout=30, limit=0):
        self.asked.append((url, headers))
        data = self.files.get(url)
        if data is None:
            raise NetError("offline", "no connection")
        m = Message()
        if self.tag:
            m["ETag"] = self.tag
            if headers.get("If-None-Match") == self.tag:
                return Response(304, m, b"")
        return Response(200, m, data)


@pytest.fixture
def cat(tmp_path):
    c = Catalog(Store(tmp_path), Net())
    c.net = c._client

    def put(url, data):
        c.net.files[url] = data
        c.add(*c.preview(url))
        return catalog_module.source_id(url)
    c.put = put
    return c


def test_offline_keeps_the_old_copy(cat, tmp_path):
    ident = cat.put(URL, src(app()))
    checked = cat.sources()[0].checked
    cat.net.files.clear()
    cat.refresh()
    s = cat.sources()[0]
    assert "no connection" in s.error and s.checked == checked and len(cat.search()) == 1
    again = Catalog(Store(tmp_path), cat.net)
    assert again.app(ident, "com.a").name == "An App" and again.sources()[0].error
    cat.net.files[URL] = b"<html>"
    cat.refresh()
    assert "web page" in cat.sources()[0].error and len(cat.search()) == 1


def test_not_modified(cat):
    cat.net.tag = '"1"'
    cat.put(URL, src(app()))
    cat.refresh()
    assert cat.net.asked[-1][1]["If-None-Match"] == '"1"' and cat.sources()[0].error == "" and len(cat.search()) == 1
    cat.net.tag = '"2"'
    cat.net.files[URL] = src(app(), app("com.b"))
    cat.refresh()
    assert len(cat.search()) == 2


def test_refresh_in_the_background(cat):
    cat.put(URL, src(app()))
    cat.net.files[URL] = src(app(), app("com.b"))
    cat.start_refresh(3600)
    assert not cat.busy
    cat.start_refresh()
    end = time.monotonic() + 5
    while cat.busy and time.monotonic() < end:
        time.sleep(0.01)
    assert len(cat.search()) == 2


def test_search_ignores_case_and_accents(cat):
    cat.put(URL, src(app("com.a", "Caf\u00e9 Noir", category="tools"), app("com.b", "Black", subtitle="like a cafe"),
                     app("com.c", "X")))
    assert [x.app.identifier for x in cat.search("CAFE")] == ["com.a", "com.b"]
    assert cat.search("noir cafe")[0].app.name == "Caf\u00e9 Noir" and cat.search("zzz") == []
    assert len(cat.search(category="tools")) == 1 and cat.categories() == ["tools"]


def test_order_switching_off_and_removing(cat, tmp_path):
    one, two = cat.put(URL, src(app())), cat.put("https://b.example/", src(app(name="Two")))
    cat.put("https://B.example", src(app()))  # the same one
    assert [s.id for s in cat.sources()] == [one, two]
    cat.move(two, -5)
    assert cat.offers("com.a")[0].app.name == "Two"
    cat.enable(two, False)
    assert [o.source.id for o in cat.offers("com.a")] == [one]
    cat.remove(one)
    assert len(Catalog(Store(tmp_path), cat.net).sources()) == 1 and len(list((tmp_path / "sources").iterdir())) == 1


def test_damaged_list_does_not_raise(tmp_path):
    Store(tmp_path).write_json("sources.json", [5, {}, {"url": 5}, {"url": "http://x"}, {"id": "x", "url": URL, "checked": []},
                                                {"id": "../../x", "url": URL}])
    assert [(s.id, s.url) for s in Catalog(Store(tmp_path), Net()).sources()] == [(catalog_module.source_id(URL), URL)]


def test_links():
    text = "altstore://source?url=https%3A%2F%2Fa.example%2Fapps.json\nhttps://b.example/ , https://B.example\n" \
           "c.example/x.json http://d.example javascript:alert(1) hello sidestore://source?url=https://e.example/#x"
    assert links(text) == ["https://a.example/apps.json", "https://b.example/", "https://c.example/x.json", "https://e.example/"]
    assert links('{"sources": ["https://a.example/1", "https://a.example/2"]}') == ["https://a.example/1", "https://a.example/2"]


def test_pictures(cat, tmp_path, monkeypatch):
    names = ["https://example.com/a/%d.png" % i for i in range(4)]
    cat.put(URL, src(*(app("com.%d" % i, iconURL=n) for i, n in enumerate(names))))
    for n in names:
        cat.net.files[n] = PNG
    cat.net.files[names[3]] = b"<svg onload=x>"
    assert cat.picture(names[0])[1] == "image/png" and cat.picture("https://evil.example/x.png") is None
    count = len(cat.net.asked)
    assert cat.picture(names[0]) and len(cat.net.asked) == count
    assert cat.picture(names[3]) is None
    monkeypatch.setattr(catalog_module, "ICONS_SIZE", 60)
    for n in names[1:3]:
        time.sleep(0.02)
        cat.picture(n)
    assert len(list((tmp_path / "icons").iterdir())) == 2


def test_compare():
    order = ["1.0-nightly", "1.0-alpha", "1.0-beta", "1.0b2", "1.0-rc1", "1.0", "1.0-fix", "1.0 (4)", "1.0 (5)", "1.0.6",
             "1.9-beta", "1.9", "1.10", "v2", "10"]
    for i, a in enumerate(order):
        for j, b in enumerate(order):
            c = updates.compare(a, b)
            assert (c > 0, c < 0) == (i > j, i < j), (a, b)
    assert updates.compare("v2", "2.0") == updates.compare("Version 2.0.0", "2") == updates.compare("", "0") == 0
    assert updates.is_early("1.9-beta") and updates.is_early("2.0b1") and not updates.is_early("2.0.1")
    updates.compare("release \u0663\u00b2", "9" * 5000)


def installed(version="1.0", build="", **more):
    return Installed("com.a.T", "com.a", "A", version, build, "", "", "", 0.0, **more)


def offered(cat, a, ios=(18, 0)):
    return [(u.version.version, u.source.url) for u in updates.available([a], cat, ios)]


def test_update_stays_with_its_source(cat):
    other = "https://b.example/"
    cat.put(URL, src(app(versions=[version("3.0")])))
    cat.put(other, src(app(versions=[version("2.0")])))
    assert offered(cat, installed()) == [("3.0", URL)] and offered(cat, installed(source=other)) == [("2.0", other)]
    assert offered(cat, installed("2.0", source=other)) == []
    assert offered(cat, installed("2.0", source="https://gone.example")) == [("3.0", URL)]


def test_which_version_is_offered(cat):
    cat.put(URL, src(app(versions=[version("5.0", minOSVersion="26.1"), version("4.0-beta"), version("3.0", maxOSVersion="17"),
                                   version("1.9"), version("1.10", minOSVersion="18.0.0")])))
    assert offered(cat, installed()) == [("1.10", URL)] and offered(cat, installed("1.0-beta")) == [("4.0-beta", URL)]
    assert offered(cat, installed(), (26, 1)) == [("5.0", URL)] and offered(cat, installed(), (17, 5)) == [("3.0", URL)]


def test_same_number(cat):
    cat.put(URL, src(app(versions=[version("1.0", buildVersion="7")])))
    day = cat.search()[0].app.versions[0].date
    assert offered(cat, installed(build="6")) and not offered(cat, installed(build="7"))
    assert offered(cat, installed(released=day - 5)) and not offered(cat, installed(released=day))


def test_verify():
    about = Summary("A", "com.a", "1.0", "1", "15", [], False, {}, False, 5_000_000)
    good = {"identifier": "com.a", "version": "v1.0", "size": 5_000_100, "sha256": "", "date": 0}
    asked = []
    task = SimpleNamespace(ask=lambda q: asked.append(q) or {"button": "cancel"})
    updates.verify(task, about, 5_000_000, good)
    updates.verify(task, about, 5_000_000, {**good, "size": 0})
    assert asked == []
    for wrong in ({"identifier": "com.b"}, {"version": "2.0"}, {"size": 9_000_000}):
        with pytest.raises(Cancelled):
            updates.verify(task, about, 5_000_000, {**good, **wrong})
    assert "com.b" in asked[0].text and "com.a" in asked[0].text and "9 MB" in asked[2].text
