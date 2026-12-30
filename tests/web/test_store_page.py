"""The store in a real browser."""

import re
from urllib.parse import quote

from icestore.library.catalog import source_id
from tests.library.test_library import NEW, device, example, rig  # noqa: F401
from tests.library.test_shop import web  # noqa: F401
from tests.library.test_sources import URL, app, src, version
from tests.web.test_apps_page import SHOTS, click, expect, page, png  # noqa: F401

OTHER = "https://example.com/other.json"


def test_add_find_install_and_update(rig, web, page):  # noqa: F811
    old, new = web.app("1.0", localizedDescription="First"), web.app("2.0", localizedDescription="Better\nand faster")
    web.files["https://example.com/a/i.png"] = png(60, 60)
    web.files["https://example.com/a/s.png"] = png(90, 195)
    main = app("com.a.app", "Drawing", versions=[old], iconURL="i.png", developerName="Someone", screenshots=["s.png"] * 3,
               localizedDescription="Draw.\nAnd paint.", appPermissions={"privacy": {"NSCameraUsageDescription": "Photos"}})
    web.files[URL] = src(main, app("com.new", "Only for newer", versions=[version(minOSVersion="99")]), name="My Source",
                         news=[{"title": "It is here", "caption": "Look", "date": "2026-05-01", "appID": "com.a.app"}])
    click(page, "Store")
    expect(page.get_by_text("shows the apps of sources you add")).to_be_visible()
    click(page, "Sources")
    page.get_by_label("Add a source").fill(URL)
    click(page, "Add")
    expect(page.get_by_role("heading", name="Add My Source?")).to_be_visible()
    page.screenshot(path=SHOTS / "add-source.png")
    page.get_by_role("dialog").get_by_role("button", name="Add", exact=True).click()
    click(page, "Close")
    expect(page.get_by_text(URL)).to_be_visible()
    page.screenshot(path=SHOTS / "sources.png")
    click(page, "Back to Store")
    expect(page.get_by_text("2 apps")).to_be_visible()
    expect(page.locator("img.app-icon")).to_be_visible()
    page.screenshot(path=SHOTS / "store.png")
    page.get_by_role("searchbox").type("draw")
    expect(page.get_by_text("1 app", exact=True)).to_be_visible()
    expect(page.get_by_role("searchbox")).to_be_focused()
    click(page, "View Drawing")
    for text in ("Someone", "And paint.", "Camera", "Photos", "My Source"):
        expect(page.get_by_text(text, exact=text != "And paint.").first).to_be_visible()
    expect(page.locator("img.shot").first).to_be_visible()
    page.screenshot(path=SHOTS / "store-app.png", full_page=True)
    click(page, "Install")
    page.get_by_role("dialog").get_by_role("button", name="Install", exact=True).click()
    expect(page.get_by_text("Test App is installed")).to_be_visible(timeout=30000)
    click(page, "Close")
    web.files[URL] = src({**main, "versions": [new, old]}, name="My Source")
    rig.app.shop.catalog.refresh()
    click(page, "My Apps")
    expect(page.get_by_text("Version 2.0 is available")).to_be_visible()
    page.screenshot(path=SHOTS / "apps.png")
    click(page, "Update all")
    expect(page.get_by_text("1 app updated, valid for 7 days.")).to_be_visible(timeout=30000)
    click(page, "Close")
    expect(page.get_by_text("is available")).to_be_hidden()
    assert rig.app.library.registry.get(NEW).version == "2.0"


def test_store_action_layout(rig, web, page):  # noqa: F811
    web.source(app(name="Drawing"))
    click(page, "Store")
    click(page, "View Drawing")

    def check(favorite, wishlist):
        for width in (320, 390):
            page.set_viewport_size({"width": width, "height": 720})
            install, left, right = [page.get_by_role("button", name=name, exact=True).bounding_box()
                                    for name in ("Install", favorite, wishlist)]
            assert install["x"] == left["x"] and install["y"] + install["height"] < left["y"]
            assert left["y"] == right["y"] and left["height"] == right["height"] >= 44
            assert abs(left["width"] - right["width"]) < 1
            assert abs(install["x"] + install["width"] - right["x"] - right["width"]) < 1
            assert page.evaluate("document.documentElement.scrollWidth") <= width

    check("Favorite", "Add to wishlist")
    click(page, "Favorite")
    expect(page.get_by_role("button", name="Favorited")).to_have_attribute("aria-pressed", "true")
    click(page, "Add to wishlist")
    expect(page.get_by_role("button", name="On wishlist")).to_have_attribute("aria-pressed", "true")
    check("Favorited", "On wishlist")


def test_many_apps(rig, web, page):  # noqa: F811
    web.source(*(app("com.x%d" % i, "App %05d" % i) for i in range(20000)))
    click(page, "Store")
    expect(page.get_by_text("20000 apps")).to_be_visible(timeout=15000)
    rows = page.locator(".apps > li")
    page.wait_for_timeout(500)
    first = rows.count()
    assert first < 200
    page.evaluate("scrollTo(0, document.body.scrollHeight)")
    expect(rows.nth(first + 10)).to_be_attached()
    page.wait_for_timeout(300)
    assert rows.count() < 400
    page.set_viewport_size({"width": 320, "height": 640})
    assert page.evaluate("document.documentElement.scrollWidth") <= 320


def test_sources_offline_order_and_removal(rig, web, page):  # noqa: F811
    web.source(app(category="tools"), name="One")
    web.source(app(name="Same", category="games"), url=OTHER, name="Two")
    del web.files[OTHER]
    rig.app.shop.catalog.refresh()
    click(page, "Store")
    expect(page.get_by_text(re.compile("^Two could not be asked. You see what it had on"))).to_be_visible()
    page.get_by_label("Category").select_option("games")
    expect(page.get_by_text("1 app", exact=True)).to_be_visible()
    page.screenshot(path=SHOTS / "store-offline.png")
    click(page, "Sources")
    expect(page.get_by_text("no connection")).to_be_visible()
    click(page, "Move Two to the top")
    expect(page.locator(".rows .name").first).to_have_text("Two")
    click(page, "Switch off Two")
    expect(page.get_by_text("Switched off")).to_be_visible()
    click(page, "Remove Two")
    page.get_by_role("dialog").get_by_role("button", name="Remove", exact=True).click()
    expect(page.locator(".rows .name")).to_have_count(1)
    assert [s.id for s in rig.app.shop.catalog.sources()] == [source_id(URL)]


def test_text_from_a_source_is_only_text(rig, web, page):  # noqa: F811
    bad = "<img src=x onerror=document.title='bad'>"
    web.source(app(name=bad, localizedDescription=bad, subtitle=bad), name=bad, news=[{"title": bad, "url": "javascript:1"}])
    click(page, "Store")
    click(page, "View " + bad)
    expect(page.get_by_role("heading", name=bad)).to_be_visible()
    assert page.title() == "Icestore" and page.locator("main img").count() == 0


def test_app_goes_to_livecontainer(rig, web, page):  # noqa: F811
    v = web.app("1.0")
    web.files[URL] = src(app("com.a.app", "Drawing", versions=[v]))
    rig.app.shop.catalog.add(*rig.app.shop.catalog.preview(URL))
    rig.app.library.registry.put(example("com.lc", "LiveContainer", kind="livecontainer"))
    rig.host.opened = []
    rig.host.open_url = lambda url: rig.host.opened.append(url) or True
    click(page, "Store")
    click(page, "View Drawing")
    page.screenshot(path=SHOTS / "store-livecontainer.png")
    click(page, "Open in LiveContainer")
    page.wait_for_timeout(500)
    assert rig.host.opened == ["livecontainer://install?url=" + quote(v["downloadURL"], "")]
