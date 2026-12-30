"""My Apps in a real browser, with the simulated Apple and device behind it."""

import re
import struct
import tempfile
import time
import zlib
from pathlib import Path

import pytest

from icestore.web.server import Server
from tests.library.test_library import NEW, device, example, kill, rig  # noqa: F401
from tests.sign import build

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect
SHOTS = Path(tempfile.gettempdir()) / "opencode"


def png(width, height):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + bytes([40, 130, 200]) * width for _ in range(height))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


@pytest.fixture
def page(rig):  # noqa: F811
    server = Server(rig.app.api, rig.app.store)
    rig.app.device.know(vpn=True)
    rig.app._registered = True
    with playwright.sync_playwright() as p:
        browser = p.webkit.launch()
        page = browser.new_page(viewport={"width": 390, "height": 760}, has_touch=True)
        problems = []
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.goto(server.start())
        yield page
        browser.close()
        server.stop()
    assert problems == []


def click(page, name, **more):
    page.get_by_role("button", name=name, exact=True, **more).click()


def choose(page, name, path):
    with page.expect_file_chooser() as chooser:
        click(page, name)
    chooser.value.set_files(path)


@pytest.mark.parametrize("width", [320, 390])
def test_settings_stacks_and_dashboard(rig, page, width):  # noqa: F811
    rig.install().done()
    page.set_viewport_size({"width": width, "height": 640})
    click(page, "Settings")
    expect(page.get_by_text("GitHub", exact=True)).to_have_count(0)
    expect(page.get_by_role("button", name="Pair again")).to_be_hidden()
    page.get_by_text("Pairing", exact=True).click()
    expect(page.get_by_role("button", name="Pair again")).to_be_visible()
    for label in ("Certificate", "Pairing", "Test Anisette", "Icestore's data"):
        item = page.get_by_text(label, exact=True).locator("xpath=ancestor::li[1]")
        boxes = [b.bounding_box() for b in item.get_by_role("button").all()]
        assert len(boxes) >= 2
        for a, b in zip(boxes, boxes[1:]):
            assert a["y"] + a["height"] <= b["y"]
            assert a["x"] == b["x"] and a["width"] == b["width"]
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    for label in ("Import", "Import pairing file", "Open"):
        with page.expect_file_chooser() as picker:
            click(page, label)
        picker.value.set_files([])
    click(page, "Dashboard")
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_role("heading", name="Developer account")).to_be_visible()
    dialog.get_by_text("App IDs", exact=True).click()
    expect(dialog.get_by_text(NEW, exact=True)).to_be_visible()
    assert dialog.evaluate("d => d.scrollWidth <= d.clientWidth")
    for label in ("Certificates", "App groups"):
        dialog.get_by_text(label, exact=True).click()
        assert dialog.evaluate("d => d.scrollWidth <= d.clientWidth")
    click(page, "Close")


def test_shortcut_and_navigation_preferences(rig, page):  # noqa: F811
    click(page, "Settings")
    click(page, "Preferences")
    page.get_by_label("Navigation language").select_option("de")
    page.get_by_label("Refresh when fewer days remain").select_option("5")
    click(page, "Save preferences")
    click(page, "Close")
    click(page, "Set up shortcut")
    expect(page.get_by_text("icestore refresh --if-under 5", exact=True)).to_be_visible()
    page.get_by_label("Refresh with less than").select_option("7")
    expect(page.get_by_text("icestore refresh --if-under 7", exact=True)).to_be_visible()
    click(page, "Close")
    click(page, "Meine Apps")
    expect(page.get_by_role("heading", name="Meine Apps")).to_be_visible()


def test_p12_export_page(rig, page, tmp_path):  # noqa: F811
    from icestore.apple.identity import export_p12
    import shutil
    out = tmp_path / "export.ipa"
    rig.host.save = lambda name, path: shutil.copyfile(path, out).name
    p12 = tmp_path / "sample.p12"
    profile = tmp_path / "example.mobileprovision"
    p12.write_bytes(export_p12(build.make_identity(), "temporary"))
    profile.write_bytes(build.make_profile())
    choose(page, "Install from a file", rig.ipa())
    click(page, "Sign with P12")
    page.locator('input[name="p12"]').set_input_files(p12)
    page.locator('input[name="profiles"]').set_input_files(profile)
    page.get_by_label("Certificate password").fill("temporary")
    click(page, "Export signed IPA")
    expect(page.get_by_text("Signed IPA saved", exact=False)).to_be_visible(timeout=15000)
    assert out.exists() and not rig.app.library._credentials and not rig.device.apps


def test_install_defaults_and_override(rig, page):  # noqa: F811
    click(page, "Settings")
    click(page, "Edit defaults")
    memory = page.get_by_label("Request more memory")
    extensions = page.get_by_label(re.compile("^Extensions"))
    memory.check()
    extensions.select_option("drop")
    page.get_by_label("Show the app's documents in Files").check()
    click(page, "Save defaults")
    click(page, "Close")
    click(page, "My Apps")
    choose(page, "Install from a file", rig.ipa())
    expect(memory).to_be_checked()
    expect(extensions).to_have_value("drop")
    expect(page.get_by_label("Show the app's documents in Files")).to_be_checked()
    extensions.select_option("keep")
    click(page, "Install")
    expect(page.get_by_text(re.compile("Higher memory limit granted"))).to_be_visible(timeout=30000)
    app = rig.open()
    assert app.settings["install_defaults"]["extensions"] == "drop"
    saved = app.library.registry.get(NEW)
    assert saved.options["extensions"] == "keep" and saved.needs[0]["increased_memory"]


def test_install_with_options_then_refresh_and_delete(rig, page, tmp_path):  # noqa: F811
    expect(page.get_by_text("No apps yet")).to_be_visible()
    choose(page, "Install from a file", rig.ipa())
    expect(page.get_by_role("heading", name="Install Test App?")).to_be_visible()
    expect(page.get_by_label(re.compile("^Extensions"))).to_have_value("keep")
    expect(page.get_by_label("Name")).to_be_hidden()
    page.screenshot(path=SHOTS / "install.png")
    page.get_by_text("More options").click()
    page.get_by_label("Name").fill("My Own")
    (tmp_path / "i.png").write_bytes(png(300, 200))
    (tmp_path / "x.dylib").write_bytes(build.macho(6))
    choose(page, "Choose a picture", tmp_path / "i.png")
    expect(page.get_by_text("Another icon is chosen")).to_be_visible()
    choose(page, "Add a file", tmp_path / "x.dylib")
    expect(page.get_by_text("x.dylib")).to_be_visible()
    page.screenshot(path=SHOTS / "options.png", full_page=True)
    click(page, "Install")
    expect(page.get_by_text("My Own is installed")).to_be_visible(timeout=30000)
    app = rig.app.library.registry.get(NEW)
    assert set(app.options["icon"]) == {"120", "152", "167", "180"} and len(app.options["libraries"]) == 1
    click(page, "Close")
    expect(page.get_by_text(re.compile("^7 days left"))).to_be_visible()
    expect(page.locator("img.app-icon")).to_be_visible()
    page.wait_for_function("document.querySelector('img.app-icon').naturalWidth === 120")
    page.screenshot(path=SHOTS / "apps.png")
    click(page, "Refresh all")
    expect(page.get_by_text("1 app refreshed, valid for 7 days.")).to_be_visible(timeout=30000)
    click(page, "Close")
    click(page, "Manage My Own")
    page.screenshot(path=SHOTS / "manage.png")
    click(page, "Delete")
    expect(page.get_by_text("all its data are deleted")).to_be_visible()
    page.get_by_role("dialog").get_by_role("button", name="Delete", exact=True).click()
    expect(page.get_by_text("My Own is deleted.")).to_be_visible(timeout=30000)
    assert rig.device.apps == {}


def test_days_left(rig, page):  # noqa: F811
    now = time.time()
    for name, left in (("A", -5), ("B", 3600 * 5 + 60), ("C", 86400 + 60), ("D", 86400 * 5 + 60)):
        app = example("com." + name, name)
        app.expires = now + left
        rig.app.library.registry.put(app)
    for text, kind in (("Expired. Refresh it to use it again.", "bad"), ("5 hours left", "bad"), ("1 day left", "bad"),
                       ("5 days left", "soft")):
        expect(page.get_by_text(text)).to_have_class(kind)
    page.set_viewport_size({"width": 320, "height": 640})
    assert page.evaluate("document.documentElement.scrollWidth") <= 320


def test_jit_and_livecontainer(rig, page):  # noqa: F811
    ran = []
    rig.app.jit.open = lambda task, a: ran.append(a.identifier) or {"text": "%s is open with JIT." % a.name}
    registry = rig.app.library.registry
    registry.put(example("com.lc", "LiveContainer", kind="livecontainer",
                         more={"certificate_given": "old"}))
    click(page, "Manage LiveContainer")
    for name in ("Open an app inside", "Give it the certificate", "Open with JIT"):
        expect(page.get_by_role("button", name=name, exact=True)).to_be_visible()
    expect(page.get_by_text("has an older certificate")).to_be_visible()
    page.screenshot(path=SHOTS / "livecontainer.png")
    click(page, "Open with JIT")
    expect(page.get_by_text("LiveContainer is open with JIT.")).to_be_visible()
    click(page, "Close")
    with rig.app.jit._lock:
        rig.app.jit._served[1] = "Emulator"
    expect(page.get_by_text("Leave Icestore open while you use Emulator")).to_be_visible()
    page.screenshot(path=SHOTS / "jit.png")
    assert ran == ["com.lc"]


def test_link_errors_are_told(rig, page):  # noqa: F811
    click(page, "From a link")
    click(page, "Download")
    expect(page.get_by_text("Enter an address.")).to_be_visible()


def test_unfinished_install_goes_on(rig, monkeypatch):  # noqa: F811
    kill(rig, monkeypatch, "upload")
    server = Server(rig.app.api, rig.app.store)
    with playwright.sync_playwright() as p:
        browser = p.webkit.launch()
        page = browser.new_page()
        page.goto(server.start())
        expect(page.get_by_text("Installing Test App")).to_be_visible()
        click(page, "Go on")
        expect(page.get_by_text("Test App is installed")).to_be_visible(timeout=30000)
        browser.close()
        server.stop()
