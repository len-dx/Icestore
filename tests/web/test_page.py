import re
from pathlib import Path

import pytest

import icestore
from icestore.core.store import Store
from icestore.core.tasks import Button, Field, Question, Tasks, UserError
from icestore.web.api import Api
from icestore.web.server import Server

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect
PAGE = Path(icestore.__file__).parent / "web" / "page"
EVIL = "<img src=x onerror=document.title='broken'>"


@pytest.fixture(scope="module")
def browser():
    with playwright.sync_playwright() as p:
        b = p.webkit.launch()
        yield b
        b.close()


class Rig:
    def __init__(self, store, browser):
        self.tasks = Tasks(store)
        self.more = {"version": "1.2.3", "accounts": [], "anisette": {"registered": False, "server": ""}, "setup": [
            {"name": "Apple's library", "text": "Needed for signing in.", "done": False, "button": "Download",
             "start": "anisette/setup"}]}
        self.work = lambda t: {"text": "All good"}
        api = Api(self.tasks, lambda: self.more)
        api.route("POST", "anisette/setup")(lambda r: self.tasks.start("setup", {}, self.work).public())
        self.server = Server(api, store)
        self.context = browser.new_context(viewport={"width": 320, "height": 640}, has_touch=True)
        self.page = self.context.new_page()
        self.problems = []
        self.page.on("console", lambda m: self.problems.append(m.text) if m.type in ("error", "warning") else None)
        self.page.on("pageerror", lambda e: self.problems.append(str(e)))
        self.page.goto(self.server.start())
        expect(self.page.get_by_role("heading", name="My Apps")).to_be_visible()

    def start(self, work):
        self.work = work
        self.page.get_by_role("button", name="Download").click()


@pytest.fixture
def rig(browser, tmp_path):
    r = Rig(Store(tmp_path), browser)
    yield r
    for t in r.tasks.active():
        t.cancel()
    r.context.close()
    r.server.stop()


def question(t):
    a = t.ask(Question("Sign in to " + EVIL, "First\nSecond", [
        Field("user", "Apple ID", "email", "me"), Field("password", "Password", "password"),
        Field("team", "Team", "choice", "b", [("a", "One"), ("b", "Two")]), Field("keep", "Keep", "check", "1")],
        [Button("ok", "Sign in"), Button("no", "Not now", "plain")]))
    return {"text": "|".join(a[k] for k in ("user", "password", "team", "keep", "button"))}


def test_question_reappears_after_reload(rig):
    rig.start(question)
    p = rig.page
    expect(p.get_by_label("Password")).to_be_visible()
    p.reload()
    p.get_by_label("Password").fill("pw")
    p.get_by_label("Keep").uncheck()
    p.get_by_role("button", name="Sign in").click()
    expect(p.get_by_text("me|pw|b||ok")).to_be_visible()
    p.get_by_role("button", name="Close").click()
    expect(p.get_by_role("dialog")).to_have_count(0)
    p.reload()
    expect(p.get_by_role("button", name="Download")).to_be_visible()
    assert p.get_by_role("dialog").count() == 0 and rig.problems == []


def test_second_button_and_typing_is_not_disturbed(rig):
    rig.start(question)
    p = rig.page
    p.get_by_label("Password").type("slowly typed", delay=90)
    expect(p.get_by_label("Password")).to_have_value("slowly typed")
    p.get_by_role("button", name="Not now").click()
    expect(p.get_by_text("me|slowly typed|b|1|no")).to_be_visible()


def test_no_horizontal_scroll_at_320px(rig):
    p = rig.page
    rig.more["setup"][0]["name"] = "x" * 200
    for size in ("100%", "200%"):
        p.evaluate("s => document.documentElement.style.fontSize = s", size)
        for tab in ("Store", "My Apps", "Settings"):
            p.get_by_role("navigation").get_by_role("button", name=tab).click()
            expect(p.get_by_role("heading", name=tab, exact=True)).to_be_visible()
            assert p.evaluate("document.documentElement.scrollWidth") <= 320, (size, tab)


def test_source_text_is_never_html(rig):
    rig.more["setup"][0].update(name=EVIL, text=EVIL)
    p = rig.page
    expect(p.get_by_text(EVIL).first).to_be_visible()
    rig.start(question)
    expect(p.get_by_role("heading", name=EVIL)).to_be_visible()
    assert p.locator("img").count() == 0 and p.title() == "Icestore"


NAMELESS = """() => [...document.querySelectorAll("button, input, select, a, progress, [tabindex='0']")].filter(e =>
  !(e.innerText?.trim() || e.getAttribute("aria-label") || e.labels?.[0]?.innerText.trim())
  && !e.hidden).map(e => e.outerHTML)"""


def test_keyboard_and_names(rig):
    p = rig.page
    for tab in ("Store", "My Apps", "Settings"):
        b = p.get_by_role("navigation").get_by_role("button", name=tab)
        b.focus()
        p.keyboard.press("Enter")
        expect(b).to_have_attribute("aria-current", "page")
        assert p.evaluate(NAMELESS) == []
    p.get_by_role("navigation").get_by_role("button", name="My Apps").click()
    rig.start(question)
    expect(p.get_by_label("Apple ID")).to_be_focused()
    assert p.evaluate(NAMELESS) == []
    small = p.evaluate("[...document.querySelectorAll('button')].filter(b => b.offsetHeight && b.offsetHeight < 44).length")
    assert small == 0
    p.get_by_label("Password").fill("x")
    p.keyboard.press("Enter")
    expect(p.get_by_text("me|x|b|1|ok")).to_be_visible()


def test_running_task_can_be_put_away_and_stopped(rig):
    def work(t):
        t.step("a", "Copying the app")
        t.progress(42, 100)
        while True:
            t._owner.store.free_bytes()
            t.check()
    rig.start(work)
    p = rig.page
    expect(p.get_by_role("progressbar")).to_have_js_property("value", 42)
    p.get_by_role("button", name="Hide").click()
    bar = p.get_by_role("button", name="Copying the app, 42%")
    expect(bar).to_be_visible()
    bar.click()
    p.get_by_role("button", name="Stop").click()
    expect(p.get_by_role("dialog")).to_have_count(0)
    assert rig.tasks.active() == []


def test_failure_is_shown_with_the_log(rig):
    def work(t):
        raise RuntimeError("detail")
    rig.start(work)
    p = rig.page
    expect(p.get_by_text("Something went wrong")).to_be_visible()
    p.get_by_role("button", name="Show log").click()
    expect(p.get_by_text("RuntimeError: detail").last).to_be_visible()
    p.get_by_role("button", name="Close").click()

    def told(t):
        raise UserError("Turn on Wi-Fi")
    rig.start(told)
    expect(p.get_by_text("Turn on Wi-Fi")).to_be_visible()


def test_server_gone_shows_restart_hint(rig):
    rig.server.stop()
    expect(rig.page.get_by_role("alert")).to_contain_text("type icestore", timeout=15000)


def test_no_innerHTML_in_sources():
    for path in PAGE.iterdir():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", text), path.name
        assert not re.search(r"(src|href|url\()\s*=?\s*[\"']?(https?:)?//", text), path.name
