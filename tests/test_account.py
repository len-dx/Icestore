"""Signing in the way the page does it: by answering questions."""

import json
import tempfile
from pathlib import Path

import pytest

from icestore.anisette import coreadi
from icestore.anisette.provider import AnisetteError
from icestore.app import App
from icestore.apple import identity
from icestore.core import crypto, log
from icestore.core.store import Store
from icestore.web.api import Request
from icestore.web.server import Server
from tests.mock.apple import TEAM, FakeProvider, MockApple
from tests.test_app import FakeHost, until


class Host(FakeHost):
    def save(self, name, data):
        self.saved = data
        return name


class Rig:
    def __init__(self, folder, apple):
        self.apple, self.host = apple, Host(folder)
        apple.range = None
        self.app = App(self.host, Store(folder), apple)
        self.app.anisette = FakeProvider()
        self.app._library = True

    def start(self, path, **more):
        route, params = self.app.api.find("POST", path)
        self.task = self.app.tasks.get(route.call(Request(params, **more))["id"])
        return self

    def asked(self, title):
        until(lambda: self.task.ended or self.task.question)
        assert self.task.question, self.task.error
        assert title in self.task.question.title, self.task.question.title
        return self.task.question

    def answer(self, title, **values):
        q = self.asked(title)
        assert self.task.answer(q.id, values)
        until(lambda: self.task.ended or self.task.question and self.task.question is not q)
        return self

    def sign_in(self, notice=True):
        self.start("signin")
        if notice:
            self.answer("Before you sign in")
        return self.answer("Apple ID", email=" me@example.com ", password=self.apple.password)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    monkeypatch.setattr(coreadi, "ensure", lambda folder, fetch: folder)
    r = Rig(tmp_path, MockApple())
    yield r
    for t in r.app.tasks.active():
        t.cancel()
    log._file = None


def everything_saved(folder):
    return b"".join(p.read_bytes() for p in folder.rglob("*") if p.is_file())


def test_first_sign_in_shows_notice_once(rig, tmp_path):
    rig.start("signin")
    assert "spare Apple ID" in rig.asked("Before you sign in").text
    rig.answer("Before", button="cancel")
    assert rig.task.state == "cancelled" and rig.apple.requests == []
    rig.sign_in()
    assert rig.task.state == "done" and "m***@example.com" in rig.task.result["text"], rig.task.error
    assert rig.app.account.accounts.current().team_id == TEAM and rig.app.setup_state()[2]["done"]
    rig.sign_in(notice=False)
    assert rig.task.state == "done" and len(rig.app.state()["accounts"]) == 1
    assert rig.apple.password.encode() not in everything_saved(tmp_path)
    assert "me@example.com" not in json.dumps(rig.app.state())


def test_missing_team_can_be_checked_again_without_signin(rig, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(rig.apple, "p_listTeams", lambda q: {"teams": []})
        rig.sign_in()
    assert "no developer team" in rig.task.error["text"]
    assert "team: no developer team" in "\n".join(log.tail(5))
    setup = rig.app.setup_state()[2]
    assert not setup["done"] and setup["button"] == "Check team"
    rig.start(setup["start"])
    assert rig.task.wait(5) and rig.task.state == "done"
    assert rig.app.setup_state()[2]["done"] and len(rig.apple.named("init")) == 1


def test_invalid_team_reply_is_not_an_empty_list(rig, monkeypatch):
    monkeypatch.setattr(rig.apple, "p_listTeams", lambda q: {})
    rig.sign_in()
    assert "unrecognized team list" in rig.task.error["text"]
    assert "team: invalid list" in "\n".join(log.tail(5))


def test_wrong_password_is_asked_again_with_email_kept(rig):
    rig.start("signin").answer("Before").answer("Apple ID", email="me@example.com", password="nope")
    q = rig.asked("Apple ID")
    assert "wrong" in q.text and [f.value for f in q.fields] == ["me@example.com", ""]
    rig.answer("Apple ID", email="me@example.com", password="")
    assert len(rig.apple.named("init")) == 1
    rig.answer("Apple ID", email="me@example.com", password=rig.apple.password)
    assert rig.task.state == "done"


def test_trusted_device_challenge_requests_once_even_with_409(rig):
    rig.apple.second, rig.apple.already_sent = "devices", True
    rig.sign_in()
    assert rig.apple.sent == ["devices"]
    assert any(b.id == "resend" for b in rig.asked("Enter the code").buttons)
    rig.answer("code", button="resend")
    assert rig.apple.sent == ["devices", "devices"]
    assert all(b.id != "resend" for b in rig.asked("Enter the code").buttons)
    rig.answer("code", code=rig.apple.code)
    assert rig.task.state == "done"


def test_device_request_failure_offers_sms(rig, monkeypatch):
    rig.apple.second = "devices"
    original = rig.apple.grandslam

    def reply(name, headers, body):
        if name == "trustedDeviceSecondaryAuth":
            return 503, b""
        return original(name, headers, body)

    monkeypatch.setattr(rig.apple, "grandslam", reply)
    rig.sign_in()
    assert "HTTP 503" in rig.asked("Enter the code").text
    rig.answer("code", button="other").answer("How should", way="1")
    assert rig.apple.sent == [("sms", 1)]
    rig.answer("code", code=rig.apple.code)
    assert rig.task.state == "done"


def test_code_screen_offers_other_ways(rig):
    rig.apple.second = "devices"
    rig.sign_in().answer("code", code="000000")
    assert "wrong" in rig.asked("Enter the code").text
    rig.answer("code", button="other")
    assert [label for _, label in rig.asked("How should").fields[0].options][:2] == \
        ["Show it on my Apple devices", "Text +1 (***) ***-**11"]
    rig.answer("How should", way="1")
    assert "text message" in rig.asked("Enter the code").text and rig.apple.sent == ["devices", ("sms", 1)]
    rig.answer("code", code="123 456")
    assert rig.task.state == "done", rig.task.error


def test_code_that_could_not_be_sent_does_not_end_the_sign_in(rig):
    rig.apple.second = "phone"
    rig.apple.phone_errors = [(423, {"serviceErrors": [{"code": "-1", "message": "Too many codes sent."}]})]
    rig.sign_in().answer("How should", way="1")
    assert "Too many codes sent" in rig.asked("Enter the code").text


def test_ended_session_asks_for_the_same_apple_id(rig):
    rig.sign_in()
    rig.apple.tokens, rig.apple.token_ok = {"x": True}, False
    rig.start("certificates/export")
    q = rig.asked("Sign in")
    assert "ended" in q.text and q.fields[0].value == "me@example.com"
    rig.apple.token_ok = True
    rig.apple.adsid = "other"
    rig.answer("Sign in", email="me@example.com", password=rig.apple.password)
    assert "another Apple ID" in rig.task.error["text"]


def test_export_and_import(rig, tmp_path):
    rig.sign_in().start("certificates/export")
    until(lambda: rig.task.ended)
    assert "no certificate yet" in rig.task.error["text"]
    part = rig.app.account
    portal = part.portal(rig.task, part.accounts.current().id)
    made = identity.ensure(portal, portal.teams()[0], rig.app.store, None)
    rig.start("certificates/export").answer("Choose a password", password="")
    assert "needs a password" in rig.asked("Choose").text
    rig.answer("Choose", password="p12 pw")
    assert "Icestore certificate.p12" in rig.task.result["text"]
    file = tmp_path / "file"
    file.write_bytes(rig.host.saved)
    rig.app.store.write("keys/%s.der" % TEAM, crypto.rsa_new().der())
    rig.start("certificates/import", body_file=file).answer("Password of", password="wrong")
    assert "password is wrong" in rig.task.error["text"]
    rig.start("certificates/import", body_file=file).answer("Password of", password="p12 pw")
    assert rig.task.state == "done"
    assert identity.current(portal, TEAM, rig.app.store).serial == made.serial


def test_sign_out(rig):
    rig.sign_in()
    path = "accounts/%s/remove" % rig.app.state()["accounts"][0]["id"]
    rig.start(path).answer("Sign out", button="cancel")
    assert len(rig.app.state()["accounts"]) == 1
    rig.start(path).answer("Sign out")
    assert rig.app.state()["accounts"] == [] and not rig.app.setup_state()[2]["done"]


def test_remote_mode_names_the_server_and_what_it_receives(rig, tmp_path):
    rig.start("anisette/source")
    assert "no Apple ID and no password" in rig.asked("Where").text
    rig.answer("Where", **{"from": "server", "url": "http://example.com"})
    assert "https" in rig.asked("Where").text and rig.asked("Where").fields[1].value == "http://example.com"
    rig.answer("Where", **{"from": "server", "url": "https://ani.example/"})
    assert rig.app.state()["anisette"]["server"] == "https://ani.example"
    assert [s["name"] for s in rig.app.setup_state()][:2] == ["This device", "Apple ID"]
    assert rig.app.anisette.url == App(rig.host, rig.app.store, rig.apple).anisette.url
    rig.start("anisette/source").answer("Where", **{"from": "device", "url": ""})
    assert rig.app.state()["anisette"]["server"] == ""


def test_anisette_error_is_told(rig):
    class Broken:
        def headers(self):
            raise AnisetteError("clock", "The clock is wrong.")
    rig.app.anisette = Broken()
    rig.start("signin").answer("Before")
    assert rig.task.error["text"] == "The clock is wrong."


def test_in_the_page(rig, tmp_path):
    playwright = pytest.importorskip("playwright.sync_api")
    server = Server(rig.app.api, rig.app.store)
    file = tmp_path / "my.p12"
    file.write_bytes(b"not a certificate")
    with playwright.sync_playwright() as p:
        browser = p.webkit.launch()
        page = browser.new_page(viewport={"width": 390, "height": 760})
        try:
            page.goto(server.start())
            page.get_by_role("button", name="Sign in").click()
            page.get_by_role("button", name="I understand").click()
            page.get_by_label("E-mail").fill("me@example.com")
            page.get_by_label("Password").fill("nope")
            page.get_by_role("dialog").get_by_role("button", name="Sign in").click()
            playwright.expect(page.get_by_text("password is wrong")).to_be_visible()
            playwright.expect(page.get_by_label("Password")).to_have_value("")
            page.get_by_label("Password").fill(rig.apple.password)
            page.keyboard.press("Enter")
            playwright.expect(page.get_by_text("Signed in as m***@example.com")).to_be_visible()
            page.get_by_role("button", name="Close").click()
            page.get_by_role("navigation").get_by_role("button", name="Settings").click()
            with page.expect_file_chooser() as chooser:
                page.get_by_role("button", name="Import").click()
            chooser.value.set_files(file)
            page.get_by_role("textbox", name="Password").fill("x")
            page.get_by_role("dialog").get_by_role("button", name="Import").click()
            playwright.expect(page.get_by_text("not a certificate file")).to_be_visible()
            page.get_by_role("button", name="Close").click()
            page.screenshot(path=str(Path(tempfile.gettempdir()) / "opencode" / "settings.png"), full_page=True)
        finally:
            browser.close()
            server.stop()
