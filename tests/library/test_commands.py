"""`icestore refresh` and `icestore install`, as a Shortcut runs them."""

import threading

import pytest

from icestore import __main__ as command
from icestore.app import App
from icestore.core.store import Store
from tests.library.test_library import MOBILE, NEW, VPN, device, rig  # noqa: F401
from tests.mock.apple import FakeProvider
from tests.mock.settings import until


@pytest.fixture
def run(rig, monkeypatch, capsys):  # noqa: F811
    def make(host, store, page=True):
        app = App(host, store, rig.apple, page)
        app.anisette, app._library = FakeProvider(), True
        apps.append(app)
        return app
    apps = []
    rig.host.told = []
    rig.host.progress = lambda done, total, text: rig.host.told.append((done, text)) or True
    monkeypatch.setattr(command, "detect", lambda: rig.host)
    monkeypatch.setattr(command, "App", make)

    def go(*argv):
        code = command.main(list(argv))
        return code, capsys.readouterr().out.strip()
    go.apps = apps
    return go


def test_install_and_refresh_without_a_page(rig, run):  # noqa: F811
    code, said = run("install", str(rig.ipa()))
    assert code == 0 and "Test App is installed" in said and "\n" not in said and (rig.folder / "app.ipa").exists()
    assert NEW in rig.device.apps
    assert run("refresh") == (0, "1 app refreshed, valid for 7 days.")
    done, texts = zip(*rig.host.told)
    assert list(done) == sorted(done) and all(texts)
    assert rig.app.library.registry.get(NEW)  # the page's Icestore sees it too


def test_if_under(rig, run):  # noqa: F811
    run("install", str(rig.ipa()))
    count = len(rig.apple.requests)
    assert run("refresh", "--if-under", "3") == (0, "No app expires in less than 3 days.")
    assert len(rig.apple.requests) == count
    assert run("refresh", "--if-under", "8")[1].startswith("1 app refreshed")
    for wrong in (["--if-under"], ["--if-under", "x"], ["now"], ["--if-under", "-1"]):
        assert run("refresh", *wrong)[0] == 2


def test_nothing_to_refresh_and_no_file(run):
    assert run("refresh") == (1, "There is no app to refresh yet.")
    code, said = run("install", "nothing.ipa")
    assert code == 1 and "There is no file" in said


def test_question_without_a_page(rig, run):  # noqa: F811
    run("install", str(rig.ipa()))
    rig.host.net = MOBILE + VPN
    assert run("refresh") == (1, "Icestore needs you: Turn on Airplane Mode. Open Icestore for that.")


def test_a_command_leaves_the_pages_tasks_alone(rig, run):  # noqa: F811
    store = Store(rig.folder)
    store.write_json("tasks/x.json", {"id": "x", "kind": "setup", "args": {}, "stage": "s", "keep": {}})
    store.write("signed/x.ipa", b"in work")
    run("install", str(rig.ipa()))
    assert store.path("tasks/x.json").exists() and store.path("signed/x.ipa").exists()


def test_running_icestore_does_the_work(rig, run):  # noqa: F811
    run("install", str(rig.ipa()))
    page = threading.Thread(target=command.main, args=([],), daemon=True)
    page.start()
    until(lambda: rig.host.shown)
    count = len(run.apps)
    assert run("refresh")[0] == 0 and len(run.apps) == count
    code, said = run("install", str(rig.ipa()))
    assert code == 0 and "Go on in Icestore" in said
    task = run.apps[-1].tasks.recent()[-1]
    until(lambda: task.question)
    task.cancel()
    rig.host.net = MOBILE + VPN
    code, said = run("refresh")
    assert code == 1 and "Turn on Airplane Mode" in said
    run("stop")
    page.join(10)
    assert not page.is_alive()
