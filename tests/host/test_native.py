import json
import threading
import time

import pytest

from icestore.apps import reminders
from icestore.host import native
from tests.anisette.test_program import LIBRARY as COREADI, request
from tests.conftest import LIBRARY
from tests.library.test_library import device, example, rig  # noqa: F401


@pytest.mark.skipif(not LIBRARY or not COREADI.exists(), reason="needs local app library and CoreADI")
def test_linked_runner_status(tmp_path):
    (tmp_path / "request.json").write_text(json.dumps(request("status")))
    (tmp_path / "coreadi.bin").write_bytes(COREADI.read_bytes())
    native.LinkedRunner(str(LIBRARY)).run(tmp_path, 10)
    result = json.loads((tmp_path / "response.json").read_bytes())
    assert result["ok"] and result["ret"] == -45061


def test_native_host_with_fake_library(tmp_path, monkeypatch):
    seen = []

    def call(data, room):
        seen.append(json.loads(data))
        if seen[-1]["do"] == "about":
            return json.dumps(dict(identifier="org.test", version="1", ios="17.4",
                                   bundle=str(tmp_path), data=str(tmp_path), documents=str(tmp_path)))
        return '{"ok": true}'

    monkeypatch.setattr(native, "Function", lambda name: call)
    host = native.NativeHost()
    assert host.ios_version() == (17, 4) and host.own_profile() == b""
    assert host.show_page("http://127.0.0.1:1234/test/") and host.copy("Hello")
    app = example()
    for day in (7, 7, 8):
        app.expires = day * 86400
        host.remind(reminders([example(), app], 100))
    assert [r["moments"][0]["at"] for r in seen if r["do"] == "remind"] == [5 * 86400, 6 * 86400]


def test_native_wait_is_bounded(tmp_path, monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(native, "Function", lambda *a, **k: lambda **kw: release.wait(5))
    (tmp_path / "request.json").write_text("{}")
    (tmp_path / "coreadi.bin").write_bytes(b"")
    start = time.monotonic()
    try:
        with pytest.raises(native.AdiError, match="timed out"):
            native.LinkedRunner().run(tmp_path, 0.05)
        assert time.monotonic() - start < 1
    finally:
        release.set()


def test_incoming_requires_confirmation(rig, tmp_path):
    folder = tmp_path / "Incoming"
    folder.mkdir()
    path = rig.ipa()
    with pytest.raises(native.UserError):
        native.incoming(rig.app, {"file": "../app.ipa"})
    path.rename(folder / path.name)
    rig.task = native.incoming(rig.app, {"file": path.name})
    rig.answer("Install", button="cancel", extensions="keep")
    assert rig.task.state == "cancelled" and not rig.device.apps
    rig.task = native.incoming(rig.app, {"url": "icestore://install?url=https://example.com/app.ipa"})
    rig.answer("Download", button="no")
    assert rig.task.state == "cancelled" and not rig.device.apps


def test_background_skips_until_due(rig):
    rig.install().done()
    assert rig.app.library.background() is None
    a = rig.app.library.registry.all()[0]
    a.expires = time.time() + 86400
    rig.app.library.registry.put(a)
    rig.task = rig.app.library.background()
    assert rig.task.unattended and "1 app refreshed" in rig.done()
