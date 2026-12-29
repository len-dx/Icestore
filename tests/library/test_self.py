"""The native app installs and refreshes itself."""

import zipfile

import pytest

from icestore.library import install, refresh
from tests.library.test_library import NEW, device, example, kill, rig  # noqa: F401


@pytest.fixture
def own(rig):  # noqa: F811
    rig.host.own_identifier = NEW
    return rig


def running(rig):
    """The profile inside what was signed last."""
    with zipfile.ZipFile(rig.signed[-1]) as z:
        return z.read(next(n for n in z.namelist() if n.count("/") == 2 and n.endswith("/embedded.mobileprovision")))


def test_self_is_last(own, monkeypatch):
    for name in ("com.b", "com.z"):
        own.app.library.registry.put(example(name, name))
    own.app.library.registry.put(example(NEW, "Icestore"))
    seen = []
    monkeypatch.setattr(refresh, "_apple_half", lambda app, task, c, wanted, *more: seen.extend(a.identifier for a in wanted))
    own.start("refresh").done()
    assert len(seen) == 3 and seen[-1] == NEW


def test_self_install_confirmed_at_next_start(own, monkeypatch):
    profile = []
    monkeypatch.setattr(own.host, "own_profile", lambda: profile[0], raising=False)
    real = own.open

    def opened():
        profile.append(running(own))
        return real()
    monkeypatch.setattr(own, "open", opened)
    kill(own, monkeypatch, "install")
    a = own.app.library.registry.get(NEW)
    assert a and a.installed_at and own.app.library.shelf.path(a.ipa)
    assert own.app.tasks.interrupted() == [] and own.signed == [] and not (own.folder / install.OWN).exists()
    own.start("refresh")
    assert "1 app refreshed" not in own.done()  # the simulated device never got it


@pytest.mark.parametrize("profile", [b"", b"other"])
def test_self_install_that_failed_can_go_on(own, monkeypatch, profile):
    monkeypatch.setattr(own.host, "own_profile", lambda: profile, raising=False)
    ident = kill(own, monkeypatch, "install")
    assert not own.app.library.registry.get(NEW) and not (own.folder / install.OWN).exists()
    assert [t["id"] for t in own.app.tasks.interrupted()] == [ident] and own.signed
    own.start("interrupted/%s/resume" % ident).done()
    assert own.app.library.registry.get(NEW)


def test_self_profile_refresh_does_not_restart(own, device):  # noqa: F811
    own.install().done()
    assert "Install" in device.log
    count = len(device.log)
    own.start("refresh")
    assert "1 app refreshed" in own.done()
    assert "Install" not in device.log[count:]
    assert not (own.folder / install.OWN).exists()


def test_removing_self_needs_second_confirmation(own, device):  # noqa: F811
    own.install().done()
    own.start("apps/%s/remove" % NEW).answer("Delete", button="ok")
    assert "Icestore itself" in own.asked("Icestore itself").title
    own.answer("Icestore itself", button="cancel")
    assert own.task.state == "cancelled" and NEW in device.apps
    own.start("apps/%s/remove" % NEW).answer("Delete", button="ok").answer("Icestore itself", button="ok").done()
    assert NEW not in device.apps
