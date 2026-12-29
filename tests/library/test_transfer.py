"""Taking Icestore's data to another copy of Icestore."""

import json

import pytest

from icestore.app import App
from icestore.core import crypto
from icestore.core.store import Store
from icestore.core.tasks import UserError
from icestore.library import transfer
from icestore.library.transfer import Contents, seal, unseal
from tests.library.test_library import NEW, device, example, rig  # noqa: F401
from tests.mock.device import UDID
from tests.test_account import everything_saved

PASSWORD = "eight char"


@pytest.fixture(scope="module")
def key():
    return crypto.rsa_new().der()


def exported(rig):
    rig.start("transfer/export").answer("Choose a password", password=PASSWORD).done()
    (name, data), = rig.host.saved.items()
    assert name.endswith(".icebackup")
    return data


def other(rig, tmp_path):
    """Another Icestore on the same device, with nothing in it."""
    folder = tmp_path / "other"
    folder.mkdir()
    rig.app = App(rig.host, Store(folder), rig.apple)
    return folder


def take(rig, tmp_path, data, password=PASSWORD):
    file = tmp_path / "up"
    file.write_bytes(data)
    return rig.start("transfer/import", body_file=file).answer("Password of the file", password=password)


def test_round_trip(rig, tmp_path):
    rig.install().done()
    rig.app.shop.catalog.restore([{"url": "https://a.example/s.json", "name": "A", "enabled": False}])
    data = exported(rig)
    before = rig.app
    kept = {p.name: p.read_bytes() for p in (tmp_path / "keys").iterdir()}
    folder = other(rig, tmp_path)
    q = take(rig, tmp_path, data).asked("What should be taken over")
    assert [(f.name, f.value) for f in q.fields] == [(n, "1") for n in ("keys", "pairing", "apps", "sources")]
    text = rig.answer("What", keys="1", pairing="1", apps="1", sources="1").done()
    assert text == "Certificates, the pairing, apps and sources taken over."
    app = rig.app
    assert {p.name: p.read_bytes() for p in (folder / "keys").iterdir()} == kept
    assert app.device.record == before.device.record and app.device.udid == UDID
    a, b = app.library.registry.get(NEW), before.library.registry.get(NEW)
    assert (a.profiles, a.account_id, a.expires, a.ipa) == (b.profiles, b.account_id, b.expires, "") and b.ipa
    assert [(s.url, s.enabled) for s in app.shop.catalog.sources()] == [("https://a.example/s.json", False)]
    take(rig, tmp_path, data)
    assert "already" in rig.done()
    # after signing in, the other one refreshes the app
    rig.app.anisette, rig.app._library = before.anisette, True
    rig.sign_in()
    rig.start("refresh")
    assert "1 app refreshed" in rig.done()


def test_sign_in_and_anisette_are_not_included(rig, tmp_path):
    rig.install().done()
    c = unseal(exported(rig), PASSWORD)
    assert set(vars(c)) == {"keys", "pairing", "about", "apps", "sources"}
    text = json.dumps([vars(a) for a in c.apps] + [c.about, c.sources])
    session = rig.app.account.accounts.current().session
    assert "example.com" not in text and session.adsid not in text and session.idms_token not in text
    assert PASSWORD.encode() not in everything_saved(tmp_path)


def test_wrong_password(rig, tmp_path, key):
    data = seal(Contents({"T": key}), PASSWORD)
    take(rig, tmp_path, data, "something else")
    assert "wrong" in rig.asked("Password of the file").text
    assert rig.answer("Password", password=PASSWORD).asked("What").fields


def test_changed_file_refused(key):
    data = seal(Contents({"T": key}, apps=[example()]), PASSWORD)
    for at in (9, 25, 40, len(data) - 1):
        with pytest.raises(crypto.CryptoError):
            unseal(data[:at] + bytes([data[at] ^ 1]) + data[at + 1:], PASSWORD)
    for bad in (b"", b"PK\3\4", data[:30], b"x" + data):
        with pytest.raises(UserError):
            unseal(bad, PASSWORD)


@pytest.mark.parametrize("change", [{"keys": {"../x": ""}}, {"keys": {"T": "AAAA"}}, {"pairing": "AAAA"}, {"apps": 5},
                                    {"sources": [{}]}, {"about": "x"}])
def test_strange_contents_refused(monkeypatch, change):
    real = json.dumps
    monkeypatch.setattr(transfer.json, "dumps", lambda d: real({**d, **change}))
    data = seal(Contents(), PASSWORD)
    with pytest.raises(UserError, match="another version"):
        unseal(data, PASSWORD)


def test_password_at_least_8_characters(rig):
    rig.start("transfer/export").answer("Choose a password", password="seven77")
    assert "at least 8" in rig.asked("Choose a password").text
    rig.answer("Choose", button="cancel")
    assert rig.task.state == "cancelled" and not rig.host.saved


def test_what_is_here_is_not_replaced_unless_chosen(rig, tmp_path, key, device):
    rig.install().done()
    team, mine = next((p.stem, p.read_bytes()) for p in (tmp_path / "keys").iterdir())
    there = rig.app.library.registry.get(NEW)
    data = seal(Contents({team: key}, apps=[example(NEW, "Other"), example()]), PASSWORD)
    q = take(rig, tmp_path, data).asked("What")
    assert [(f.name, f.value) for f in q.fields] == [("keys", ""), ("apps", "1")] and "replace" in q.fields[0].label
    rig.answer("What", keys="", apps="1").done()
    assert (tmp_path / "keys" / (team + ".der")).read_bytes() == mine
    assert rig.app.library.registry.get(NEW) == there and rig.app.library.registry.get("com.x")
    take(rig, tmp_path, data).answer("What", keys="1").done()
    assert (tmp_path / "keys" / (team + ".der")).read_bytes() == key
