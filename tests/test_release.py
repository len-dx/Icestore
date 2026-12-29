import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import icestore
from icestore import launcher, update
from icestore.anisette import coreadi
from icestore.core import crypto
from icestore.core.net import Response
from icestore.core.store import Store

ROOT = Path(icestore.__file__).parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_release  # noqa: E402

SEED = b"s" * 32
KEY = crypto.ed25519_public(SEED)
needs_wasm = pytest.mark.skipif(not (ROOT / "dist" / "icestore-adi.wasm").exists(), reason="run tools/build_adi.py")


def manifest(version="9.0", **more):
    return json.dumps({"version": version, "min_ios": "17.4",
                       "files": {"icestore.pyz": {"sha256": hashlib.sha256(b"new").hexdigest(), "size": 3}}, **more}).encode()


class FakeClient:
    def __init__(self, data, signature=None):
        self.files = {"manifest.json": data, "manifest.sig": signature or crypto.ed25519_sign(SEED, data)}

    def request(self, method, url, **more):
        return Response(200, None, self.files[url.rsplit("/", 1)[1]])

    def download(self, url, dest, progress, cancelled, sha256, size):
        assert (sha256, size) == (hashlib.sha256(b"new").hexdigest(), 3)
        dest.parent.mkdir(parents=True)
        dest.write_bytes(b"new")


@pytest.fixture(autouse=True)
def place(monkeypatch):
    monkeypatch.setattr(update, "RELEASES", "https://example.com/")
    monkeypatch.setattr(update, "PUBLIC_KEY", KEY.hex())


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "Documents" / ".icestore")


def test_newer_release_is_offered(store):
    assert update.check(FakeClient(manifest()), store, (27, 0)).version == "9.0"
    assert update.check(FakeClient(manifest()), store, (17, 3)) is None
    assert update.check(FakeClient(manifest()), store, None).version == "9.0"


def test_bad_signature_refused(store):
    good = manifest()
    for signature in (bytes(64), b"short", crypto.ed25519_sign(b"x" * 32, good)):
        with pytest.raises(update.BadRelease):
            update.check(FakeClient(good, signature), store, None)
    with pytest.raises(update.BadRelease):
        update.check(FakeClient(good.replace(b"9.0", b"9.1"), crypto.ed25519_sign(SEED, good)), store, None)


def test_older_version_refused(store):
    for version in ("0.0.1", icestore.__version__):
        assert update.check(FakeClient(manifest(version)), store, None) is None
        with pytest.raises(update.BadRelease):
            update.apply(None, store, update.Manifest(version, "", 0))


@pytest.mark.parametrize("data", [b"{}", b"[]", b"x", manifest("../../x"), manifest(files={}), manifest(min_ios=5),
                                  manifest(files={"icestore.pyz": {"sha256": "x", "size": 3}})])
def test_damaged_manifest_refused(store, data):
    with pytest.raises(update.BadRelease):
        update.check(FakeClient(data), store, None)


def test_no_updates_without_a_place(store, monkeypatch):
    monkeypatch.setattr(update, "RELEASES", "")
    assert update.check(None, store, None) is None


# The launcher with small stand-in releases.

@pytest.fixture
def home(tmp_path, monkeypatch, store):
    app = store.root / "app"
    monkeypatch.setattr(launcher, "APP", app)
    before = {n: m for n, m in sys.modules.items() if n.split(".")[0] == "icestore"}
    path = list(sys.path)

    def release(version, body):
        (app / version).mkdir(parents=True)
        with zipfile.ZipFile(app / version / "icestore.pyz", "w") as z:
            z.writestr("icestore/__init__.py", "")
            z.writestr("icestore/__main__.py", body)

    def start(*argv):
        for n in before:
            sys.modules.pop(n, None)
        try:
            return launcher.start(list(argv))
        finally:
            for n in [n for n in sys.modules if n.split(".")[0] == "icestore"]:
                del sys.modules[n]
            sys.modules.update(before)
            sys.path[:] = path
    app.mkdir()
    release.start = start
    release.state = lambda **s: (app / "state.json").write_text(json.dumps(s))
    release.now = lambda: json.loads((app / "state.json").read_text())
    return release


def test_failed_start_rolls_back(home, store):
    home("1.0", "def main(argv): return 10")
    home("9.0", "def main(argv): raise RuntimeError('broken')")
    home.state(current="9.0", previous="1.0", good=False, tries=0)
    assert home.start() == 10 and home.now()["current"] == "1.0" and home.start() == 10
    assert update.check(FakeClient(manifest()), store, None) is None  # not offered again


def test_release_that_never_shows_its_page_is_given_up(home):
    home("1.0", "def main(argv): return 10")
    home("2.0", "def main(argv): return 20")
    home.state(current="2.0", previous="1.0", good=False, tries=0)
    assert [home.start(), home.start("status"), home.start(), home.start()] == [20, 20, 20, 10]


def test_damaged_release_rolls_back(home, store):
    home("1.0", "def main(argv): return 10")
    store.write("app/2.0/icestore.pyz", b"not a zip")
    home.state(current="2.0", previous="1.0", good=False, tries=0)
    assert home.start() == 10


def test_error_of_a_good_release_is_shown(home):
    home("1.0", "def main(argv): return 10")
    home("2.0", "def main(argv): raise RuntimeError('later')")
    home.state(current="2.0", previous="1.0", good=True, tries=0)
    with pytest.raises(RuntimeError):
        home.start()
    assert home.now()["current"] == "2.0"


def test_launcher_without_installation(home, capsys):
    assert home.start() == 1 and "not installed" in capsys.readouterr().out


def test_install_then_update_keeps_two_releases(store, tmp_path):
    archive = tmp_path / "download.pyz"
    archive.write_bytes(b"this")
    commands = tmp_path / "Documents" / "bin"
    store.write("app/0.0.1/icestore.pyz", b"old")
    store.write("app/0.0.0/icestore.pyz", b"older")
    store.write_json(update.STATE, {"current": "0.0.1"})
    folder = os.getcwd()
    update.install(store, archive, commands)
    assert os.getcwd() == folder
    assert (commands / "icestore").read_bytes().startswith(b"#!/usr/bin/env python3\n")
    state = store.read_json(update.STATE, None)
    assert (state["current"], state["previous"], state["good"]) == (icestore.__version__, "0.0.1", False)
    assert {p.name for p in store.path("app").iterdir()} == {"0.0.1", icestore.__version__, "state.json"}
    update.works(store)
    assert store.read_json(update.STATE, None)["good"]
    update.apply(FakeClient(b""), store, update.Manifest("9.0", hashlib.sha256(b"new").hexdigest(), 3))
    assert store.read_json(update.STATE, None) == {"current": "9.0", "previous": icestore.__version__, "good": False, "tries": 0}
    assert {p.name for p in store.path("app").iterdir()} == {"9.0", icestore.__version__, "state.json"}


@needs_wasm
def test_build_is_reproducible(tmp_path):
    a, b = build_release.build(tmp_path / "a"), build_release.build(tmp_path / "b")
    assert a.read_bytes() == b.read_bytes()
    build_release.sign(a, SEED)
    m, ios = update.read_manifest((tmp_path / "a/manifest.json").read_bytes(), (tmp_path / "a/manifest.sig").read_bytes(), KEY)
    assert (m.version, m.size, ios) == (icestore.__version__, a.stat().st_size, (17, 4))


@needs_wasm
def test_release_contains_no_apple_library():
    for name, data in build_release.contents().items():
        assert "coreadi-" not in name.lower() and hashlib.sha256(data).hexdigest() != coreadi.LIBRARY_SHA256
        assert data[:4] not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"), name
        assert str(ROOT.parent).encode() not in data, name


@needs_wasm
def test_release_installs_and_runs_from_its_archive(tmp_path):
    """As in a-Shell: the downloaded file is started, then the command it installed."""
    archive = build_release.build(tmp_path)
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "TERM_PROGRAM": "a-Shell"}
    env.pop("PYTHONPATH", None)
    first = subprocess.Popen([sys.executable, str(archive)], cwd=tmp_path, env=env, stdout=subprocess.PIPE, text=True)
    command = [sys.executable, str(tmp_path / "Documents" / "bin" / "icestore")]

    def run(*argv):
        return subprocess.run(command + list(argv), cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    try:
        for line in first.stdout:
            if "is running" in line:
                break
        assert "is running" in run("status").stdout
        assert "is stopped" in run("stop").stdout
        assert first.wait(15) == 0
        assert "not running" in run("status").stdout
        assert "Icestore ended" in run("log").stdout
    finally:
        first.kill()
        first.stdout.close()
