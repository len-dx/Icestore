import errno
import os
import sys

import pytest

from icestore.core.store import StorageFull, Store


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")


def test_round_trip(store):
    assert store.read("a/b") is None and store.read_json("j", {"x": 1}) == {"x": 1}
    store.write("a/b", b"1")
    store.write("a/b", b"2")
    store.write_json("j", ["\u00e9"])
    assert store.read("a/b") == b"2" and store.read_json("j", None) == ["\u00e9"]
    store.remove("a/b")
    store.remove("a/b")
    assert store.read("a/b") is None and store.free_bytes() > 0


def test_write_is_atomic(store, monkeypatch):
    store.write("f", b"old")

    def stop(*a):
        raise KeyboardInterrupt
    monkeypatch.setattr(os, "replace", stop)
    with pytest.raises(KeyboardInterrupt):
        store.write("f", b"new")
    assert store.read("f") == b"old"
    assert [p.name for p in store.root.iterdir()] == ["f"]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such modes")
def test_private_mode_0600(store):
    store.write("f", b"x")
    assert store.path("f").stat().st_mode & 0o777 == 0o600


def test_no_space_raises_StorageFull(store, monkeypatch):
    store.write("f", b"old")

    def full(fd):
        raise OSError(errno.ENOSPC, "no space")
    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(StorageFull):
        store.write("f", b"new")
    assert store.read("f") == b"old" and len(list(store.root.iterdir())) == 1


@pytest.mark.parametrize("data", [b"{", b"\xff", b"", b"[" * 100000])
def test_damaged_json_returns_default_and_keeps_copy(store, data):
    store.write("j", data)
    assert store.read_json("j", 5) == 5
    assert store.read("j") is None and store.read("j.damaged") == data


@pytest.mark.parametrize("name", ["../x", "a/../../x", "a/../b", os.path.abspath("/x")])
def test_path_outside_root_refused(store, name):
    for call in (lambda: store.read(name), lambda: store.write(name, b""), lambda: store.remove(name)):
        with pytest.raises(ValueError):
            call()


def link(target, at):
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(target), str(at))
    else:
        at.symlink_to(target)


def test_remove_tree_does_not_follow_links(store, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    store.write("t/a/b", b"")
    link(outside, store.path("t") / "link")
    with pytest.raises(ValueError):
        store.path("t/link/keep")
    with pytest.raises(ValueError):
        store.remove_tree(store.root / "t" / "link" / "keep")
    store.remove_tree(store.path("t"))
    assert not store.path("t").exists() and (outside / "keep").exists()


def test_remove_tree_stays_inside(store, tmp_path):
    for path in (tmp_path, store.root, store.root / "..", store.root / "a" / ".." / ".."):
        with pytest.raises(ValueError):
            store.remove_tree(path)
    store.remove_tree(store.root / "missing")
