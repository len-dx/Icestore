import subprocess
import threading
import time

import pytest

from icestore.anisette.engine import AdiError
from icestore.core.store import Store
from icestore.host import ashell
from icestore.host.ashell import AShellHost, one_word
from icestore.host.base import MainThread, Stuck


class Commands:
    """Stands in for a-Shell's commands: what each does when it is run."""

    def __init__(self, **does):
        self.does, self.ran = does, []

    def __call__(self, args, cwd=None, input=None, **more):
        self.ran.append((args, input))
        code = self.does[args[0]](cwd)
        return subprocess.CompletedProcess(args, code or 0, b"", b"said")


def answers(folder):
    (folder / "response.json").write_text('{"ok": true}')


def fails(folder):
    return 1


def damaged(folder):
    (folder / "response.json").write_text('{"ok"')


def missing(folder):
    raise FileNotFoundError("no such command")


def hangs(folder):
    raise subprocess.TimeoutExpired("x", 1)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    monkeypatch.setenv("APPVERSION", "1")
    monkeypatch.setattr(ashell, "built", lambda name: b"wasm")
    folder = tmp_path / "work"
    folder.mkdir()
    store = Store(tmp_path / "data")

    def go(**does):
        commands = Commands(**does)
        monkeypatch.setattr(subprocess, "run", commands)
        (folder / "response.json").unlink(missing_ok=True)
        AShellHost().adi_runner(store).run(folder, 120)
        return [args[0] for args, _ in commands.ran]
    return go


@pytest.mark.parametrize("bad", [fails, damaged, missing, hangs])
def test_runner_falls_back_to_next_command(rig, bad):
    assert rig(wasm3=bad, wasmkit=answers) == ["wasm3", "wasmkit"]
    assert rig(wasm3=bad, wasmkit=answers) == ["wasmkit"]
    assert rig(wasm3=answers, wasmkit=bad) == ["wasmkit", "wasm3"]


def test_runner_choice_forgotten_on_new_ashell_version(rig, monkeypatch):
    rig(wasm3=fails, wasmkit=answers)
    monkeypatch.setenv("APPVERSION", "2")
    assert rig(wasm3=answers) == ["wasm3"]


def test_no_runner_works(rig):
    with pytest.raises(AdiError) as e:
        rig(wasm3=fails, wasmkit=fails, wasm=missing)
    assert e.value.kind == "fault"


def test_url_with_spaces_or_quotes_is_encoded(monkeypatch):
    commands = Commands(openurl=lambda f: 0)
    monkeypatch.setattr(subprocess, "run", commands)
    assert AShellHost().open_url("app://x?a=1&b='q\" z;$(c)`%20")
    assert commands.ran[0][0] == ["openurl", "app://x?a=1&b=%27q%22%20z%3B%24%28c%29%60%20"]
    assert one_word("http://127.0.0.1:5/aB-_9/#apps") == "http://127.0.0.1:5/aB-_9/#apps"


def test_copy_is_cut_to_what_a_pipe_holds(monkeypatch):
    commands = Commands(pbcopy=lambda f: 0)
    monkeypatch.setattr(subprocess, "run", commands)
    assert AShellHost().copy("\u00e9" * 100_000)
    data = commands.ran[0][1]
    assert len(data) <= 30_000 and set(data.decode()) == {"\u00e9"}


def from_other_thread(work):
    out = []

    def run():
        try:
            out.append(work())
        except BaseException as e:
            out.append(e)
    t = threading.Thread(target=run)
    t.start()
    return t, out


def test_hanging_command_does_not_stop_later_work():
    main, stop, release, seen = MainThread(), threading.Event(), threading.Event(), []
    started = threading.Event()

    def others():
        started.wait(5)
        seen.append(main.call(threading.current_thread, 5))
        try:
            main.call(lambda: release.wait(10), 0.2)
        except Stuck as e:
            seen.append(e)
        seen.append(main.call(threading.current_thread, 5))
        release.set()
        time.sleep(0.1)
        seen.append(main.call(threading.current_thread, 5))
        stop.set()
    t, out = from_other_thread(others)
    main.loop(stop, started.set)
    t.join(5)
    here = threading.main_thread()
    assert out == [None] and seen[0] is here and isinstance(seen[1], Stuck) and seen[2] is not here and seen[3] is here


def test_error_reaches_the_caller():
    t, out = from_other_thread(lambda: MainThread().call(lambda: 1 / 0, 5))
    t.join(5)
    assert isinstance(out[0], ZeroDivisionError)
