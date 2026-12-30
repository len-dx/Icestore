"""Icestore inside a-Shell or a-Shell mini. Their commands are run with `subprocess`.

`timeout=` is not known to end a command that hangs there, so everything goes through MainThread."""

import json
import os
import plistlib
import re
import subprocess
from pathlib import Path
from urllib.parse import quote

from icestore.anisette.engine import AdiError
from icestore.core import log
from icestore.core.store import StorageFull, Store

from .awake import Sound
from .base import WASM, MainThread, Stuck, built

INTERPRETERS = ("wasm3", "wasmkit", "wasm")
CHOICE = "runner.json"
RUN_TIME = 30
MAX_COPY = 30_000  # more could fill the pipe and hang the command


def is_ashell() -> bool:
    return os.environ.get("TERM_PROGRAM") == "a-Shell" or os.environ.get("APPNAME", "").startswith("a-Shell")


def one_word(url: str) -> str:
    """a-Shell splits a command into words again and reads quotes in it."""
    return quote(url, "%/:?#[]@&+,=~")


class AShellHost:
    name, own_identifier = "a-shell", ""

    def __init__(self):
        self.version = os.environ.get("APPVERSION") or os.environ.get("TERM_PROGRAM_VERSION") or ""
        self.data_dir = Path.home() / "Documents" / ".icestore"
        self.main = MainThread()
        self._sound = Sound()

    def run(self, args: list[str], timeout: float, data: bytes | None = None,
            folder: Path | None = None) -> subprocess.CompletedProcess:
        """Raises Stuck or OSError."""
        given = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}

        def work():
            try:
                return subprocess.run(args, capture_output=True, timeout=timeout, cwd=folder, **given)
            except subprocess.TimeoutExpired as e:
                raise Stuck("no answer after %d seconds" % timeout) from e
        return self.main.call(work, timeout + 2)

    def _works(self, args: list[str], data: bytes | None = None) -> bool:
        try:
            return self.run(args, 10, data).returncode == 0
        except (Stuck, OSError) as e:
            log.line("%s: %s" % (args[0], e))
            return False

    def show_page(self, url: str) -> bool:
        return self._works(["internalbrowser", one_word(url)])

    def open_url(self, url: str) -> bool:
        return self._works(["openurl", one_word(url)])

    def copy(self, text: str) -> bool:
        return self._works(["pbcopy"], text.encode()[-MAX_COPY:].decode(errors="ignore").encode())

    def save(self, name: str, data: bytes | Path) -> str:
        Store(Path.home() / "Documents").write(name, data)
        return "%s in the Files app, under On My iPhone, a-Shell" % name

    def progress(self, done: int, total: int, text: str) -> bool:
        """For Shortcuts' Execute Long Command: iOS ends one that reports nothing."""
        words = re.sub(r"[^\w .,:%-]+", " ", text).split()[:20]
        return self._works(["progress", "%d/%d" % (done, total), *words])

    def keep_running(self, on: bool) -> None:
        self._sound.play(on)

    def notify(self, title: str, text: str) -> bool:
        return False

    def remind(self, moments: list[tuple[float, str, str]]) -> None:
        pass

    def interfaces(self) -> str:
        try:
            return self.run(["ifconfig"], 10).stdout.decode(errors="replace")
        except (Stuck, OSError) as e:
            log.line("ifconfig: %s" % e)
            return ""

    def adi_runner(self, store: Store) -> "WasmRunner":
        return WasmRunner(self, store)

    def ios_version(self) -> tuple[int, ...] | None:
        try:
            with open("/System/Library/CoreServices/SystemVersion.plist", "rb") as f:
                return tuple(int(n) for n in plistlib.load(f)["ProductVersion"].split("."))
        except (OSError, ValueError, KeyError, AttributeError, plistlib.InvalidFileException):
            return None


class WasmRunner:
    """Runs icestore-adi with the first of a-Shell's WebAssembly commands that gives an answer.
    A run has no effect besides its answer, so the next command can simply try again."""

    def __init__(self, host: AShellHost, store: Store):
        self.host = host
        self.store = store

    def run(self, folder: Path, timeout: float) -> None:
        try:
            (folder / WASM).write_bytes(built(WASM))
        except FileNotFoundError as e:
            raise AdiError("fault", "icestore-adi is missing from this copy of Icestore") from e
        last = self._last()
        for name in sorted(INTERPRETERS, key=lambda n: n != last):
            problem = self._try(name, folder, min(timeout, RUN_TIME))
            if problem is None:
                if name != last:
                    self._remember(name)
                return
            log.line("%s: %s" % (name, problem))
        raise AdiError("fault", "none of a-Shell's WebAssembly commands works")

    def _try(self, name: str, folder: Path, timeout: float) -> str | None:
        """What went wrong, or None."""
        try:
            done = self.host.run([name, WASM], timeout, folder=folder)
        except (Stuck, OSError) as e:
            return str(e)
        try:
            if "ok" in json.loads((folder / "response.json").read_bytes()):
                return None
        except (OSError, ValueError, TypeError):
            pass
        (folder / "response.json").unlink(missing_ok=True)
        said = (done.stderr or done.stdout or b"")[-200:].decode(errors="replace")
        return "no answer, exit code %s: %s" % (done.returncode, said)

    def _last(self) -> str | None:
        """What worked before in this version of a-Shell."""
        saved = self.store.read_json(CHOICE, None)
        if isinstance(saved, dict) and saved.get("version") == self.host.version:
            return saved.get("command")
        return None

    def _remember(self, name: str) -> None:
        try:
            self.store.write_json(CHOICE, {"version": self.host.version, "command": name})
        except (OSError, StorageFull) as e:
            log.line("runner not saved: %s" % e)
