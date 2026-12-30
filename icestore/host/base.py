"""What Icestore needs from the app it runs in."""

import queue
import threading
from importlib import resources
from pathlib import Path
from typing import Callable, Protocol

from icestore.anisette.engine import Runner
from icestore.core.store import Store

WASM = "icestore-adi.wasm"


class Host(Protocol):
    name: str
    version: str
    data_dir: Path
    main: "MainThread"
    own_identifier: str  # of the app that is Icestore itself; "" in a-Shell

    def own_profile(self) -> bytes:
        """The profile the running app was signed with."""

    def show_page(self, url: str) -> bool: ...

    def open_url(self, url: str) -> bool:
        """Opens another app."""

    def copy(self, text: str) -> bool: ...

    def save(self, name: str, data: bytes | Path) -> str:
        """Puts a file where the user finds it. Returns the place in words."""

    def adi_runner(self, store: Store) -> Runner: ...

    def ios_version(self) -> tuple[int, ...] | None: ...

    def progress(self, done: int, total: int, text: str) -> bool:
        """Tells whoever runs a command how far it is. False when nobody wants to know."""

    def keep_running(self, on: bool) -> None:
        """While another app is in front, for as long as that app needs Icestore."""

    def notify(self, title: str, text: str) -> bool:
        """Shows this over the app that is in front. False where that is not possible."""

    def remind(self, moments: list[tuple[float, str, str]]) -> None:
        """Notifications for later, as (when, title, text), instead of those given before."""

    def interfaces(self) -> str:
        """What `ifconfig` prints; empty when that is not known."""


class Stuck(Exception):
    """A piece of work did not end in time. It may still be going on."""


class _Job:
    def __init__(self, work: Callable[[], object]):
        self.work = work
        self.ended = threading.Event()
        self.result = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.result = self.work()
        except BaseException as e:
            self.error = e
        self.ended.set()


class MainThread:
    """Runs work on the main thread, where a-Shell's commands know their window. Nobody waits longer
    than planned: a command that hangs there takes the main thread with it, but not Icestore, and
    later work gets threads of its own."""

    def __init__(self):
        self._jobs: queue.SimpleQueue[_Job] = queue.SimpleQueue()
        self._one = threading.Lock()
        self._looping = False
        self._hanging: _Job | None = None

    def call(self, work: Callable[[], object], timeout: float):
        if threading.current_thread() is threading.main_thread():
            return work()
        with self._one:
            job = _Job(work)
            if self._looping and (self._hanging is None or self._hanging.ended.is_set()):
                self._hanging = None
                self._jobs.put(job)
                on_main = True
            else:
                threading.Thread(target=job.run, name="command", daemon=True).start()
                on_main = False
            if not job.ended.wait(timeout):
                if on_main:
                    self._hanging = job
                raise Stuck("no answer after %d seconds" % timeout)
        if job.error:
            raise job.error
        return job.result

    def loop(self, stop: threading.Event, first: Callable[[], object]) -> None:
        """Does the work others hand over, until `stop` is set."""
        self._looping = True
        try:
            first()
            while not stop.is_set():
                try:
                    job = self._jobs.get(timeout=0.3)
                except queue.Empty:
                    continue
                job.run()
        finally:
            self._looping = False


def built(name: str) -> bytes:
    """A file that comes with a release, or was built into dist/ in the source folder."""
    inside = resources.files("icestore") / name
    if inside.is_file():
        return inside.read_bytes()
    return (dist() / name).read_bytes()


def dist() -> Path:
    return Path(__file__).resolve().parents[2] / "dist"
