"""Puts the parts together and says what the page shows."""

import hashlib
import platform
import threading
import time

from . import __version__
from .anisette import coreadi
from .anisette.engine import Engine
from .anisette.midservice import MidService, https_send
from .anisette.provider import AnisetteError, Headers, LocalProvider
from .core import log
from .core.net import Client
from .core.store import Store
from .core.tasks import Button, Cancelled, Question, Task, Tasks, UserError
from .host import Host
from .web.api import Api

IDENTITY = "anisette.json"
NEW_CODE_AFTER = 90  # seconds; Apple's codes change every 30 to 60


class App:
    def __init__(self, host: Host, store: Store, client: Client | None = None):
        self.host = host
        self.store = store
        self.client = client or Client("Icestore/" + __version__)
        self.tasks = Tasks(store)
        self.stopping = threading.Event()
        self.anisette = LocalProvider(
            Engine(host.adi_runner(store), store.path(coreadi.FILE_NAME), store.path("work")),
            MidService(https_send()), lambda: store.read(IDENTITY), lambda data: store.write(IDENTITY, data))
        # Kept here because the page asks several times a second.
        self._library = store.path(coreadi.FILE_NAME).is_file()
        self._registered = self.anisette.identity.read() is not None
        self._last: tuple[float, str] | None = None
        for t in self.tasks.interrupted():
            if t["kind"] in ("setup", "anisette"):  # nothing is lost by starting these again
                self.tasks.forget(t["id"])
        self.api = Api(self.tasks, self.state)
        self.api.route("POST", "anisette/setup")(lambda r: self.tasks.start("setup", {}, self.get_library).public())
        self.api.route("POST", "anisette/test")(lambda r: self.tasks.start("anisette", {}, self._test).public())
        self.api.route("POST", "log/copy")(lambda r: {"copied": host.copy("\n".join(log.tail()))})
        self.api.route("POST", "stop")(lambda r: self.stopping.set())
        log.line("Icestore %s, %s %s, iOS %s, Python %s" % (
            __version__, host.name, host.version, ".".join(map(str, host.ios_version() or ("?",))),
            platform.python_version()))

    def state(self) -> dict:
        return {"version": __version__, "anisette": {"registered": self._registered}, "setup": self.setup_state()}

    def setup_state(self) -> list[dict]:
        return [
            {"name": "Apple's library", "text": "Proves to Apple that a sign-in comes from a real machine.",
             "done": self._library, "button": "Download", "start": "anisette/setup"},
            {"name": "This device", "text": "Registers it with Apple. No Apple ID is used.",
             "done": self._registered, "button": "Register", "start": "anisette/test"},
        ]

    def get_library(self, task: Task) -> dict:
        """Asks before the first download."""
        if not self._library:
            answer = task.ask(Question(
                "Download Apple's library?",
                "Icestore needs one file from Apple's own iTunes download. It comes straight from Apple "
                "(3.5 MB) and stays on this device.",
                buttons=[Button("ok", "Download"), Button("no", "Not now", "plain")]))
            if answer["button"] != "ok":
                raise Cancelled
        task.step("library", "Getting Apple's library")
        try:
            coreadi.ensure(self.store.root, self.client.range)
        except coreadi.CoreAdiError as e:
            raise UserError("Apple's library could not be set up: %s." % e, "log") from e
        self._library = True
        return {"text": "Apple's library is ready."}

    def headers(self, task: Task) -> Headers:
        self.get_library(task)
        if not self._registered:
            task.step("register", "Registering this device with Apple")
        try:
            headers = self.anisette.headers()
        except AnisetteError as e:
            log.line("anisette: %s: %s" % (e.reason, e))
            if e.reason == "unsupported":
                raise UserError("Anisette cannot be made on this device. The log has the details.", "log") from e
            raise UserError(str(e), "log") from e
        self._registered = True
        return headers

    def _test(self, task: Task) -> dict:
        self.headers(task)
        task.step("test", "Making a code")
        start = time.monotonic()
        code = hashlib.sha256(self.headers(task).otp.encode()).hexdigest()
        took, now = time.monotonic() - start, time.time()
        text = "Anisette works. Making a code took %.1f seconds." % took
        last, self._last = self._last, (now, code)
        if last is None:
            text += "\nTest again in two minutes to see that the code changes."
        elif last[1] != code:
            text += "\nThe code is a new one, %d seconds after the last test." % (now - last[0])
        elif now - last[0] < NEW_CODE_AFTER:
            self._last = last
            text += "\nIt is still the last test's code. That is normal within a minute or so."
        else:
            log.line("anisette: the same code after %d seconds" % (now - last[0]))
            raise UserError("The code did not change after %d seconds, so Apple would refuse it." % (now - last[0]),
                            "log")
        log.line("anisette test: " + text)
        return {"text": text}
