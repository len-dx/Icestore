"""Puts the parts together and says what the page shows."""

import hashlib
import platform
import threading
import time

from . import __version__, update
from .account import AccountPart
from .anisette import coreadi
from .anisette.engine import Engine
from .anisette.midservice import MidService, https_send
from .anisette.provider import AnisetteError, Headers, LocalProvider, Provider
from .anisette.remote import RemoteProvider, check_address
from .apps import LibraryPart
from .core import log
from .core.net import Client
from .core.store import Store
from .core.tasks import Button, Cancelled, Field, Question, Task, Tasks, UserError
from .host import Host
from .library import install
from .library.jit import JitPart
from .library.transfer import TransferPart
from .shop import StorePart
from .thisdevice import DevicePart
from .web.api import Api

IDENTITY = "anisette.json"
REMOTE_IDENTITY = "anisette-remote.json"
SETTINGS = "settings.json"
RESTARTABLE = ("setup", "anisette", "anisette-source", "signin", "team", "signout", "export", "import",
               "vpn", "pair", "pairing-import", "pairing-export", "check", "remove", "clean", "source",
               "jit", "guests", "transfer-out", "transfer-in", "give-pairing", "give-certificate",
               "dashboard", "preferences", "install-defaults", "sources-export", "documents", "retain",
               "diagnostics", "jit-options", "inspect", "self-update")
NEW_CODE_AFTER = 90  # seconds; Apple's codes change every 30 to 60


class CurrentProvider:
    """The Anisette provider the user has chosen at the moment."""

    def __init__(self, app: "App"):
        self._app = app

    def headers(self) -> Headers:
        return self._app.anisette.headers()

    def resync(self, sim: bytes) -> Headers:
        return self._app.anisette.resync(sim)

    def new_identity(self) -> None:
        self._app.anisette.new_identity()


class App:
    def __init__(self, host: Host, store: Store, client: Client | None = None, page: bool = True):
        """`page`: False for a command that nobody watches. It leaves alone what another Icestore may be doing."""
        self.page = page
        self.host = host
        self.store = store
        self.client = client or Client("Icestore/" + __version__)
        self.tasks = Tasks(store)
        self.tasks.nobody_answers = not page
        self.stopping = threading.Event()
        self.ios = host.ios_version()
        self.address = ""  # where the page's server is, once it runs
        saved = store.read_json(SETTINGS, {})
        self.settings: dict = saved if isinstance(saved, dict) else {}
        self.settings_lock = threading.RLock()
        self.anisette = self._make_provider()
        self.provider = CurrentProvider(self)
        # Kept here because the page asks several times a second.
        self._library = store.path(coreadi.FILE_NAME).is_file()
        self._last: tuple[float, str] | None = None
        for t in self.tasks.interrupted():
            if page and t["kind"] in RESTARTABLE:  # nothing is lost by starting these again
                self.tasks.forget(t["id"])
        self.api = Api(self.tasks, self.state)
        self.api.route("POST", "anisette/setup")(lambda r: self.tasks.start("setup", {}, self.get_library).public())
        self.api.route("POST", "anisette/test")(lambda r: self.tasks.start("anisette", {}, self._test).public())
        self.api.route("POST", "anisette/reset")(lambda r: self.tasks.start("anisette", {}, self._reset).public())
        self.api.route("POST", "anisette/source")(
            lambda r: self.tasks.start("anisette-source", {}, self._choose_source).public())
        self.api.route("POST", "log/copy")(lambda r: {"copied": host.copy("\n".join(log.tail()))})
        self.api.route("POST", "stop")(lambda r: self.stopping.set())
        self.api.route("POST", "self-update")(lambda r: self.tasks.start("self-update", {}, self._update).public())
        self.account = AccountPart(self)
        self.device = DevicePart(self)
        self.jit = JitPart(self)
        self.library = LibraryPart(self)
        self.shop = StorePart(self)
        self.transfer = TransferPart(self)
        if page:
            install.finish_own(self)
        log.line("Icestore %s, %s %s, iOS %s, Python %s" % (
            __version__, host.name, host.version, ".".join(map(str, self.ios or ("?",))),
            platform.python_version()))

    def state(self) -> dict:
        return {"version": __version__, "native": bool(self.host.own_identifier),
                "can_update": bool(update.RELEASES and update.PUBLIC_KEY and self.host.name == "a-shell"),
                "setup": self.setup_state(), "accounts": self.account.state(),
                "device": self.device.state(), "apps": self.library.state(), "store": self.shop.state(),
                "jit": self.jit.state(), "anisette": {"registered": self._registered, "server": self._server}}

    def _update(self, task):
        if self.host.name != "a-shell" or not update.RELEASES or not update.PUBLIC_KEY:
            raise UserError("Signed release updates are not configured for this build.")
        if not self.store.path(update.APP, __version__, update.ARCHIVE).is_file():
            raise UserError("Install the current archive before updating.")
        task.step("check", "Checking the signed release manifest")
        try:
            release = update.check(self.client, self.store, self.ios)
            if not release:
                return {"text": "No newer compatible release found."}
            if task.ask(Question("Update Icestore to " + release.version + "?",
                    "The launcher keeps the current version for recovery.",
                    buttons=[Button("ok", "Update"), Button("cancel", "Cancel", "plain")]))["button"] != "ok":
                raise Cancelled
            task.step("download", "Downloading Icestore")
            update.apply(self.client, self.store, release, task.progress)
        except update.BadRelease:
            raise UserError("The release could not be verified.") from None
        return {"text": "Restart Icestore to use the update."}

    def set(self, name: str, value) -> None:
        with self.settings_lock:
            settings = {**self.settings, name: value}
            self.store.write_json(SETTINGS, settings)
            self.settings = settings

    @property
    def _server(self) -> str:
        """The Anisette server, or "" when this device makes it itself."""
        url = self.settings.get("anisette_server")
        return url if isinstance(url, str) else ""

    def _make_provider(self) -> Provider:
        store, service = self.store, MidService(https_send())
        name = REMOTE_IDENTITY if self._server else IDENTITY

        def load():
            return store.read(name)

        def save(data):
            store.write(name, data)
        if self._server:
            provider = RemoteProvider(self._server, service, load, save)
        else:
            provider = LocalProvider(Engine(self.host.adi_runner(store), store.path(coreadi.FILE_NAME),
                                            store.path("work")), service, load, save)
        self._registered = provider.identity.read() is not None
        return provider

    def _reset(self, task: Task) -> dict:
        answer = task.ask(Question("Reset Anisette?", "This removes the active Anisette registration. "
            "You may need to register again and sign in. Pairing and signing keys stay on this device.",
            buttons=[Button("cancel", "Cancel"), Button("reset", "Reset registration", "danger")]))
        if answer["button"] != "reset":
            raise Cancelled
        self.store.remove(REMOTE_IDENTITY if self._server else IDENTITY)
        self.anisette = self._make_provider()
        self._last = None
        return {"text": "Registration reset. Run Test Anisette to register again."}

    def _choose_source(self, task: Task) -> dict:
        url, why = self._server, ""
        while True:
            answer = task.ask(Question("Where should Anisette come from?", (why + "\n" + (
                "This device is the safest. A server helps if this device cannot do it: it stands in for your device "
                "towards Apple. It receives no Apple ID and no password, but you must trust whoever runs it.")).strip(), [
                Field("from", "Source", "choice", "server" if url else "device",
                      [("device", "This device"), ("server", "A server (V3)")]),
                Field("url", "Server address", "text", url)],
                [Button("ok", "Save"), Button("cancel", "Cancel", "plain")]))
            if answer["button"] != "ok":
                raise Cancelled
            url = answer["url"]
            try:
                url = check_address(url) if answer["from"] == "server" else ""
                break
            except ValueError as e:
                why = "%s." % e
        if url != self._server:
            self.store.remove(REMOTE_IDENTITY)  # another server cannot use it
            self.set("anisette_server", url)
            self.anisette = self._make_provider()
        return {"text": "Anisette comes from %s." % (url or "this device")}

    def setup_state(self) -> list[dict]:
        account = self.account.accounts.current()
        pending = account is not None and not account.team_id
        library = [] if self._server else [
            {"id": "library", "name": "Apple's library", "text": "Proves to Apple that a sign-in comes from a real machine.",
             "done": self._library, "button": "Download", "start": "anisette/setup"}]
        return library + [
            {"id": "register", "name": "This device", "text": "Registers it with Apple. No Apple ID is used.",
             "done": self._registered, "button": "Register", "start": "anisette/test"},
            {"id": "signin", "name": "Apple ID",
             "text": "Signed in. Check your developer team to finish setup." if pending else
                     "Signs your apps. A free one is enough.",
             "done": bool(account and account.team_id), "button": "Check team" if pending else "Sign in",
             "start": "team" if pending else "signin"},
        ] + self.device.setup_state()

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
        if not self._server:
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
