"""Icestore as an app of its own, see ios/. The app does what only an app can; it is asked in JSON through one function."""

import base64
import json
import threading
from pathlib import Path

from icestore.anisette.engine import AdiError
from icestore.core import log
from icestore.core.linked import Function, LinkedError
from icestore.core.store import Store
from icestore.core.tasks import UserError

from .awake import Sound
from .base import MainThread

ROOM = 1 << 18
ADI_ROOM = 32 << 20


class NativeHost:
    name = "Icestore app"

    def __init__(self):
        self._app = Function("ice_app")
        about = self._ask("about")
        self.version, self.own_identifier = about["version"], about["identifier"]
        self.data_dir, self._documents, self._bundle = (Path(about[k]) for k in ("data", "documents", "bundle"))
        self._ios = about["ios"]
        self.main = MainThread()
        self._sound = Sound()
        self._reminders = None

    def _ask(self, do: str, **more) -> dict:
        """Empty when it did not work."""
        try:
            return json.loads(self._app(data=json.dumps({"do": do, **more}).encode(), room=ROOM))
        except (LinkedError, ValueError) as e:
            log.line("app: %s: %s" % (do, e))
            return {}

    def _did(self, do: str, **more) -> bool:
        return self._ask(do, **more).get("ok") is True

    def own_profile(self) -> bytes:
        try:
            return (self._bundle / "embedded.mobileprovision").read_bytes()
        except OSError:
            return b""

    def lock_interface(self, enabled: bool):
        self._did("lock", enabled=enabled)

    def show_page(self, url: str) -> bool:
        return self._did("show", url=url)

    def open_url(self, url: str) -> bool:
        return self._did("open", url=url)

    def copy(self, text: str) -> bool:
        return self._did("copy", text=text[-100_000:])

    def save(self, name: str, data: bytes | Path) -> str:
        Store(self._documents).write(name, data)
        return "%s in the Files app, under On My iPhone, Icestore" % name

    def progress(self, done: int, total: int, text: str) -> bool:
        return False

    def keep_running(self, on: bool) -> None:
        self._sound.play(on)

    def notify(self, title: str, text: str) -> bool:
        return self._did("notify", title=title, text=text)

    def remind(self, moments: list[tuple[float, str, str]]) -> None:
        if moments != self._reminders and self._did(
                "remind", moments=[{"at": at, "title": title, "text": text} for at, title, text in moments]):
            self._reminders = moments

    def interfaces(self) -> str:
        return self._ask("interfaces").get("text", "")

    def ios_version(self) -> tuple[int, ...] | None:
        try:
            return tuple(int(n) for n in self._ios.split("."))
        except ValueError:
            return None

    def adi_runner(self, store: Store) -> "LinkedRunner":
        return LinkedRunner()


class LinkedRunner:
    """Runs icestore-adi inside the app. It cannot be stopped, but it counts its steps and gives up by itself."""

    def __init__(self, path: str | None = None):
        self._adi = Function("ice_adi", path=path)

    def run(self, folder: Path, timeout: float) -> None:
        request = json.loads((folder / "request.json").read_bytes())
        request["library"] = _b64(folder / "coreadi.bin")
        session = folder / "session.bin"
        if session.exists():
            request["saved"] = _b64(session)
        try:
            payload = json.dumps(request).encode()
            done = threading.Event()
            result = []

            def invoke():
                try:
                    result.append(self._adi(data=payload, room=ADI_ROOM))
                except Exception as e:
                    result.append(e)
                finally:
                    done.set()

            threading.Thread(target=invoke, daemon=True).start()
            if not done.wait(timeout):
                raise AdiError("fault", "Native operation timed out")
            if isinstance(result[0], Exception):
                raise result[0]
            answer = json.loads(result[0])
        except LinkedError as e:
            raise AdiError("fault", "icestore-adi stopped: %s" % e) from e
        if saved := answer.pop("saved", None):
            session.write_bytes(base64.b64decode(saved))
        (folder / "response.json").write_text(json.dumps(answer), encoding="ascii")


def _b64(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode()


def incoming(app, event):
    if "url" in event:
        return app.library.open(event["url"])
    folder = (app.host.data_dir / "Incoming").resolve()
    path = (folder / event["file"]).resolve()
    if path.parent != folder or path.suffix.lower() != ".ipa" or not path.is_file():
        raise UserError("Choose an IPA file in Files.")
    shelf = app.library
    return shelf.install(shelf.hold(shelf.shelf.add(path, path.name)))


def run():
    """Entry point on the interpreter thread. UIKit never waits for Python."""
    from icestore.app import App
    from icestore.web.server import Server

    host = NativeHost()
    store = Store(host.data_dir)
    log.keep_in(store.path("log.txt"))
    app = App(host, store)
    server = Server(app.api, store)
    url = server.start()
    app.address = server.address
    background = None
    previous = None
    try:
        if not host.show_page(url):
            raise RuntimeError("Cannot show Icestore")
        while not app.stopping.wait(0.35):
            event = host._ask("next")
            try:
                records = app.library.registry.all()
                active = next((t for t in app.tasks.active() if t.kind == "refresh"), None)
                count = sum(1 for a in records if active and (active.args.get("ids") is None or
                            a.identifier in active.args["ids"]))
                status = min((a.expires for a in records), default=0), count
                if status != previous:
                    host._did("status", expiry=status[0], count=count)
                    previous = status
                if "due" in event:
                    app.library.refresh(app.library.due())
                if "file" in event or "url" in event:
                    incoming(app, event)
                if "expire" in event and background and event["expire"] == background[0]:
                    background[1].cancel()
                    background = None
                if token := event.get("refresh"):
                    task = app.library.background() if not background else None
                    if task:
                        background = token, task
                    else:
                        host._did("finished", token=token, ok=True)
                if background and background[1].ended:
                    token, task = background
                    host._did("finished", token=token, ok=task.state == "done" and task.result["complete"])
                    background = None
            except Exception as e:
                log.line("native event: %s" % type(e).__name__)
                if "refresh" in event:
                    host._did("finished", token=event["refresh"], ok=False)
                    continue
                host._did("error", text=str(e) if isinstance(e, UserError) else "Icestore could not complete this request.")
    finally:
        for task in app.tasks.active():
            task.cancel()
        server.stop()
