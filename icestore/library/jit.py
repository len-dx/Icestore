"""Opens apps with JIT, and goes on answering those that ask for their memory while they run."""

import threading
import time
from typing import TYPE_CHECKING

from icestore.core import log
from icestore.core.tasks import DeviceError, Task, UserError
from icestore.device import ddi, debug, jit
from icestore.device.debug import Debugger
from icestore.device.service import developer_mode
from icestore.device.session import Session
from icestore.sign.ipa import Ipa

from .connection import Connection
from .registry import Installed

if TYPE_CHECKING:
    from icestore.app import App

NEW_SERVICES = 15  # seconds until the device offers what came with the image


class JitPart:
    def __init__(self, app: "App"):
        self._app = app
        self._lock = threading.Condition()
        self._served: dict[int, str] = {}  # process -> name

    def state(self) -> list[str]:
        """The apps that need Icestore while they run."""
        with self._lock:
            return sorted(self._served.values())

    def wait(self) -> None:
        with self._lock:
            while self._served:
                self._lock.wait(1)  # with a limit, so that Ctrl-C works

    def open(self, task: Task, record: Installed, arguments: list[str] = (), name: str = "",
             always: bool = False) -> dict:
        """`always`: the app asks for memory although its own code does not show it."""
        app, name = self._app, name or record.name
        app.host.keep_running(True)  # the opened app is in front from here on
        try:
            with Connection(app, task) as connection:
                session = self._ready(task, connection)
                mode = record.more.get("jit_mode", "auto")
                stays = jit.answers(session.properties) and mode != "detach" and (
                    always or mode == "keep" or self._asks(task, record))
                task.step("open", "Opening %s" % name)
                process = debug.launch(session, record.identifier, stays, list(arguments))
                d = Debugger.open(session)
                try:
                    d.attach(process)
                    if not stays:
                        d.detach()
                except BaseException:
                    d.close()
                    raise
                if not stays:
                    d.close()
                    text = "%s is open with JIT." % name
                    if jit.answers(session.properties) and mode != "detach":
                        text += "\nThis app does not ask for memory the way this device needs it, so JIT may not work in " \
                                "it. Look for a newer version of the app."
                    return {"text": text}
                self._serve(connection.hand_over(), d, process, name)
                return {"text": "%s is open with JIT. Leave Icestore open in the background while you use it." % name}
        finally:
            self._rest()

    def _asks(self, task: Task, record: Installed) -> bool:
        path = self._app.library.shelf.path(record.ipa)
        if not path:
            return True  # staying attached for nothing does less harm than not answering
        task.step("look", "Looking how %s asks for JIT" % record.name)
        with Ipa(path) as ipa:
            return jit.asks(ipa)

    # what goes on after the task

    def _serve(self, session: Session, d: Debugger, process: int, name: str) -> None:
        def work() -> None:
            try:
                log.line("jit: %s %s" % (name, "needs nothing more" if jit.serve(d) else "ended"))
            except DeviceError as e:
                log.line("jit: %s is not answered any more: %s" % (name, e))
            finally:
                d.close()
                session.close()
                with self._lock:
                    del self._served[process]
                    self._lock.notify_all()
                self._rest()
        with self._lock:
            self._served[process] = name
        threading.Thread(target=work, name="jit", daemon=True).start()

    def _rest(self) -> None:
        with self._lock:
            if not self._served:
                self._app.host.keep_running(False)

    # the developer image

    def _ready(self, task: Task, connection: Connection) -> Session:
        """A session that offers the debugger."""
        app, session = self._app, connection.for_device()
        if debug.DEBUGGER in session.services:
            return session
        if developer_mode(session) is False:
            raise UserError("Developer Mode is off. Turn it on in Settings, Privacy & Security, Developer Mode.")
        image = ddi.for_ios(app.store, _version(session))
        if not image.installed(session):
            try:
                self._install(task, connection, image)
            except ddi.DdiError as e:
                log.line("developer image: once more after %s" % e)
                image.forget()
                try:
                    self._install(task, connection, image)
                except ddi.DdiError as again:
                    log.line("developer image: %s" % again)
                    raise UserError("The device did not take Apple's developer image. Unlock it and try again. If that does "
                                    "not help, restart it.", "log") from again
        end = time.monotonic() + NEW_SERVICES
        while True:  # a session knows only what was there when it began
            connection.release()
            session = connection.for_device()
            if debug.DEBUGGER in session.services:
                return session
            if time.monotonic() > end:
                raise UserError("The device does not offer its debugger. Restart it and try again.", "log")
            time.sleep(1)

    def _install(self, task: Task, connection: Connection, image: ddi.Image) -> None:
        app = self._app
        if not (kept := image.kept()):
            connection.for_apple()
            task.step("image", "Downloading Apple's developer image (20 MB, only the first time)")
            image.download(app.client, task.progress)
            kept = image.kept()
            if not kept:
                raise ddi.BadImage("its files could not be read back")
        manifest, identity, files = kept
        facts = image.facts(connection.for_device(), identity)
        ticket = image.ticket(identity, facts)
        if not ticket:
            connection.for_apple()
            task.step("ticket", "Asking Apple to sign the developer image for this device")
            ticket = image.sign(app.client, manifest, identity, facts)
        session = connection.for_device()
        task.step("image-install", "Giving the developer image to the device")
        image.install(session, identity, files, ticket)


def _version(session: Session) -> tuple[int, ...] | None:
    try:
        return tuple(int(n) for n in str(session.properties.get("OSVersion")).split("."))
    except ValueError:
        return None
