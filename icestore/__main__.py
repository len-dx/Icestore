"""The `icestore` command."""

import http.client
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Callable
from urllib.parse import quote

import icestore

from . import __version__, update
from .app import App
from .core import log
from .core.store import StorageFull, Store
from .core.tasks import UserError
from .host import detect
from .library.registry import Registry
from .web.server import Server

USAGE = """icestore                opens Icestore
icestore refresh        refreshes all apps and says in one line how it went
icestore refresh --if-under DAYS
                        only those that expire in less than DAYS days
icestore install FILE   installs an app
icestore open LINK      opens a link to a source or an app
icestore jit IDENTIFIER opens an installed app with JIT
icestore status         says whether it is running
icestore stop           ends it
icestore log            shows the log"""
REPORT_EVERY = 3  # seconds
RUNNING = "running.json"
LOG = "log.txt"


class Running:
    """Where the page is, or was the last time: the next run uses the same address if it can, so a
    page that is still open finds it again."""

    def __init__(self, store: Store):
        saved = store.read_json(RUNNING, None)
        try:
            self.port, self.key = int(saved["port"]), str(saved["key"])
        except (TypeError, KeyError, ValueError):
            self.port, self.key = 0, ""

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def ask(self, method: str, path: str, body=None, timeout: float = 4):
        """What a running Icestore answers, or None. `body`: a value for JSON, or an open file."""
        if not self.port:
            return None
        home = "127.0.0.1:%d" % self.port
        connection = http.client.HTTPConnection(home, timeout=timeout)
        try:
            headers = {"Origin": "http://" + home}
            if hasattr(body, "read"):
                headers["Content-Length"] = str(os.fstat(body.fileno()).st_size)
            elif body is not None:
                body = json.dumps(body).encode()
            connection.request(method, "/%s/api/%s" % (self.key, path), body, headers)
            reply = connection.getresponse()
            return json.loads(reply.read()) if reply.status == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            connection.close()

    def version(self) -> str | None:
        state = self.ask("GET", "state")
        return state.get("version") if isinstance(state, dict) else None


def main(argv: list[str]) -> int:
    command = argv[0] if argv else ""
    if command == "refresh" and (days := _days(argv[1:])) is not None:
        pass
    elif command == "install" and len(argv) == 2:
        if not Path(argv[1]).is_file():
            print("There is no file %s." % argv[1])
            return 1
    elif command in ("open", "jit") and len(argv) == 2:
        pass
    elif command not in ("", "status", "stop", "log") or len(argv) > 1:
        print(USAGE)
        return 2
    host = detect()
    try:
        store = Store(host.data_dir)
        running = Running(store)
        version = running.version()
        if command == "" and (archive := new_copy(host, store)):
            update.install(store, archive, host.data_dir.parent / "bin")
            print("Icestore %s is installed. From now on, type: icestore" % __version__)
            if version:
                stop(running)
                version = None
        if command == "log":
            print((store.read(LOG) or b"The log is empty.").decode("utf-8", "replace")[-20_000:])
        elif command == "status":
            print("Icestore %s is running." % version if version else "Icestore is not running.")
        elif command == "stop":
            if version:
                stop(running)
            print("Icestore is stopped." if version else "Icestore is not running.")
        elif command == "refresh":
            return refresh(host, store, running if version else None, days)
        elif command == "install":
            return install(host, store, running if version else None, Path(argv[1]))
        elif command == "jit":
            return jit(host, store, running if version else None, argv[1])
        elif command == "open" and version:
            if not running.ask("POST", "open", {"url": argv[1]}):
                print("Icestore cannot open this link.")
                return 1
            show(host, running.url)
        elif version:
            print("Icestore is already running.")
            show(host, running.url)
        else:
            serve(host, store, running, argv[1] if command == "open" else "")
    except StorageFull as e:
        print(e)
        return 1
    return 0


def _days(args: list[str]) -> float | None:
    """How soon an app has to expire; None when the arguments are wrong."""
    if not args:
        return float("inf")
    try:
        days = float(args[1]) if len(args) == 2 and args[0] == "--if-under" else -1
    except ValueError:
        return None
    return days if days > 0 else None


def refresh(host, store: Store, running: Running | None, days: float) -> int:
    apps = Registry(store).all()
    if not apps:
        print("There is no app to refresh yet.")
        return 1
    soon = [a.identifier for a in apps if a.expires - time.time() < days * 86400]
    if not soon:
        print("No app expires in less than %g days." % days)
        return 0
    if running:  # only one Icestore talks to the device at a time
        task = running.ask("POST", "refresh", {"ids": soon})
        return follow(host, lambda: _look(running, task)) if task else _lost()
    return here(host, store, lambda app: app.library.refresh(soon))


def install(host, store: Store, running: Running | None, path: Path) -> int:
    if not running:
        return here(host, store, lambda app: app.library.install_file(path))
    with open(path, "rb") as f:
        task = running.ask("POST", "ipas?name=" + quote(path.name, ""), f, 600)
    if not task:
        return _lost()
    print("Go on in Icestore: it asks about the app there.")
    return 0


def jit(host, store: Store, running: Running | None, identifier: str) -> int:
    if not running:
        return here(host, store, lambda app: app.library.jit(identifier), lambda app: app.jit.wait())
    task = running.ask("POST", "apps/%s/jit" % quote(identifier, ""), {})
    if not task:
        print("Icestore has not installed an app with the identifier %s." % identifier)
        return 1
    return follow(host, lambda: _look(running, task))


def _look(running: Running, task: dict) -> dict | None:
    state = running.ask("GET", "state")
    return next((t for t in state["tasks"] if t["id"] == task["id"]), None) if state else None


def _lost() -> int:
    print("Icestore did not answer. Open it and try again.")
    return 1


def here(host, store: Store, begin: Callable[[App], object], after: Callable[[App], None] = lambda app: None) -> int:
    """Does the work in this command, without a page. `after`: what has to end before the command may."""
    log.keep_in(store.path(LOG))
    app = App(host, store, page=False)
    try:
        task = begin(app)
    except UserError as e:
        print(e)
        return 1
    try:
        result = follow(host, task.public)
        after(app)
        return result
    except KeyboardInterrupt:
        task.cancel()
        task.wait(5)
        print("Stopped.")
        return 1


def follow(host, look: Callable[[], dict | None]) -> int:
    """Waits for a task, says how it ended, and meanwhile tells Shortcuts that it goes on."""
    ended, last, started = threading.Event(), [], time.monotonic()

    def watch() -> None:
        missed, told = 0, 0.0
        try:
            while missed < 5:
                now = look()
                missed = 0 if now else missed + 1
                if now:
                    last[:] = [now]
                    if now["state"] != "running":
                        return
                    if time.monotonic() - told > REPORT_EVERY:
                        told = time.monotonic()
                        took = told - started  # nobody knows how much is left, so this only has to grow
                        host.main.call(lambda: host.progress(int(1000 * took / (took + 60)), 1000, now["text"]), 15)
                time.sleep(0.2)
            last.clear()
        except Exception as e:
            log.line("command: %s: %s" % (type(e).__name__, e))
        finally:
            ended.set()
    threading.Thread(target=watch, name="watch", daemon=True).start()
    host.main.loop(ended, lambda: None)
    end = last[0] if last else {}
    if end.get("state") == "done":
        print(end["result"]["text"].replace("\n", " "))
        return 0 if end["result"].get("complete", True) else 1
    if end.get("state") == "asking":
        print("Icestore needs you: %s. Open Icestore for that." % end["question"]["title"].rstrip("."))
    elif end.get("error"):
        print(end["error"]["text"].replace("\n", " "))
    else:
        return _lost()
    return 1


def new_copy(host, store: Store) -> Path | None:
    """The file this runs from, if it is a downloaded one that a-Shell does not know as a command yet."""
    archive = getattr(icestore.__loader__, "archive", None)
    if host.name != "a-shell" or not archive:
        return None
    archive = Path(archive).resolve()
    return None if archive.is_relative_to(store.path(update.APP)) else archive


def stop(running: Running) -> None:
    running.ask("POST", "stop")
    end = time.monotonic() + 5
    while running.version() and time.monotonic() < end:
        time.sleep(0.2)


def show(host, url: str) -> None:
    if not host.show_page(url):
        print("Open this address in a browser:\n" + url)


def serve(host, store: Store, before: Running, link: str = "") -> None:
    log.keep_in(store.path(LOG))
    app = App(host, store)
    server = Server(app.api, store, before.port, before.key)
    url = server.start()
    app.address = server.address
    try:
        if link:
            try:
                app.library.open(link)
            except UserError as e:
                print(e)
        store.write_json(RUNNING, {"port": server.port, "key": server.key})
        update.works(store)
        print("Icestore %s is running. Keep this window open; Ctrl-C ends it." % __version__, flush=True)
        host.main.loop(app.stopping, lambda: show(host, url))
    except KeyboardInterrupt:
        pass
    finally:
        for task in app.tasks.active():
            task.cancel()
        server.stop()
        log.line("Icestore ended")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
