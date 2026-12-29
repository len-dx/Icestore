"""The `icestore` command."""

import http.client
import json
import sys
import time
from pathlib import Path

import icestore

from . import __version__, update
from .app import App
from .core import log
from .core.store import StorageFull, Store
from .host import detect
from .web.server import Server

USAGE = """icestore          opens Icestore
icestore status   says whether it is running
icestore stop     ends it
icestore log      shows the log"""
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

    def ask(self, method: str, path: str):
        """What a running Icestore answers, or None."""
        if not self.port:
            return None
        home = "127.0.0.1:%d" % self.port
        connection = http.client.HTTPConnection(home, timeout=4)
        try:
            connection.request(method, "/%s/api/%s" % (self.key, path), headers={"Origin": "http://" + home})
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
    if command not in ("", "status", "stop", "log") or len(argv) > 1:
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
        elif version:
            print("Icestore is already running.")
            show(host, running.url)
        else:
            serve(host, store, running)
    except StorageFull as e:
        print(e)
        return 1
    return 0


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


def serve(host, store: Store, before: Running) -> None:
    log.keep_in(store.path(LOG))
    app = App(host, store)
    server = Server(app.api, store, before.port, before.key)
    url = server.start()
    app.address = server.address
    try:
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
