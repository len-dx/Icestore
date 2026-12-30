"""Icestore on a computer, for development."""

import os
import platform
import sys
import webbrowser
from pathlib import Path

from icestore.anisette.engine import ProgramRunner
from icestore.core.store import Store

from .base import MainThread, dist


class DesktopHost:
    name, own_identifier = "desktop", ""

    def __init__(self):
        self.version = platform.platform()
        self.data_dir = Path(os.environ.get("ICESTORE_DATA") or Path.home() / ".icestore")
        self.main = MainThread()

    def show_page(self, url: str) -> bool:
        return webbrowser.open(url)

    open_url = show_page

    def copy(self, text: str) -> bool:
        return False  # the browser can do it itself

    def save(self, name: str, data: bytes | Path) -> str:
        store = Store(self.data_dir / "saved")
        store.write(name, data)
        return str(store.path(name))

    def progress(self, done: int, total: int, text: str) -> bool:
        return False

    def adi_runner(self, store: Store) -> ProgramRunner:
        return ProgramRunner([str(dist() / ("icestore-adi.exe" if sys.platform == "win32" else "icestore-adi"))])

    def ios_version(self) -> None:
        return None

    def keep_running(self, on: bool) -> None:
        pass

    def notify(self, title: str, text: str) -> bool:
        return False

    def remind(self, moments: list[tuple[float, str, str]]) -> None:
        pass

    def interfaces(self) -> str:
        return ""
