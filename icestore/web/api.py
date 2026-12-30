"""What the page can ask for. The other parts add their own routes."""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from icestore.core import log
from icestore.core.tasks import Tasks, UserError


@dataclass
class Request:
    params: dict[str, str] = field(default_factory=dict)  # the {names} of the pattern
    query: dict[str, str] = field(default_factory=dict)
    json: dict = field(default_factory=dict)
    body_file: Path | None = None  # an upload; removed after the handler unless it moved it away
    data: bytes = field(default=b"", repr=False)


@dataclass
class File:
    """An answer that is a file to save."""

    path: Path
    name: str
    type: str = "application/octet-stream"


@dataclass
class Route:
    method: str
    pattern: re.Pattern
    call: Callable[[Request], object]
    upload: bool
    memory_limit: int = 0


class Missing(Exception):
    """There is no such thing (any more)."""


class Api:
    """`more_state` gives further parts of the state the page shows."""

    def __init__(self, tasks: Tasks, more_state: Callable[[], dict] = dict):
        self.tasks = tasks
        self.more_state = more_state
        self.routes: list[Route] = []
        self.route("GET", "state")(self._state)
        self.route("GET", "log")(lambda r: log.tail())
        self.route("POST", "tasks/{id}/answer")(self._answer)
        self.route("POST", "tasks/{id}/cancel")(self._cancel)
        self.route("POST", "interrupted/{id}/forget")(lambda r: self.tasks.forget(self._old(r)["id"]))

    def route(self, method: str, pattern: str, upload: bool = False, memory_limit: int = 0):
        """Registers a handler: `route("GET", "apps/{id}")`. What it returns is sent as JSON."""
        parts = [r"(?P<%s>[^/]+)" % p[1:-1] if p.startswith("{") else re.escape(p) for p in pattern.split("/")]

        def add(call):
            self.routes.append(Route(method, re.compile("/".join(parts)), call, upload, memory_limit))
            return call
        return add

    def find(self, method: str, path: str) -> tuple[Route, dict[str, str]] | None:
        for r in self.routes:
            if r.method == method and (m := r.pattern.fullmatch(path)):
                return r, m.groupdict()
        return None

    def _state(self, _: Request) -> dict:
        return {
            "tasks": [t.public() for t in self.tasks.recent()],
            "interrupted": [{**{k: t[k] for k in ("id", "kind", "stage")}, "name": t["keep"].get("name", "")} for t in self.tasks.interrupted()],
            **self.more_state(),
        }

    def _task(self, r: Request):
        task = self.tasks.get(r.params["id"])
        if not task:
            raise Missing
        return task

    def _old(self, r: Request) -> dict:
        for t in self.tasks.interrupted():
            if t["id"] == r.params["id"]:
                return t
        raise Missing

    def _answer(self, r: Request) -> dict:
        task, values = self._task(r), r.json.get("values")
        if not task.answer(str(r.json.get("question")), values if isinstance(values, dict) else {}):
            raise UserError("This question was already answered or needs another answer.")
        return task.public()

    def _cancel(self, r: Request) -> dict:
        task = self._task(r)
        task.cancel()
        return task.public()
