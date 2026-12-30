"""Work that takes a while, asks questions, and may be cut off by iOS at any moment.

A task saves its stage before starting on it, so after a restart Icestore knows what was under way."""

import secrets
import threading
import traceback
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Callable, Literal

from . import log
from .net import NetError
from .store import StorageFull, Store, is_full

FOLDER = "tasks"
KEEP_FINISHED = 20
MAX_ANSWER = 4096
SECRET_KINDS = ("password", "code")
UNKNOWN = "Something went wrong. The log has the details."
DEVICE = "The connection to the device failed. Check that the loopback VPN is on, then try again."


class Cancelled(Exception):
    pass


class UserError(Exception):
    """Shown to the user as it is. `action` names what the page offers to do about it."""

    def __init__(self, text: str, action: str | None = None):
        super().__init__(text)
        self.text = text
        self.action = action


class DeviceError(Exception):
    """Talking to the device failed. The user gets a general text, the log gets this one."""


@dataclass
class Field:
    name: str
    label: str
    # "icon" gives JSON {width: file}, "files" names separated by commas; both name files on the shelf
    kind: Literal["text", "email", "password", "code", "choice", "check", "icon", "files", "credentials"] = "text"
    value: str = ""
    options: list[tuple[str, str]] = field(default_factory=list)  # (value, label) of a choice
    more: bool = False  # shown only under "More options"


@dataclass
class Button:
    id: str
    label: str
    style: Literal["main", "plain", "danger"] = "main"


@dataclass
class Question:
    title: str
    text: str = ""
    fields: list[Field] = field(default_factory=list)
    buttons: list[Button] = field(default_factory=lambda: [Button("ok", "Continue")])
    id: str = field(default_factory=lambda: secrets.token_hex(8))


class Task:
    def __init__(self, owner: "Tasks", kind: str, args: dict, keep: dict | None = None):
        self.id = secrets.token_hex(8)
        self.kind = kind
        self.unattended = False  # nobody can answer now
        self.args = args
        self.keep = dict(keep or {})
        self.state: Literal["running", "asking", "done", "failed", "cancelled"] = "running"
        self.stage = "waiting"
        self.text = "Waiting for the current task to end"
        self.percent: int | None = None
        self.question: Question | None = None
        self.result = None
        self.error: dict | None = None
        self._owner = owner
        self._changed = threading.Condition()
        self._answer: dict | None = None
        self._stop = False

    # for the work itself

    def step(self, stage: str, text: str) -> None:
        """Call before the stage's work starts. `stage` and `keep` are on disk when this returns."""
        self.check()
        with self._changed:
            self.stage, self.text, self.percent = stage, text, None
        self._save()
        log.line("%s: %s" % (self.kind, stage))

    def progress(self, done: int, total: int | None) -> None:
        self.check()
        self.percent = min(100, done * 100 // total) if total else None

    def ask(self, question: Question, settled: Callable[[], bool] | None = None) -> dict:
        """Waits for the user. The answer holds every field's value, and "button". `settled` is asked every
        second: once it says yes the question goes away by itself and the answer is empty."""
        if self.unattended or self._owner.nobody_answers:
            raise UserError("Icestore needs you: %s. Open Icestore for that." % question.title.rstrip("."))
        with self._changed:
            self._check()
            self.question, self._answer, self.state = question, None, "asking"
        try:
            while True:
                with self._changed:
                    self._changed.wait_for(lambda: self._stop or self._answer is not None, 1 if settled else None)
                    self._check()
                    if self._answer is not None:
                        return self._answer
                if settled and settled():
                    return {}
        finally:
            with self._changed:
                self.question, self._answer, self.state = None, None, "running"

    def check(self) -> None:
        with self._changed:
            self._check()

    def _check(self) -> None:
        if self._stop:
            raise Cancelled

    # for the page

    def answer(self, question_id: str, values: dict) -> bool:
        """False when this question is not open (any more) or the values do not fit it."""
        with self._changed:
            q = self.question
            if not q or q.id != question_id or self._answer is not None or not isinstance(values, dict):
                return False
            answer = {}
            for f in q.fields:
                value = values.get(f.name, "")
                if not isinstance(value, str) or len(value) > MAX_ANSWER or \
                        f.kind == "choice" and value not in [v for v, _ in f.options]:
                    return False
                answer[f.name] = value
            answer["button"] = values.get("button", q.buttons[0].id)
            if answer["button"] not in [b.id for b in q.buttons]:
                return False
            for f in q.fields:
                if f.kind in SECRET_KINDS:
                    log.secret(answer[f.name])
            self._answer = answer
            self._changed.notify_all()
            return True

    def cancel(self) -> None:
        with self._changed:
            self._stop = True
            self._changed.notify_all()

    def wait(self, timeout: float | None = None) -> bool:
        """Whether the task has ended."""
        with self._changed:
            return self._changed.wait_for(lambda: self.ended, timeout)

    @property
    def ended(self) -> bool:
        return self.state in ("done", "failed", "cancelled")

    def public(self) -> dict:
        with self._changed:
            return {"id": self.id, "kind": self.kind, "state": self.state, "stage": self.stage, "text": self.text,
                    "percent": self.percent, "question": asdict(self.question) if self.question else None,
                    "result": self.result, "error": self.error}

    # life

    def _save(self) -> None:
        self._owner.store.write_json("%s/%s.json" % (FOLDER, self.id), {
            "id": self.id, "kind": self.kind, "args": self.args, "stage": self.stage, "keep": self.keep})

    def _run(self, work: Callable[["Task"], object]) -> None:
        state, result, error = "failed", None, None
        try:
            self._save()
            self._owner._take_turn(self)
            result = work(self)
            state = "done"
        except Cancelled:
            state = "cancelled"
        except UserError as e:
            error = {"text": e.text, "action": e.action}
        except StorageFull as e:
            error = {"text": str(e), "action": None}
        except NetError as e:
            log.line("%s: %s: %s" % (self.kind, e.kind, e))
            error = {"text": "The connection failed: %s." % e, "action": "log"}
        except DeviceError as e:
            log.line("%s: %s: %s" % (self.kind, type(e).__name__, e))
            error = {"text": DEVICE, "action": "log"}
        except Exception as e:
            log.line("%s failed: %s" % (self.kind, traceback.format_exc()))
            error = {"text": UNKNOWN, "action": "log"}
            if isinstance(e, OSError) and is_full(e):
                error = {"text": str(StorageFull()), "action": None}
        finally:
            self._owner._end_turn(self)
            self._owner.forget(self.id)
            log.line("%s: %s" % (self.kind, state))
            with self._changed:
                self.result, self.error, self.state = result, error, state
                self._changed.notify_all()


class Tasks:
    def __init__(self, store: Store):
        self.store = store
        self._tasks: dict[str, Task] = {}
        self._turns: deque[Task] = deque()
        self._lock = threading.Condition()
        self.nobody_answers = False  # there is no page, only a command
        self._old = self._left_over()

    def start(self, kind: str, args: dict, run: Callable[[Task], object], keep: dict | None = None,
              alone: bool = True, unattended: bool = False) -> Task:
        """`args` and `keep` go to disk: never put a password or code there. Tasks that use the
        device or Apple run one at a time (`alone`), in the order they came."""
        task = Task(self, kind, args, keep)
        task.unattended = unattended
        with self._lock:
            self._tasks[task.id] = task
            if alone:
                self._turns.append(task)
            for old in [t for t in self._tasks.values() if t.ended][:-KEEP_FINISHED]:
                del self._tasks[old.id]
        threading.Thread(target=task._run, args=(run,), name="task-" + kind, daemon=True).start()
        return task

    def get(self, task_id: str) -> Task | None:
        with self._lock:
            return self._tasks.get(task_id)

    def active(self) -> list[Task]:
        with self._lock:
            return [t for t in self._tasks.values() if not t.ended]

    def recent(self) -> list[Task]:
        with self._lock:
            return list(self._tasks.values())

    def interrupted(self) -> list[dict]:
        """Tasks an earlier run of Icestore did not finish: id, kind, args, stage, keep."""
        with self._lock:
            return list(self._old)

    def forget(self, task_id: str) -> None:
        """Drops what is on disk about a task."""
        with self._lock:
            self._old = [t for t in self._old if t["id"] != task_id]
        try:
            self.store.remove("%s/%s.json" % (FOLDER, task_id))
        except OSError as e:
            log.line("task file not removed: %s" % e)

    def _left_over(self) -> list[dict]:
        found = []
        folder = self.store.path(FOLDER)
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            saved = self.store.read_json("%s/%s" % (FOLDER, path.name), None)
            if isinstance(saved, dict) and saved.keys() >= {"id", "kind", "args", "stage", "keep"} and \
                    saved["id"] == path.stem and isinstance(saved["args"], dict) and isinstance(saved["keep"], dict):
                found.append(saved)
        return found

    def _take_turn(self, task: Task) -> None:
        with self._lock:
            while task in self._turns and self._turns[0] is not task:
                task.check()
                self._lock.wait(0.2)  # also notices a cancelled task
        task.check()

    def _end_turn(self, task: Task) -> None:
        with self._lock:
            if task in self._turns:
                self._turns.remove(task)
            self._lock.notify_all()
