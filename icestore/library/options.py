"""How an app is to be changed. Kept as plain values, with files named by their place on the shelf."""

import json
import re

from icestore.core.tasks import Button, Cancelled, Field, Question, Task
from icestore.sign.ipa import Summary
from icestore.sign.signer import ICONS, Options

from .shelf import ID, Shelf

IDENTIFIER = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
TEXTS = ("name", "identifier")
CHECKS = ("file_sharing", "lower_min_os")
MEMORY_OPTIONS = ("increased_memory", "extended_virtual_addressing")


def memory_preferences(settings: dict) -> dict[str, bool]:
    return {key: settings.get(key) is True for key in MEMORY_OPTIONS}


def build(d: dict, shelf: Shelf, memory: dict | None = None) -> Options:
    """A file that is missing is left out."""
    icon = {int(width): path.read_bytes() for width, ident in (d.get("icon") or {}).items()
            if (path := shelf.path(ident))}
    selected = memory or {}
    return Options(
        extensions="drop" if d.get("extensions") == "drop" else "keep", single_app_id=d.get("single_app_id") is not False,
        icon=icon or None, libraries=[p for i in d.get("libraries") or [] if (p := shelf.path(i))],
        increased_memory=selected.get("increased_memory") is True,
        extended_virtual_addressing=selected.get("extended_virtual_addressing") is True,
        **{k: d.get(k) or None for k in TEXTS}, **{k: bool(d.get(k)) for k in CHECKS})


def ask(task: Task, app: Summary, d: dict, shelf: Shelf, accounts: list[tuple[str, str]], account: str, ios: tuple[int, ...] | None,
        note: str = "", button: str = "Install") -> tuple[dict, str]:
    """What the user chose, and the Apple ID to sign with ("" when there is none yet)."""
    too_new = bool(ios) and _numbers(app.min_os) > ios
    why = note
    while True:
        answer = task.ask(Question("Install %s?" % app.name, (why + "\n" + _about(app, too_new)).strip(),
                                   _fields(app, d, shelf, accounts, account, too_new),
                                   [Button("ok", button), Button("cancel", "Cancel", "plain")]))
        if answer["button"] != "ok":
            raise Cancelled
        try:
            d = _read(answer, d)
        except ValueError as e:
            why, d = str(e), {**d, **{k: answer.get(k, "").strip() for k in TEXTS}}
            continue
        return d, answer.get("account", account)


def _about(app: Summary, too_new: bool) -> str:
    lines = ["Version %s, %s" % (app.version or "unknown", megabytes(app.size)), app.identifier]
    if too_new:
        lines.append("It wants iOS %s, which is newer than this device's. It may not work here." % app.min_os)
    if app.has_watch:
        lines.append("Its Apple Watch app is left out.")
    if app.permissions:
        lines.append("It can ask for: %s." % ", ".join(sorted(map(_words, app.permissions))))
    return "\n".join(lines)


def _fields(app: Summary, d: dict, shelf: Shelf, accounts: list[tuple[str, str]], account: str,
            too_new: bool) -> list[Field]:
    fields = []
    libraries = [(i, path.name) for i in d.get("libraries") or [] if (path := shelf.path(i))]
    if len(accounts) > 1:
        fields.append(Field("account", "Apple ID", "choice", account, accounts))
    if app.extensions:
        now = "drop" if d.get("extensions") == "drop" else "own" if d.get("single_app_id") is False else "keep"
        fields.append(Field("extensions", "Extensions (%s)" % ", ".join(app.extensions[:6]), "choice", now, [
            ("keep", "Keep them"), ("drop", "Leave them out"), ("own", "Keep them, each with its own App ID")]))
    return fields + [
        Field("name", "Name", "text", d.get("name") or "", more=True),
        Field("identifier", "Identifier (lets you install a second copy)", "text", d.get("identifier") or "", more=True),
        Field("icon", "Icon", "icon", json.dumps(d["icon"]) if d.get("icon") else "", more=True),
        Field("libraries", "Added libraries (.dylib)", "files", ",".join(i for i, _ in libraries), libraries,
              more=True),
        Field("file_sharing", "Show the app's documents in Files", "check", _bit(d.get("file_sharing")), more=True),
        Field("lower_min_os", "Install although it wants a newer iOS", "check",
              _bit(d.get("lower_min_os", too_new)), more=True)]


def _read(answer: dict, old: dict) -> dict:
    """Raises ValueError with what is wrong."""
    d = {**old, **{k: answer[k] == "1" for k in CHECKS}, **{k: answer[k].strip() for k in TEXTS}}
    if d["identifier"] and (not IDENTIFIER.fullmatch(d["identifier"]) or len(d["identifier"]) > 150):
        raise ValueError("The identifier needs at least two parts of letters, digits and hyphens with a dot between them, "
                         "such as com.example.app.")
    if len(d["name"]) > 100:
        raise ValueError("The name is too long.")
    if "extensions" in answer:
        d |= {"extensions": "drop" if answer["extensions"] == "drop" else "keep", "single_app_id": answer["extensions"] != "own"}
    try:
        icon = json.loads(answer["icon"] or "{}")
        d["icon"] = {str(int(w)): i for w, i in icon.items() if int(w) in ICONS and ID.fullmatch(i)}
    except (ValueError, TypeError, AttributeError):
        raise ValueError("The icon could not be read.") from None
    d["libraries"] = [i for i in answer["libraries"].split(",") if ID.fullmatch(i)]
    return d


def _bit(on) -> str:
    return "1" if on else ""


def _words(name: str) -> str:
    """PhotoLibraryAdd -> photo library add"""
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name).lower()


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version))


def megabytes(size: int) -> str:
    return "%.1f GB" % (size / 1e9) if size >= 1e9 else "%.0f MB" % max(1, size / 1e6)
