"""Finds newer versions in the sources and checks what was downloaded."""

import re
from dataclasses import dataclass

from icestore.core.tasks import Button, Cancelled, Question, Task
from icestore.sign.ipa import Summary

from .catalog import Catalog, SourceState
from .options import megabytes
from .registry import Installed
from .source import StoreApp, Version

EARLY = {"nightly": 0, "dev": 1, "pre": 2, "preview": 2, "a": 3, "alpha": 3, "b": 4, "beta": 4, "rc": 5}
# In this order: early words, nothing more, other words, numbers. So 1.0-beta < 1.0 < 1.0-fix < 1.0.1.
NOTHING = (6, 0, "")
ZERO = (8, 0, "")


@dataclass
class Update:
    app: Installed
    version: Version
    source: SourceState


def _parts(version: str) -> list[tuple[int, int, str]]:
    text = re.sub(r"^\s*v(er(sion)?)?[.\s]*(?=\d)", "", version.lower())
    parts = [(8, int(p), "") if p[0].isdigit() else (EARLY[p], 0, "") if p in EARLY else (7, 0, p)
             for p in re.findall(r"[0-9]{1,18}|[a-z]+", text)]
    while parts and parts[-1] == ZERO:  # 2.0 is 2
        parts.pop()
    return parts


def compare(a: str, b: str) -> int:
    """Below 0 when `a` is the older one, above when it is the newer one."""
    one, two = _parts(a), _parts(b)
    for i in range(max(len(one), len(two))):
        x, y = (p[i] if i < len(p) else None for p in (one, two))
        x = x or (ZERO if y[0] == 8 else NOTHING)
        y = y or (ZERO if x[0] == 8 else NOTHING)
        if x != y:
            return -1 if x < y else 1
    return 0


def is_early(version: str) -> bool:
    return any(p[0] < 6 for p in _parts(version))


def _system(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"[0-9]{1,6}", version))


def runs_on(v: Version, ios: tuple[int, ...] | None) -> bool:
    if not ios:
        return True
    top = _system(v.max_os)
    return _system(v.min_os) <= (*ios, 0, 0) and (not top or ios[:len(top)] <= top)


def newest(app: StoreApp, ios: tuple[int, ...] | None, early: bool) -> Version | None:
    best = None
    for v in app.versions:
        if runs_on(v, ios) and (early or not is_early(v.version)) and (
                not best or compare(v.version, best.version) > 0):
            best = v
    return best


def selected(app: StoreApp, ios, channel: str, early: bool) -> Version | None:
    if channel == "auto":
        return newest(app, ios, early)
    if channel == "stable":
        return newest(app, ios, False)
    candidates = [v for v in app.versions if runs_on(v, ios) and
                  (channel == "nightly" or not any(p[0] <= 1 for p in _parts(v.version)))]
    best = None
    for v in candidates:
        if not best or compare(v.version, best.version) > 0:
            best = v
    return best


def available(installed: list[Installed], catalog: Catalog, ios: tuple[int, ...] | None, prefs=None) -> list[Update]:
    """An app stays with the source it came from. One that came from a file, or whose source is gone, takes the
    first source that has a newer one."""
    result, there = [], {s.url for s in catalog.sources()}
    for a in installed:
        for o in catalog.offers(a.original):
            if a.source in there and o.source.url != a.source:
                continue
            pref = (prefs or {}).get(a.original, {})
            v = selected(o.app, ios, pref.get("channel", "auto"), is_early(a.more.get("source_version", a.version)) or o.app.beta)
            if v and v.version == pref.get("ignore"):
                continue
            if v and is_newer(v, a):
                result.append(Update(a, v, o.source))
                break
    return result


def is_newer(v: Version, a: Installed) -> bool:
    order = compare(v.version, a.more.get("source_version", a.version))
    build = a.more.get("source_build", a.build)
    if order == 0 and v.build and build:
        order = compare(v.build, build)
    # A nightly build often keeps its number; then the date tells.
    return order > 0 or order == 0 and 0 < a.released < v.date


def expected(app: StoreApp, v: Version) -> dict:
    """What the source promises, kept with the task."""
    return {"identifier": app.identifier, "version": v.version, "size": v.size, "sha256": v.sha256, "date": v.date}


def verify(task: Task, about: Summary, size: int, promised: dict) -> None:
    """A wrong checksum was refused before. The rest is the user's choice: many sources are careless."""
    wrong = []
    if about.identifier != promised["identifier"]:
        wrong.append(("Identifier", promised["identifier"], about.identifier))
    if compare(about.version, promised["version"]):
        wrong.append(("Version", promised["version"], about.version))
    if promised["size"] and abs(promised["size"] - size) > 0.02 * size:
        wrong.append(("Size", megabytes(promised["size"]), megabytes(size)))
    if not wrong:
        return
    lines = ["%s: the source says %s, the file is %s." % w for w in wrong]
    answer = task.ask(Question("This is not what the source promised", "%s: %s\nInstall it only if you trust the source."
                               % (about.name, "\n".join(lines)),
                               buttons=[Button("cancel", "Stop"), Button("ok", "Install it anyway", "danger")]))
    if answer["button"] != "ok":
        raise Cancelled
