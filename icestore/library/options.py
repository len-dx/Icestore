"""How an app is to be changed. Kept as plain values, with files named by their place on the shelf."""

import json
import re

from icestore.core.tasks import Button, Cancelled, Field, Question, Task
from icestore.sign.ipa import Summary
from icestore.sign.signer import ICONS, Options

from .shelf import ID, Shelf

IDENTIFIER = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
TEXTS = ("name", "identifier")
CHECKS = ("increased_memory", "file_sharing", "lower_min_os")
DEFAULTS = "install_defaults"
METADATA = {"version": "Version", "build": "Build number", "minimum": "Minimum iOS version"}
FLAGS = {"UIRequiresFullScreen": "Require full screen", "UIStatusBarHidden": "Hide status bar",
         "UIViewControllerBasedStatusBarAppearance": "View controllers control status bar",
         "UISupportsDocumentBrowser": "Document browser", "UIApplicationSupportsIndirectInputEvents": "Indirect input"}
MODES = {"audio", "location", "voip", "fetch", "remote-notification", "processing", "bluetooth-central",
         "bluetooth-peripheral", "external-accessory", "nearby-interaction", "push-to-talk"}


def defaults(settings: dict) -> dict:
    saved = settings.get(DEFAULTS)
    if not isinstance(saved, dict):
        return {}
    return {"increased_memory": saved.get("increased_memory") is True,
            "file_sharing": saved.get("file_sharing") is True,
            "extensions": "drop" if saved.get("extensions") == "drop" else "keep",
            "single_app_id": saved.get("single_app_id") is not False}


def _common(d: dict, extensions: str = "") -> list[Field]:
    fields = []
    if extensions:
        now = "drop" if d.get("extensions") == "drop" else "own" if d.get("single_app_id") is False else "keep"
        fields.append(Field("extensions", extensions, "choice", now, [
            ("keep", "Keep with one App ID"), ("drop", "Remove extensions"), ("own", "Use separate App IDs")]))
    return fields + [
        Field("increased_memory", "Request more memory", "check", _bit(d.get("increased_memory"))),
        Field("file_sharing", "Show the app's documents in Files", "check", _bit(d.get("file_sharing")))]


def _extensions(choice: str) -> dict:
    return {"extensions": "drop" if choice == "drop" else "keep", "single_app_id": choice != "own"}


def ask_defaults(task: Task, current: dict) -> dict:
    answer = task.ask(Question(
        "Install defaults",
        "New apps start with these choices. You can change them before installing. "
        "Separate App IDs count toward your Apple account limit. Removing extensions disables features like widgets. "
        "More memory requests a higher memory limit and extended virtual addressing where Apple allows them.",
        _common(current, "Extensions"), [Button("save", "Save defaults"), Button("cancel", "Cancel", "plain")]))
    if answer["button"] != "save":
        raise Cancelled
    return {**_extensions(answer["extensions"]), "increased_memory": answer["increased_memory"] == "1",
            "file_sharing": answer["file_sharing"] == "1"}


def build(d: dict, shelf: Shelf) -> Options:
    """A file that is missing is left out."""
    icon = {int(width): path.read_bytes() for width, ident in (d.get("icon") or {}).items()
            if (path := shelf.path(ident))}
    return Options(
        extensions="drop" if d.get("extensions") == "drop" else "keep", single_app_id=d.get("single_app_id") is not False,
        icon=icon or None, libraries=[p for i in d.get("libraries") or [] if (p := shelf.path(i))],
        excluded=d.get("excluded", []), omit=d.get("omit", []),
        plist={k: v for k, v in (d.get("plist") or {}).items() if k in FLAGS and type(v) is bool},
        **{k: d.get(k, "") for k in (*METADATA, "documents", "background")},
        **{k: d.get(k) or None for k in TEXTS}, **{k: bool(d.get(k)) for k in CHECKS})


def ask(task: Task, app: Summary, d: dict, shelf: Shelf, accounts: list[tuple[str, str]], account: str, ios: tuple[int, ...] | None,
        note: str = "", button: str = "Install", settings=None) -> tuple[dict, str]:
    """What the user chose, and the Apple ID to sign with ("" when there is none yet)."""
    too_new = bool(ios) and _numbers(app.min_os) > ios
    why = note
    while True:
        presets = settings.settings.get("presets", {}) if settings else {}
        fields = _fields(app, d, shelf, accounts, account, too_new)
        if settings:
            known = settings.settings.get("known_ids", {})
            if known:
                fields.append(Field("reuse", "Registered App ID from Dashboard (select the same team)", "choice", "",
                                    [("", "Use identifier above"), *((ident, f"{ident} · {team}")
                                     for team, ids in known.items() for ident in ids)], more=True))
            fields.append(Field("save_as", "Save these settings as a preset (optional)", more=True))
            if presets:
                fields.append(Field("forget_preset", "Delete saved preset", "choice", "",
                                    [("", "Keep presets"), *((k, k) for k in sorted(presets))], more=True))
                fields.append(Field("preset", "Load a preset with Preview changes", "choice", "",
                                    [("", "Current choices"), *((k, k) for k in sorted(presets))], more=True))
        answer = task.ask(Question("Install %s?" % app.name, (why + "\n" + _about(app, too_new)).strip(),
                                   fields,
                                   [Button("ok", button), Button("preview", "Preview changes", "plain"),
                                    Button("export", "Export signed IPA", "plain"),
                                    Button("manual", "Sign with P12", "plain"), Button("cancel", "Cancel", "plain")]))
        if answer["button"] == "cancel":
            raise Cancelled
        if settings and answer.get("forget_preset") in presets:
            settings.set("presets", {k: v for k, v in presets.items() if k != answer["forget_preset"]})
            why = "Preset deleted. Review before continuing."
            continue
        if answer.get("reuse"):
            answer["identifier"] = answer["reuse"]
        try:
            d = _read(answer, d)
            d["excluded"] = [ident for i, ident in enumerate(app.extension_ids) if answer.get(f"skip{i}") == "1"]
        except ValueError as e:
            why, d = str(e), {**d, **{k: answer.get(k, "").strip() for k in TEXTS}}
            continue
        account = answer.get("account", account)
        if settings and (name := answer.get("save_as", "").strip()):
            if len(name) > 40 or len(presets) >= 30 and name not in presets:
                why = "Use up to 30 presets and 40 characters per name."
                continue
            keys = (*CHECKS, "background", "documents", "extensions", "single_app_id", "omit", "minimum", "plist")
            settings.set("presets", {**presets, name: {k: d[k] for k in keys if k in d}})
        if answer.get("preset") in presets:
            d.update(presets[answer["preset"]])
            why = "Preset applied. Review before continuing."
            continue
        if answer["button"] == "preview" or answer.get("reuse"):
            why = "Selected changes:\n" + "\n".join(f"{k.replace('_', ' ')}: {v}" for k, v in d.items()
                if v and k in (*METADATA, *CHECKS, *TEXTS, "background", "documents", "extensions", "excluded", "omit", "plist"))
            why += "\n%d added libraries · %s icon\n" % (len(d["libraries"]), "Custom" if d["icon"] else "Original")
            continue
        if answer["button"] == "export":
            task.args["export"] = True
        if answer["button"] == "manual":
            task.args["manual"] = True
        return d, account


def _about(app: Summary, too_new: bool) -> str:
    lines = ["Version %s, %s" % (app.version or "unknown", megabytes(app.size)), app.identifier]
    if too_new:
        lines.append("It wants iOS %s, which is newer than this device's. It may not work here." % app.min_os)
    if app.has_watch:
        lines.append("Its Apple Watch app is left out.")
    if app.permissions:
        lines.append("It can ask for: %s." % ", ".join(sorted(map(_words, app.permissions))))
        lines.extend(f"{_words(k)}: {v[:250]}" for k, v in list(app.permissions.items())[:20])
    if app.capabilities:
        lines.append("Original entitlements: " + ", ".join(app.capabilities[:30]))
    return "\n".join(lines)


def _fields(app: Summary, d: dict, shelf: Shelf, accounts: list[tuple[str, str]], account: str,
            too_new: bool) -> list[Field]:
    fields = []
    libraries = [(i, path.name) for i in d.get("libraries") or [] if (path := shelf.path(i))]
    if len(accounts) > 1:
        fields.append(Field("account", "Apple ID", "choice", account, accounts))
    fields += _common(d, "Extensions (%s)" % ", ".join(app.extensions[:6]) if app.extensions else "")
    fields += [Field(f"skip{i}", "Remove " + ident, "check", _bit(ident in d.get("excluded", [])), more=True)
               for i, ident in enumerate(app.extension_ids)]
    return fields + [
        Field("name", "Name", "text", d.get("name") or "", more=True),
        Field("identifier", "Identifier (reuse an App ID or install a second copy)", "text", d.get("identifier") or "", more=True),
        *[Field(k, label + " (optional)", "text", d.get(k, ""), more=True) for k, label in METADATA.items()],
        Field("documents", "Open documents in place", "choice", d.get("documents", ""),
              [("", "Follow app or file sharing"), ("on", "Enable"), ("off", "Disable")], more=True),
        Field("background", "Background modes (comma-separated, e.g. audio,fetch; none to remove)", "text",
              d.get("background", ""), more=True),
        Field("omit", "Remove entitlements (comma-separated keys)", "text", ",".join(d.get("omit", [])), more=True),
        *[Field(k, label, "choice", {True: "on", False: "off"}.get(d.get("plist", {}).get(k), ""),
                [("", "Keep original"), ("on", "Enable"), ("off", "Disable")], more=True)
          for k, label in FLAGS.items()],
        Field("icon", "Icon", "icon", json.dumps(d["icon"]) if d.get("icon") else "", more=True),
        Field("libraries", "Added libraries (.dylib)", "files", ",".join(i for i, _ in libraries), libraries,
              more=True),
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
    for k, label in METADATA.items():
        d[k] = answer.get(k, "").strip()
        if d[k] and not re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,9}){0,2}", d[k]):
            raise ValueError(label + " must contain one to three numbers separated by dots.")
    d["documents"] = answer.get("documents", "")
    d["plist"] = {key: answer[key] == "on" for key in FLAGS if answer.get(key) in ("on", "off")}
    modes = list(dict.fromkeys(x.strip() for x in answer.get("background", "").split(",") if x.strip()))
    if modes != ["none"] and set(modes) - MODES:
        raise ValueError("Choose background modes from: " + ", ".join(sorted(MODES)))
    d["background"] = ",".join(modes)
    d["omit"] = [x.strip() for x in answer.get("omit", "").split(",") if x.strip()]
    if any(not re.fullmatch(r"[a-zA-Z0-9.-]+", k) or k in (
            "application-identifier", "com.apple.developer.team-identifier", "keychain-access-groups")
            for k in d["omit"]):
        raise ValueError("Use optional entitlement names only. Signing identifiers must stay.")
    if "extensions" in answer:
        d |= _extensions(answer["extensions"])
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
