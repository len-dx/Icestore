"""Local, declarative panels. A panel cannot run code, use the network or inspect credentials."""

import json

from icestore.core.tasks import Button, Cancelled, Field, Question, UserError

PERMISSIONS = {"expiry": "Next expiration", "space": "Free storage", "updates": "Update count"}


def parse(data):
    try:
        item = json.loads(data)
        if not isinstance(item, dict) or set(item) != {"name", "permissions"}:
            raise ValueError
        name, keys = item["name"], item["permissions"]
        if not isinstance(name, str) or not name.strip() or len(name) > 40 or not name.isprintable():
            raise ValueError
        name.encode("utf-8")
        if not isinstance(keys, list) or not 1 <= len(keys) <= len(PERMISSIONS) or set(keys) - PERMISSIONS.keys():
            raise ValueError
        return name.strip(), list(dict.fromkeys(keys))
    except (ValueError, TypeError, RecursionError):
        raise UserError("Choose a panel JSON file with a name and permissions: expiry, space or updates.") from None


def configure(app, task, data):
    name, requested = parse(data)
    answer = task.ask(Question("Allow panel: " + name, "Choose what this local panel can display in My Apps. "
        "Saving replaces a panel of the same name.",
        [Field(k, PERMISSIONS[k], "check") for k in requested],
        [Button("save", "Save"), Button("cancel", "Cancel", "plain")]))
    if answer["button"] != "save":
        raise Cancelled
    allowed = [k for k in requested if answer[k] == "1"]
    if not allowed:
        raise UserError("Select at least one permission to enable this panel.")
    with app.settings_lock:
        panels = app.settings.get("panels", {})
        if len(panels) >= 8 and name not in panels:
            raise UserError("Remove a panel first. You can have up to eight.")
        app.set("panels", {**panels, name: allowed})
    return {"text": "Panel saved. Safe mode hides all panels."}


def state(app, records):
    panels = app.settings.get("panels", {})
    if not panels or app.settings.get("preferences", {}).get("safe") == "1":
        return []
    values = {}
    for key in {k for keys in panels.values() for k in keys}:
        if key == "expiry":
            values[key] = min((a.expires for a in records), default=0)
        elif key == "space":
            values[key] = app.store.free_bytes() // 10_000_000 * 10_000_000
        elif key == "updates":
            values[key] = len(app.shop.updates())
    return [{"name": name, "values": {k: values[k] for k in keys if k in values}} for name, keys in panels.items()]
