#!/usr/bin/env python3
"""Icestore's command. It is copied to ~/Documents/bin/icestore and starts the installed release.
A new release that did not get as far as showing its page is given up for the one before."""

import json
import os
import sys
import zipfile
from pathlib import Path

APP = Path.home() / "Documents" / ".icestore" / "app"
TRIES = 2  # iOS may have ended the first one


def load():
    try:
        state = json.loads((APP / "state.json").read_bytes())
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def save(state):
    part = APP / "state.json.part"
    part.write_text(json.dumps(state))
    os.replace(part, APP / "state.json")


def go_back(state):
    print("Icestore %s did not start. Going back to %s." % (state["current"], state["previous"]))
    state = {"current": state["previous"], "previous": None, "good": True, "tries": 0, "bad": state["current"]}
    save(state)
    return state


def run(version, argv):
    archive = APP / str(version) / "icestore.pyz"
    if not zipfile.is_zipfile(archive):
        raise ImportError("%s is missing or damaged" % archive)
    sys.path.insert(0, str(archive))
    try:
        from icestore.__main__ import main
        return main(argv)
    except BaseException:
        sys.path.remove(str(archive))
        for name in [n for n in sys.modules if n.split(".")[0] == "icestore"]:
            del sys.modules[name]
        raise


def start(argv):
    state = load()
    if not state.get("current"):
        print("Icestore is not installed. Run: python3 icestore.pyz")
        return 1
    if not argv and not state.get("good"):
        if state.get("previous") and state.get("tries", 0) >= TRIES:
            state = go_back(state)
        else:
            state["tries"] = state.get("tries", 0) + 1
            save(state)
    try:
        return run(state["current"], argv)
    except Exception:
        state = load()
        if state.get("good") or not state.get("previous"):
            raise
        return run(go_back(state)["current"], argv)


if __name__ == "__main__":
    sys.exit(start(sys.argv[1:]))
