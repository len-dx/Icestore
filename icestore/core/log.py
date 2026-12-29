"""Icestore's log. Passwords, codes, tokens, addresses and device IDs are replaced before a line is kept."""

import re
import threading
import time
from collections import deque
from pathlib import Path

KEEP = 2000
MAX_FILE = 512 << 10
HIDDEN = "[hidden]"
_PATTERNS = [
    re.compile(r"\b[a-z][a-z0-9+.-]{0,31}://\S+", re.I),                          # links may contain private query data
    re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),                                  # e-mail address
    re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b"),                            # device ID
    re.compile(r"\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b"),      # UUID
    re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}"),                                    # keys, tokens, old device IDs
]
_lines: deque[str] = deque(maxlen=KEEP)
_secrets: set[str] = set()
_lock = threading.Lock()
_file: Path | None = None


def secret(value: str) -> None:
    """Hides `value` in every later line. Very short values would hide ordinary text."""
    if len(value) >= 4:
        with _lock:
            _secrets.add(value)


def redact(text: str) -> str:
    with _lock:
        known = sorted(_secrets, key=len, reverse=True)
    for value in known:
        text = text.replace(value, HIDDEN)
    for pattern in _PATTERNS:
        text = pattern.sub(HIDDEN, text)
    return text


def line(text: str) -> None:
    entry = time.strftime("%Y-%m-%d %H:%M:%S ") + " ".join(redact(text).splitlines())
    with _lock:
        _lines.append(entry)
        if _file:
            try:
                with open(_file, "a", encoding="utf-8") as f:
                    f.write(entry + "\n")
            except OSError:
                pass  # a log that cannot be written must not stop the work


def tail(n: int = 500) -> list[str]:
    with _lock:
        return list(_lines)[-n:]


def keep_in(path: Path) -> None:
    """Goes on with the log in this file, so it survives a restart."""
    global _file
    with _lock:
        _file = path
        try:
            old = path.read_bytes()
            if len(old) > MAX_FILE:
                old = old[-MAX_FILE // 2:].partition(b"\n")[2]
                path.write_bytes(old)
        except OSError:
            return
        now = list(_lines)
        _lines.clear()
        _lines.extend(old.decode("utf-8", "replace").splitlines()[-KEEP:])
        _lines.extend(now)
