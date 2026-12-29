"""The files apps are made from: IPAs, added libraries and icons. Each is kept once, under its SHA-256."""

import hashlib
import os
import re
import shutil
from pathlib import Path

from icestore.core.store import StorageFull, Store, is_full

FOLDER = "shelf"
ID = re.compile(r"[0-9a-f]{64}")


class Shelf:
    def __init__(self, store: Store):
        self._store = store
        self._size: int | None = None

    def add(self, path: Path, name: str, move: bool = True) -> str:
        """`name` is kept, since a library is loaded by it."""
        with open(path, "rb") as f:
            ident = hashlib.file_digest(f, "sha256").hexdigest()
        if self.path(ident):
            if move:
                path.unlink()
            return ident
        target = self._store.path(FOLDER, ident, clean_name(name))
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if move:
                os.replace(path, target)
            else:
                part = target.with_name(".part")
                shutil.copyfile(path, part)
                os.replace(part, target)
        except OSError as e:
            self.drop(ident)
            if is_full(e):
                raise StorageFull from e
            raise
        self._size = None
        return ident

    def path(self, ident: str) -> Path | None:
        if not ID.fullmatch(ident or ""):
            return None
        folder = self._store.path(FOLDER, ident)
        found = [p for p in folder.iterdir() if p.name != ".part"] if folder.is_dir() else []
        return found[0] if found else None

    def size(self) -> int:
        """Of everything together. The page asks often, so it is remembered."""
        if self._size is None:
            folder = self._store.path(FOLDER)
            self._size = sum(p.stat().st_size for p in folder.rglob("*") if p.is_file()) if folder.is_dir() else 0
        return self._size

    def drop(self, ident: str) -> None:
        if ID.fullmatch(ident or "") and (folder := self._store.path(FOLDER, ident)).is_dir():
            self._store.remove_tree(folder)
            self._size = None

    def clean(self, keep: set[str]) -> None:
        folder = self._store.path(FOLDER)
        for p in list(folder.iterdir()) if folder.is_dir() else []:
            if p.name not in keep:
                self.drop(p.name)


def clean_name(name: str) -> str:
    name = re.sub(r"[^\w.+ -]", "_", name.replace("\\", "/").rpartition("/")[2]).strip(" .")
    stem, dot, end = name.rpartition(".")
    return (stem[:80] + dot + end[:12] if dot else name[:80]) or "file"
