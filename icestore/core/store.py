"""Icestore's files. A write that iOS cuts off leaves the previous file as it was."""

import errno
import json
import os
import secrets
import shutil
from pathlib import Path


class StorageFull(Exception):
    def __init__(self):
        super().__init__("This device has no free space left. Free some space and try again.")


class Store:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self._guarded(lambda: self.root.mkdir(parents=True, exist_ok=True))

    def path(self, *parts: str) -> Path:
        """A place inside the data folder; anything that leads out of it is refused."""
        path = self.root.joinpath(*parts)
        if ".." in path.parts or not path.is_relative_to(self.root) or \
                not path.resolve().is_relative_to(self.root):
            raise ValueError("this name leads out of Icestore's folder")
        return path

    def read(self, name: str) -> bytes | None:
        try:
            return self.path(name).read_bytes()
        except FileNotFoundError:
            return None

    def write(self, name: str, data: bytes | Path) -> None:
        path = self.path(name)
        part = path.with_name("%s.%s.new" % (path.name, secrets.token_hex(4)))

        def work():
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
                with open(fd, "wb") as f:
                    if isinstance(data, Path):
                        with data.open("rb") as source:
                            shutil.copyfileobj(source, f, 1024 * 1024)
                    else:
                        f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(part, path)
            except BaseException:
                part.unlink(missing_ok=True)
                raise
        self._guarded(work)

    def read_json(self, name: str, default):
        """`default` when there is no such file, or a damaged one, which is kept as NAME.damaged."""
        data = self.read(name)
        if data is None:
            return default
        try:
            return json.loads(data)
        except (ValueError, RecursionError):
            path = self.path(name)
            os.replace(path, path.with_name(path.name + ".damaged"))
            return default

    def write_json(self, name: str, value) -> None:
        self.write(name, json.dumps(value, ensure_ascii=False, indent=1).encode())

    def remove(self, name: str) -> None:
        self.path(name).unlink(missing_ok=True)

    def remove_tree(self, path: Path) -> None:
        """Removes a folder inside the data folder. shutil.rmtree can hang a-Shell."""
        path = Path(path)
        if path == self.root or ".." in path.parts:
            raise ValueError("this folder is not removed")
        self.path(str(path.parent))  # the path itself may be a link that leads elsewhere
        _remove(path)

    def free_bytes(self) -> int:
        return shutil.disk_usage(self.root).free

    @staticmethod
    def _guarded(work) -> None:
        try:
            work()
        except OSError as e:
            if is_full(e):
                raise StorageFull from e
            raise


def is_full(e: OSError) -> bool:
    return e.errno in (errno.ENOSPC, errno.EDQUOT)


def _remove(path: Path) -> None:
    if path.is_junction():
        path.rmdir()
    elif path.is_dir() and not path.is_symlink():
        for child in list(path.iterdir()):
            _remove(child)
        path.rmdir()
    else:
        path.unlink(missing_ok=True)
