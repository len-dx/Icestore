"""Password-protected Documents snapshots. Restore into a new folder, never over live files."""

import os
import plistlib

from icestore.core import crypto
from icestore.core.tasks import Button, Cancelled, Field, Question, UserError
from icestore.device.afc import Afc
from icestore.device.service import ServiceError

from .connection import Connection
from .transfer import CANCEL, MIN_PASSWORD, NONCE, SALT, _key

HEADER = b"ICE-DOCUMENTS\1"
MAX_BYTES = 16 << 20
MAX_FILES = 4000


def _validate(path):
    if not isinstance(path, str) or "\\" in path or "\0" in path or len(path) > 1024 or \
            len(path.split("/")) > 40 or any(p in ("", ".", "..") for p in path.split("/")):
        raise UserError("Unsupported document path.")


def _snapshot(files, task):
    entries, pending, left = {}, [""], MAX_BYTES
    while pending:
        folder = pending.pop()
        for name in files.list("/Documents" + folder):
            task.check()
            path = folder + "/" + name
            _validate(path[1:])
            if "/" in name or len(entries) >= MAX_FILES:
                raise UserError("This folder cannot be backed up safely.")
            info = files.info("/Documents" + path)
            if info.get("st_ifmt") == "S_IFDIR":
                pending.append(path)
                entries[path[1:]] = False
            elif info.get("st_ifmt") == "S_IFREG":
                size = int(info.get("st_size", -1))
                if size < 0 or size > left:
                    raise UserError("Documents exceed the 16 MiB snapshot limit or have an unknown size.")
                data = files.read_file("/Documents" + path, size + 1)
                if len(data) != size:
                    raise UserError("A document changed during backup. Close the app and retry.")
                entries[path[1:]] = data
                left -= size
            else:
                raise UserError("Documents include a link or unsupported file. Nothing was exported.")
    return entries


def _pack(identifier, password, entries):
    salt, nonce = os.urandom(SALT), os.urandom(NONCE)
    raw = plistlib.dumps(entries, fmt=plistlib.FMT_BINARY)
    return HEADER + salt + nonce + crypto.chacha_seal(_key(password, salt), nonce, raw, HEADER + identifier.encode())


def _unpack(identifier, password, data):
    at = len(HEADER)
    if not data.startswith(HEADER) or not at + SALT + NONCE + 16 <= len(data) <= MAX_BYTES + (6 << 20):
        raise UserError("Choose an Icestore Documents backup.")
    try:
        raw = crypto.chacha_open(_key(password, data[at:at+SALT]), data[at+SALT:at+SALT+NONCE],
                                 data[at+SALT+NONCE:], HEADER + identifier.encode())
        entries = plistlib.loads(raw)
        if not isinstance(entries, dict) or len(entries) > MAX_FILES:
            raise ValueError
        total = 0
        for path, content in entries.items():
            _validate(path)
            if content is not False and not isinstance(content, bytes):
                raise ValueError
            if content is not False:
                total += len(content)
            parent = path.rpartition("/")[0]
            if total > MAX_BYTES or parent and entries.get(parent) is not False:
                raise ValueError
        return entries
    except (ValueError, plistlib.InvalidFileException, TypeError, RecursionError):
        raise UserError("Wrong password, different app or damaged backup.") from None


def run(app, task, record, data=None):
    restore = data is not None
    title = "Restore documents" if restore else "Back up documents"
    text = ("Files go into a new folder inside Documents. Existing files stay untouched." if restore else
            "Close the app first. Only Documents is included (up to 16 MiB). Settings, app groups and keychain "
            "are excluded. Keep the password and backup safe. Do not rely on this to uninstall an app.")
    answer = task.ask(Question(title, record.name + "\n" + text, [Field("password", "Password", "password")],
                               [Button("ok", title), CANCEL]))
    if answer["button"] != "ok":
        raise Cancelled
    password = answer["password"]
    if len(password) < MIN_PASSWORD:
        raise UserError("Use at least eight characters.")
    if restore:
        entries = _unpack(record.identifier, password, data)
    task.step("documents", title)
    try:
        with Connection(app, task) as connection, Afc.container(connection.for_device(), record.identifier) as files:
            if not restore:
                entries = _snapshot(files, task)
            else:
                root = "Restored-" + task.id
                if root in files.list("/Documents"):
                    raise UserError("Restore folder already exists.")
                files.mkdir("/Documents/" + root)
                for path, content in sorted(entries.items()):
                    task.check()
                    target = "/Documents/" + root + "/" + path
                    if content is False:
                        files.mkdir(target)
                    else:
                        files.write(target, content)
                        if files.read_file(target, len(content) + 1) != content:
                            raise UserError("Restore incomplete. Keep the original backup.")
                return {"text": "Restored and verified in Documents/" + root + "."}
    except (ServiceError, ValueError):
        raise UserError("Could not access Documents. Enable file sharing and close the app first. "
                        "A partial restore folder may remain.") from None
    sealed = _pack(record.identifier, password, entries)
    if _unpack(record.identifier, password, sealed) != entries:
        raise UserError("Backup verification failed.")
    place = app.host.save("Documents-%s.icedocs" % task.id, sealed)
    return {"text": "Documents backup saved as %s." % place}
