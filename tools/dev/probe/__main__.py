"""Shows what Icestore can use in a-Shell. Contacts Apple only to download CoreADI from the public
iTunes file; registers nothing and uses no Apple ID.

    python3 icestore-probe.pyz"""

import base64
import json
import os
import platform
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from icestore.anisette import coreadi
from icestore.anisette.engine import AdiError, Engine, Machine
from icestore.anisette.midservice import tls_context

DATA = Path.home() / "Documents" / ".icestore" / "probe"
WASM = "icestore-adi.wasm"
LIMIT = 90
lines = []


def say(text):
    lines.append(text)
    print(text, flush=True)


def fetch(url, first, last):
    request = urllib.request.Request(url, headers={"Range": "bytes=%d-%d" % (first, last)})
    with urllib.request.urlopen(request, timeout=60, context=tls_context()) as reply:
        if reply.status != 206:
            raise OSError("the server sent no part of the file")
        return reply.read(last - first + 1)


class Way:
    """One way to start the program; keeps what it printed and how much it did."""

    def __init__(self, words, wasm, stdio, change_folder):
        self.words, self.wasm, self.stdio, self.change_folder = words, wasm, stdio, change_folder
        self.instructions = 0
        self.said = ""

    def run(self, folder, timeout):
        (folder / WASM).write_bytes(self.wasm)
        args, data, old = self.words + [WASM], None, os.getcwd()
        if self.stdio:
            request = json.loads((folder / "request.json").read_bytes())
            request["library"] = base64.b64encode((folder / "coreadi.bin").read_bytes()).decode()
            args, data = args + ["--stdio"], json.dumps(request).encode()
        more = {"input": data} if data else {"stdin": subprocess.DEVNULL}
        try:
            if self.change_folder:
                os.chdir(folder)
            else:
                more["cwd"] = folder
            done = subprocess.run(args, capture_output=True, timeout=timeout, **more)
        finally:
            os.chdir(old)
        self.said = "exit %s: %s" % (done.returncode, (done.stderr or done.stdout)[-160:].decode(errors="replace"))
        if self.stdio:
            (folder / "response.json").write_bytes(done.stdout)
        answer = folder / "response.json"
        if answer.exists():
            self.instructions = json.loads(answer.read_bytes()).get("instructions", 0)


def attempt(name, way, library):
    print("  trying %s ..." % name, flush=True)
    start = time.monotonic()
    try:
        ready = Engine(way, library, DATA / "work", timeout=LIMIT).provisioned(Machine.new())
        good = ready is False and way.instructions > 899901
        result = "%s, %d instructions" % ("OK" if good else "WRONG ANSWER", way.instructions)
    except (AdiError, OSError, ValueError, subprocess.SubprocessError) as e:
        cause = "" if isinstance(e, AdiError) and e.kind == "adi" else way.said
        result = "no (%s) %s" % (" ".join(str(e).split())[:120], " ".join(cause.split()))
        good = False
    say("%-26s %6.2f s  %s" % (name, time.monotonic() - start, result.replace(str(DATA), "DATA")))
    return good


def main():
    say("Icestore probe 1")
    say("python %s, %s, %s" % (platform.python_version(), sys.platform, platform.release()))
    try:
        import cryptography
        say("cryptography " + cryptography.__version__)
    except Exception as e:
        say("cryptography missing: %r" % e)
    env = os.environ
    say("app %s %s" % (env.get("APPNAME"), env.get("APPVERSION") or env.get("TERM_PROGRAM_VERSION")))
    DATA.mkdir(parents=True, exist_ok=True)
    info = os.statvfs(DATA) if hasattr(os, "statvfs") else None
    if info:
        say("free %d MB" % (info.f_bavail * info.f_frsize >> 20))
    print("downloading CoreADI from Apple (3.5 MB) ...", flush=True)
    start = time.monotonic()
    library = coreadi.ensure(DATA, fetch)
    say("CoreADI verified, %.1f s" % (time.monotonic() - start))
    with zipfile.ZipFile(sys.argv[0]) as z:
        wasm = z.read(WASM)
    for words in (["wasm3"], ["wasmkit"], ["wasmkit", "run"], ["wasm"]):
        for stdio in (False, True):
            for change_folder in (False, True):
                name = "%s %s %s" % (" ".join(words), "stdio" if stdio else "files", "chdir" if change_folder else "cwd")
                if attempt(name, Way(words, wasm, stdio, change_folder), library):
                    break
    text = "\n".join(lines)
    (DATA / "result.txt").write_text(text + "\n")
    try:
        copied = subprocess.run(["pbcopy"], input=text.encode(), capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        copied = False
    print("\nDone. " + ("The result is copied: paste it to Claude." if copied else "Send the lines above to Claude."))


if __name__ == "__main__":
    main()
