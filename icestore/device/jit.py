"""JIT: an app may make code while it runs once a debugger was attached to it.

Newer devices guard that memory more strictly (TXM). There the app stays attached and asks for each region with a
`brk` instruction; the debugger's writing to a page is what makes it usable."""

import re

from icestore.core import log
from icestore.sign import macho
from icestore.sign.ipa import Ipa

from .debug import DebugError, Debugger, Stop

UNIVERSAL, LEGACY = 0xF00D, 0x69
PAGE = 16384
MAX_REGION = 4 << 30
LET_GO, PREPARE = 0, 1    # what x16 asks for
X0, X1, X16, PC = 0, 1, 16, 32
STUCK_AFTER = 10
CHUNK = 1 << 20


def _brk(number: int) -> int:
    return 0xD4200000 | number << 5


def answers(properties: dict) -> bool:
    """Whether apps on this device have to ask for their memory."""
    version = re.match(r"\d+", str(properties.get("OSVersion") or ""))
    product = str(properties.get("ProductType") or "")
    major = int(version[0]) if version else 27
    if major >= 27:
        return product not in ("iPad8,11", "iPad8,12")
    model = re.match(r"(?:iPhone|iPad)(\d+),", product)
    return major == 26 and (not model or int(model[1]) >= 14)


def asks(ipa: Ipa) -> bool:
    """Whether the app's code has an instruction that asks. An app without one gains nothing from staying attached."""
    wanted = [_brk(n).to_bytes(4, "little") for n in (UNIVERSAL, LEGACY)]
    for e in ipa.entries.values():
        if e.link or not e.name.startswith(ipa.main.folder + "/"):
            continue
        with ipa.open(e.name) as f:
            piece = f.read(CHUNK)
            if macho.is_code(piece[:16]):
                while piece:
                    if _has(piece, wanted):
                        return True
                    piece = f.read(CHUNK)
    return False


def _has(piece: bytes, words: list[bytes]) -> bool:
    for word in words:
        at = piece.find(word)
        while at >= 0:
            if at % 4 == 0:
                return True
            at = piece.find(word, at + 1)
    return False


def serve(d: Debugger) -> bool:
    """Answers the app until it lets go. False when the app ended before that."""
    try:
        return _serve(d)
    except DebugError:
        d.detach()  # the app goes on with what it has
        raise


def _serve(d: Debugger) -> bool:
    asked = False
    before, same = None, 0
    stop = d.resume()
    while not stop.exited:
        number = _asked(d, stop)
        if number is None:  # not for us: the app gets its signal
            same = same + 1 if stop == before else 0
            before = stop
            if same == STUCK_AFTER:
                log.line("jit: the app stops at the same place again and again, signal %d" % stop.signal)
                d.detach()
                return True
            stop = d.resume(stop)
            continue
        d.set_register(PC, stop.pc + 4, stop.thread)
        if number == LEGACY:
            _prepare(d, stop.x(X0), stop.x(X1))
            if not asked:
                d.detach()
                return True
        elif stop.x(X16) == LET_GO:
            d.detach()
            return True
        elif stop.x(X16) == PREPARE:
            asked = True
            d.set_register(X0, _prepare(d, stop.x(X0), stop.x(X1)), stop.thread)
        else:
            log.line("jit: the app asked for %d, which Icestore does not know" % stop.x(X16))
        stop = d.resume()
    return False


def _asked(d: Debugger, stop: Stop) -> int | None:
    if stop.pc is None:
        return None
    word = int.from_bytes(d.read(stop.pc, 4), "little")
    return next((n for n in (UNIVERSAL, LEGACY) if word == _brk(n)), None)


def _prepare(d: Debugger, start: int, size: int) -> int:
    """Makes a region usable. Returns where it is, 0 when it was refused."""
    if not 0 < size <= MAX_REGION or start % PAGE or start + size >= 1 << 64:
        log.line("jit: a region of %d bytes at %#x is refused" % (size, start))
        return 0
    start = start or d.allocate(size)
    d.touch(range(start, start + size, PAGE))
    log.line("jit: %d bytes are ready" % size)
    return start
