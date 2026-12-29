"""Keeps a-Shell running while another app is in front: iOS lets an app go on that plays a sound. Ours is silent and
mixes with the sound of other apps. a-Shell has the right to play in the background, and Python runs inside of it, so
Apple's AVFoundation can be called through ctypes."""

import ctypes
import struct
import threading

from icestore.core import log

CHECK_EVERY = 2          # seconds; another app's sound can end ours
RATE = 8000
MIX_WITH_OTHERS = 1
LET_OTHERS_KNOW = 1
OBJECT = ctypes.c_void_p


def silence(seconds: int = 1) -> bytes:
    """A WAV file."""
    data = bytes(2 * RATE * seconds)
    form = struct.pack("<4sIHHIIHH", b"fmt ", 16, 1, 1, RATE, 2 * RATE, 2, 16)
    return b"RIFF" + struct.pack("<I", 4 + len(form) + 8 + len(data)) + b"WAVE" + form + \
        b"data" + struct.pack("<I", len(data)) + data


class Sound:
    def __init__(self):
        self._lock = threading.Lock()
        self._stop: threading.Event | None = None
        self._thread: threading.Thread | None = None

    def play(self, on: bool) -> None:
        with self._lock:
            if on == (self._stop is not None):
                return
            if not on:
                self._stop.set()
                self._stop = None
                return
            if self._thread:
                self._thread.join(5)  # the one before gives the sound back first
            self._stop = threading.Event()
            self._thread = threading.Thread(target=_play, args=(self._stop,), name="awake", daemon=True)
            self._thread.start()


def _play(stop: threading.Event) -> None:
    try:
        player = _Player()
    except (OSError, AttributeError, ValueError) as e:
        log.line("awake: no sound: %s" % e)
        return
    log.line("awake: on")
    try:
        while True:
            player.go_on()
            if stop.wait(CHECK_EVERY):
                break
    finally:
        player.close()
        log.line("awake: off")


class _Player:
    """AVAudioPlayer. Unlike AVAudioEngine it answers mistakes with an error, not by ending a-Shell."""

    def __init__(self):
        self._objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        ctypes.CDLL("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
        for name, result, takes in (("objc_getClass", OBJECT, [ctypes.c_char_p]),
                                    ("sel_registerName", OBJECT, [ctypes.c_char_p]),
                                    ("objc_autoreleasePoolPush", OBJECT, []),
                                    ("objc_autoreleasePoolPop", None, [OBJECT])):
            f = getattr(self._objc, name)
            f.restype, f.argtypes = result, takes
        self._send = ctypes.cast(self._objc.objc_msgSend, OBJECT).value
        self._player = None
        wav = silence()
        with _Pool(self._objc):
            self._session = self._call(OBJECT, self._class("AVAudioSession"), "sharedInstance")
            self._before = self._call(OBJECT, self._call(OBJECT, self._session, "category"), "retain")
            self._options = self._call(ctypes.c_ulong, self._session, "categoryOptions")
            try:
                category = self._call(OBJECT, self._class("NSString"), "stringWithUTF8String:",
                                      (ctypes.c_char_p, b"AVAudioSessionCategoryPlayback"))
                if not self._call(ctypes.c_bool, self._session, "setCategory:withOptions:error:", (OBJECT, category),
                                  (ctypes.c_ulong, MIX_WITH_OTHERS), (OBJECT, None)):
                    raise OSError("the kind of sound was refused")
                data = self._call(OBJECT, self._class("NSData"), "dataWithBytes:length:", (ctypes.c_char_p, wav),
                                  (ctypes.c_ulong, len(wav)))
                self._player = self._call(OBJECT, self._call(OBJECT, self._class("AVAudioPlayer"), "alloc"),
                                          "initWithData:error:", (OBJECT, data), (OBJECT, None))
                if not self._player:
                    raise OSError("there is no player")
                self._call(None, self._player, "setNumberOfLoops:", (ctypes.c_long, -1))
            except OSError:
                self.close()
                raise

    def go_on(self) -> None:
        with _Pool(self._objc):
            if not self._call(ctypes.c_bool, self._player, "isPlaying"):
                self._call(ctypes.c_bool, self._session, "setActive:error:", (ctypes.c_bool, True), (OBJECT, None))
                if not self._call(ctypes.c_bool, self._player, "play"):
                    log.line("awake: the sound did not start")

    def close(self) -> None:
        with _Pool(self._objc):
            if self._player:
                self._call(None, self._player, "stop")
                self._call(None, self._player, "release")
                self._player = None
            self._call(ctypes.c_bool, self._session, "setActive:withOptions:error:", (ctypes.c_bool, False),
                       (ctypes.c_ulong, LET_OTHERS_KNOW), (OBJECT, None))
            if self._before:
                self._call(ctypes.c_bool, self._session, "setCategory:withOptions:error:", (OBJECT, self._before),
                           (ctypes.c_ulong, self._options), (OBJECT, None))
                self._call(None, self._before, "release")
                self._before = None

    def _class(self, name: str) -> int:
        found = self._objc.objc_getClass(name.encode())
        if not found:
            raise OSError("no class %s" % name)
        return found

    def _call(self, result, target, selector: str, *arguments):
        """[target selector], with each argument as (type, value)."""
        f = ctypes.CFUNCTYPE(result, OBJECT, OBJECT, *(t for t, _ in arguments))(self._send)
        return f(target, self._objc.sel_registerName(selector.encode()), *(v for _, v in arguments))


class _Pool:
    def __init__(self, objc):
        self._objc = objc

    def __enter__(self) -> None:
        self._pool = self._objc.objc_autoreleasePoolPush()

    def __exit__(self, *_) -> None:
        self._objc.objc_autoreleasePoolPop(self._pool)
