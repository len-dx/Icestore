"""The silent sound that keeps a-Shell running. AVFoundation itself exists only on Apple's systems."""

import io
import wave

from icestore.host import awake
from tests.mock.settings import until


def test_silence_is_a_wav_file():
    with wave.open(io.BytesIO(awake.silence(2))) as w:
        assert w.getnframes() == 2 * w.getframerate() and not any(w.readframes(1 << 20))


def test_one_player_at_a_time_and_none_left(monkeypatch):
    did = []

    class Player:
        def __init__(self):
            did.append("new")

        def go_on(self):
            did.append("play")

        def close(self):
            did.append("close")
    monkeypatch.setattr(awake, "_Player", Player)
    monkeypatch.setattr(awake, "CHECK_EVERY", 0.02)
    s = awake.Sound()
    s.play(False)
    assert did == []
    s.play(True)
    s.play(True)
    until(lambda: did.count("play") > 2)
    s.play(False)
    s.play(True)  # at once: the first gives the sound back before
    until(lambda: did.count("new") == 2)
    assert did.index("close") < len(did) - 1 - did[::-1].index("new")
    s.play(False)
    until(lambda: did.count("close") == 2)


def test_without_sound_jit_still_goes_on(monkeypatch):
    def none():
        raise OSError("no sound here")
    monkeypatch.setattr(awake, "_Player", none)
    s = awake.Sound()
    s.play(True)
    s.play(False)
    s.play(True)
    s.play(False)
