import pytest

from icestore.core import log


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    log._lines.clear()
    monkeypatch.setattr(log, "_secrets", set())
    monkeypatch.setattr(log, "_file", None)


def test_redacts_registered_secret_email_and_long_base64():
    log.secret("hunter22")
    log.secret("hunter22-and-more")
    log.secret("ab")
    values = ["hunter22", "jo.doe+x@example.co.uk", "QUJD" * 12 + "==", "00008110-000A1234ABCD801E",
              "a" * 40, "12345678-1234-1234-1234-123456789abc"]
    log.line("pw hunter22-and-more. tabs %s" % " ".join(values))
    text = log.tail()[-1]
    assert not any(v in text for v in values) and "and-more" not in text and "tabs" in text


def test_one_entry_is_one_line():
    log.line("a\nb\r\nc")
    assert len(log.tail()) == 1 and log.tail()[0].endswith("a b c")


def test_log_drops_link_contents(tmp_path):
    path = tmp_path / "log"
    log.keep_in(path)
    log.line("opening https://example.org/private?token=short and icestore://source?url=private")
    for text in (log.tail()[-1], path.read_text()):
        assert "opening" in text and "private" not in text and "short" not in text


def test_log_survives_a_restart(tmp_path):
    path = tmp_path / "log"
    log.keep_in(path)
    log.line("one")
    log._lines.clear()
    log.line("two")
    log._lines.clear()
    log.keep_in(path)
    assert [x[20:] for x in log.tail()] == ["one", "two"]


def test_file_does_not_grow_forever(tmp_path):
    path = tmp_path / "log"
    path.write_bytes(b"x" * 99 + b"\n" + b"old line\n" * 100000)
    log.keep_in(path)
    assert path.stat().st_size <= log.MAX_FILE and len(log.tail(9999)) == log.KEEP
