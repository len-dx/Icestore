import json
import threading
import time

import pytest

from icestore.core import log
from icestore.core.store import StorageFull, Store
from icestore.core.tasks import Button, Field, Question, Tasks, UserError


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path)


@pytest.fixture
def tasks(store):
    return Tasks(store)


def until(test):
    end = time.monotonic() + 5
    while not test():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.005)


def finished(task):
    assert task.wait(5)
    return task


def on_disk(store):
    return [json.loads(p.read_bytes()) for p in store.root.rglob("tasks/*.json")]


def test_result(tasks, store):
    t = finished(tasks.start("add", {}, lambda t: 5))
    assert (t.state, t.result, t.error) == ("done", 5, None) and on_disk(store) == []
    json.dumps(t.public())


def test_stage_is_on_disk_before_work_starts(tasks, store):
    seen = []

    def work(t):
        t.keep["file"] = "x.ipa"
        t.step("sign", "Signing")
        seen.extend(on_disk(store))
    finished(tasks.start("install", {"app": 1}, work))
    assert [(s["kind"], s["args"], s["stage"], s["keep"]) for s in seen] == \
        [("install", {"app": 1}, "sign", {"file": "x.ipa"})]


def ask(t):
    return t.ask(Question("Sign in", fields=[Field("password", "Password", "password"),
                                             Field("team", "Team", "choice", options=[("a", "A"), ("b", "B")])],
                          buttons=[Button("ok", "OK"), Button("no", "No")]))


def test_question_survives_page_reload_and_takes_one_answer(tasks):
    t = tasks.start("x", {}, ask)
    until(lambda: t.state == "asking")
    q = t.public()["question"]
    assert q == t.public()["question"] and q["fields"][0]["name"] == "password"
    good = {"password": "p", "team": "b", "button": "no"}
    assert not t.answer("other", good)
    for bad in ({}, {**good, "team": "c"}, {**good, "button": "zz"}, {**good, "password": 5},
                {**good, "password": "x" * 5000}, None):
        assert not t.answer(q["id"], bad)
    assert t.answer(q["id"], good) and not t.answer(q["id"], good)
    assert finished(t).result == good


def test_password_answer_not_on_disk(tasks, store):
    seen = []

    def work(t):
        t.step("ask", "Asking")
        answer = ask(t)
        t.step("use", "Using")
        log.line("the password is " + answer["password"])
        seen.append(b"".join(p.read_bytes() for p in store.root.rglob("*") if p.is_file()))
    log.keep_in(store.path("log"))
    try:
        t = tasks.start("x", {}, work)
        until(lambda: t.state == "asking")
        assert t.answer(t.question.id, {"password": "correct horse", "team": "a"})
        finished(t)
    finally:
        log._file = None
    assert t.state == "done" and b"correct horse" not in seen[0] and b"the password is" in seen[0]


def test_cancel_wakes_question(tasks, store):
    t = tasks.start("x", {}, ask)
    until(lambda: t.state == "asking")
    t.cancel()
    assert finished(t).state == "cancelled" and t.question is None and on_disk(store) == []


def test_cancel_stops_at_next_step(tasks):
    go = threading.Event()

    def work(t):
        go.wait(5)
        t.progress(1, 2)
        raise AssertionError("went on")
    t = tasks.start("x", {}, work)
    t.cancel()
    go.set()
    assert finished(t).state == "cancelled"


def test_interrupted_task_listed_after_restart(tasks, store):
    saved = threading.Event()

    def work(t):
        t.keep["n"] = 1
        t.step("send", "Sending")
        saved.set()
        hold.wait(5)
    hold = threading.Event()
    t = tasks.start("install", {"app": 1}, work)
    assert saved.wait(5), t.error
    assert on_disk(store)[0]["stage"] == "send"
    again = Tasks(store)
    assert again.interrupted() == [{"id": t.id, "kind": "install", "args": {"app": 1}, "stage": "send",
                                    "keep": {"n": 1}}]
    again.forget(t.id)
    assert again.interrupted() == Tasks(store).interrupted() == []
    hold.set()
    finished(t)


def test_damaged_task_files_are_ignored(store):
    for name, data in (("a", b"{"), ("b", b"[]"), ("c", b"{}"), ("d", b'{"id":"../x"}')):
        store.write("tasks/%s.json" % name, data)
    assert Tasks(store).interrupted() == []


def test_unknown_exception_hides_details(tasks):
    def work(t):
        raise RuntimeError("internal detail 42")
    t = finished(tasks.start("x", {}, work))
    assert t.state == "failed" and "internal detail 42" not in json.dumps(t.public()) and t.error["action"] == "log"
    assert any("internal detail 42" in line for line in log.tail())


@pytest.mark.parametrize("error, text", [(UserError("Turn on Wi-Fi", "retry"), "Turn on Wi-Fi"),
                                         (StorageFull(), "no free space")])
def test_known_errors_are_shown(tasks, error, text):
    def work(t):
        raise error
    assert text in finished(tasks.start("x", {}, work)).error["text"]


def test_second_task_waits(tasks):
    order, hold = [], threading.Event()

    def first(t):
        order.append(1)
        hold.wait(5)
    a = tasks.start("a", {}, first)
    until(lambda: order == [1])
    b = tasks.start("b", {}, lambda t: order.append(2))
    c = tasks.start("c", {}, lambda t: order.append(3))
    d = tasks.start("d", {}, lambda t: order.append(4))
    c.cancel()
    assert finished(c).state == "cancelled"
    assert finished(tasks.start("free", {}, lambda t: "now", alone=False)).result == "now"
    assert order == [1] and b.stage == "waiting" and len(tasks.active()) == 3
    hold.set()
    [finished(t) for t in (a, b, d)]
    assert order == [1, 2, 4] and tasks.active() == []


def test_old_tasks_are_dropped(tasks):
    for _ in range(30):
        finished(tasks.start("x", {}, lambda t: None))
    assert len(tasks.recent()) <= 21 and tasks.get("nope") is None
