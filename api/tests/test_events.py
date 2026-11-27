import time
from contextlib import closing

import pytest

from app import db, events


@pytest.fixture(autouse=True)
def database(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test.db"))
    db.init_db()


def _all():
    return events.recent(limit=1000)[0]


def test_events_come_back_newest_first_with_their_fields():
    events.record("info", "login", actor="octocat")
    events.record("warning", "scan.refused", "Limit reached", actor="octocat", source="api")
    rows = _all()
    assert [r["kind"] for r in rows] == ["scan.refused", "login"]
    assert rows[0]["level"] == "warning" and rows[0]["message"] == "Limit reached"
    assert rows[0]["source"] == "api" and rows[0]["actor"] == "octocat"
    assert abs(rows[0]["ts"] - time.time()) < 5


def test_text_is_cleaned_and_truncated():
    events.record("info", "x", "line one\nline two\x00\x1b[31m red", actor="a" * 80)
    row = _all()[0]
    assert (
        "\n" not in row["message"] and "\x00" not in row["message"] and "\x1b" not in row["message"]
    )
    assert len(row["actor"]) <= events.ACTOR_MAX
    events.record("info", "y", "z" * 1000)
    assert len(events.recent(kind="y")[0][0]["message"]) == events.MESSAGE_MAX


def test_invalid_events_are_dropped_without_raising():
    events.record("loud", "login")
    events.record("info", "Bad Kind!")
    events.record("info", "ok", source="bad source")
    assert _all() == []


def test_a_broken_database_never_breaks_the_caller(monkeypatch):
    def boom():
        raise RuntimeError("disk full")

    monkeypatch.setattr(db, "connect", boom)
    events.record("error", "server_error", "x")  # must not raise


def test_filters_by_level_and_kind():
    events.record("info", "login", actor="a")
    events.record("warning", "csrf_rejected", actor="a")
    events.record("error", "server_error")
    assert {r["kind"] for r in events.recent(min_level="warning")[0]} == {
        "csrf_rejected",
        "server_error",
    }
    assert [r["kind"] for r in events.recent(min_level="error")[0]] == ["server_error"]
    assert [r["kind"] for r in events.recent(kind="login")[0]] == ["login"]
    assert events.recent(kind="not a kind!")[0] != []  # an invalid filter is ignored
    assert events.kinds() == ["csrf_rejected", "login", "server_error"]


def test_pagination_walks_back_through_the_log():
    for i in range(7):
        events.record("info", "n", str(i))
    first, cursor = events.recent(limit=3)
    assert [r["message"] for r in first] == ["6", "5", "4"] and cursor is not None
    second, cursor = events.recent(limit=3, before=cursor)
    assert [r["message"] for r in second] == ["3", "2", "1"] and cursor is not None
    last, cursor = events.recent(limit=3, before=cursor)
    assert [r["message"] for r in last] == ["0"] and cursor is None


def test_old_events_and_overflow_are_pruned(monkeypatch):
    monkeypatch.setattr(events, "PRUNE_EVERY", 1)
    monkeypatch.setattr(events, "MAX_ROWS", 5)
    with closing(db.connect()) as conn:
        conn.execute(
            "INSERT INTO events (ts, level, kind) VALUES (?, 'info', 'ancient')",
            (int(time.time()) - events.MAX_AGE_SECONDS - 10,),
        )
        conn.commit()
    for i in range(8):
        events.record("info", "n", str(i))
    rows = _all()
    assert "ancient" not in {r["kind"] for r in rows}
    assert [r["message"] for r in rows] == ["7", "6", "5", "4", "3"]
