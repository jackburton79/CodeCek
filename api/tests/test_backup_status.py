import time
from contextlib import closing

import pytest

from app import db, events, manage


@pytest.fixture(autouse=True)
def _db(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    db.init_db()


def _report(level, message, hours_ago=0.0):
    events.record(level, "backup", message, source="backup")
    if hours_ago:
        with closing(db.connect()) as conn:
            conn.execute(
                "UPDATE events SET ts = ts - ? WHERE id = (SELECT MAX(id) FROM events)",
                (int(hours_ago * 3600),),
            )
            conn.commit()


def test_nothing_reported_is_a_warning():
    assert events.backup_status()["state"] == "never"


def test_a_recent_copy_is_ok():
    _report("info", "copy made: x.db.gpg, 241 bytes, encrypted", hours_ago=5)
    status = events.backup_status()
    assert status["state"] == "ok" and status["age_hours"] == 5
    assert "x.db.gpg" in status["good"]["message"]


def test_an_old_copy_is_stale():
    _report("info", "copy made: x", hours_ago=40)
    status = events.backup_status()
    assert status["state"] == "stale" and status["age_hours"] == 40


def test_a_failure_after_a_good_copy_is_failed_and_keeps_the_good_one():
    _report("info", "copy made: x", hours_ago=26)
    _report("error", "backup failed: gpg", hours_ago=2)
    status = events.backup_status()
    assert status["state"] == "failed"
    assert status["good"]["message"] == "copy made: x"


def test_only_failures_means_no_good_copy():
    _report("error", "backup failed: gpg")
    status = events.backup_status()
    assert status["state"] == "failed" and status["good"] is None


def test_a_good_copy_after_a_failure_is_ok_again():
    _report("error", "backup failed: gpg", hours_ago=30)
    _report("info", "copy made: y", hours_ago=1)
    assert events.backup_status()["state"] == "ok"


def test_the_script_reports_through_manage(capsys):
    assert manage._backup_event("ok", "a.db, 1 bytes, encrypted") == 0
    assert manage._backup_event("failed", "gpg exploded") == 0
    rows, _ = events.recent(kind="backup", source="backup")
    assert [(r["level"], r["message"]) for r in rows] == [
        ("error", "backup failed: gpg exploded"),
        ("info", "copy made: a.db, 1 bytes, encrypted"),
    ]
    assert time.time() - rows[0]["ts"] < 5
