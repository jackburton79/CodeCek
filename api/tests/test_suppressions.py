import sqlite3
from contextlib import closing
from datetime import UTC, date, datetime

import pytest

from app import db, suppressions
from app.suppressions import Suppression, SuppressionError

TODAY = date(2026, 11, 28)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    db.init_db()
    with closing(db.connect()) as conn:
        conn.execute(
            "INSERT INTO projects (id, repo_key, repo_url, private, created)"
            " VALUES ('p1', 'k', 'https://github.com/o/r', 0, 1)"
        )
        conn.commit()
    return "p1"


def _make(project, **kw):
    base = dict(scope="rule", rule="r1", status="false_positive", reason="because", by="dev",
                since=1000)  # fmt: skip
    return suppressions.create(project, **{**base, **kw})


def _ids(project, started):
    return [s.id for s in suppressions.for_scan(project, started)]


def test_reasons_are_cleaned_and_limited():
    assert suppressions.clean_reason("  a\n\tb\x00c  ") == "a b c"
    with pytest.raises(SuppressionError, match="Give a reason"):
        suppressions.clean_reason(" \n ")
    with pytest.raises(SuppressionError, match="too long"):
        suppressions.clean_reason("x" * (suppressions.MAX_REASON + 1))
    assert len(suppressions.clean_reason("x" * suppressions.MAX_REASON)) == 500


def test_the_review_date_must_be_a_real_future_day_not_too_far():
    assert suppressions.parse_review_date("", TODAY) is None
    tomorrow = suppressions.parse_review_date("2026-11-29", TODAY)
    assert datetime.fromtimestamp(tomorrow, UTC) == datetime(2026, 11, 30, tzinfo=UTC)
    assert suppressions.review_day(tomorrow) == "2026-11-29"
    for bad in ("2026-11-28", "2020-01-01", "28/11/2027", "2027-02-30", "2027-1-5", "x"):
        with pytest.raises(SuppressionError):
            suppressions.parse_review_date(bad, TODAY)
    with pytest.raises(SuppressionError, match="too far"):
        suppressions.parse_review_date("2040-01-01", TODAY)


def test_an_entry_applies_from_its_scan_onwards_not_to_earlier_scans(project):
    entry = _make(project, since=1000)
    assert _ids(project, 999) == []
    assert _ids(project, 1000) == [entry] and _ids(project, 5000) == [entry]
    assert _ids("other", 5000) == []


def test_reactivating_keeps_the_scans_in_between_as_they_were(project):
    entry = _make(project, since=1000)
    assert suppressions.end(project, entry, 3000)
    assert _ids(project, 2999) == [entry]  # a scan made while it was in force
    assert _ids(project, 3000) == [] and _ids(project, 9000) == []
    assert not suppressions.end(project, entry, 4000)  # already ended
    assert not suppressions.end("other", entry, 4000)


def test_an_entry_cannot_be_ended_from_a_scan_it_does_not_cover(project):
    entry = _make(project, since=1000)
    assert not suppressions.end(project, entry, 500)
    assert _ids(project, 1000) == [entry]


def test_the_review_date_switches_it_off_for_later_scans(project):
    entry = _make(project, since=1000, expires=2000)
    assert _ids(project, 1999) == [entry] and _ids(project, 2000) == []
    assert not suppressions.end(project, entry, 2500)


def test_what_is_required_depends_on_the_scope_and_unused_fields_are_blank(project):
    with pytest.raises(SuppressionError):
        _make(project, scope="finding", rule="r", file="f")  # no message
    with pytest.raises(SuppressionError):
        _make(project, scope="file", rule="")  # no file
    with pytest.raises(SuppressionError):
        _make(project, scope="nope")
    with pytest.raises(SuppressionError):
        _make(project, status="whatever")
    with pytest.raises(SuppressionError):
        _make(project, rule="r" * 500)
    entry = _make(project, scope="rule", rule="r1", file="ignored.py", message="ignored")
    [s] = suppressions.for_scan(project, 2000)
    assert s.id == entry and (s.file, s.message) == ("", "")


def test_a_project_cannot_ignore_more_than_the_limit(project, monkeypatch):
    monkeypatch.setattr(suppressions, "MAX_PER_PROJECT", 2)
    _make(project, rule="a")
    first = _make(project, rule="b")
    with pytest.raises(SuppressionError, match="already ignores"):
        _make(project, rule="c")
    suppressions.end(project, first, 1000)
    _make(project, rule="c")  # a reactivated one frees a place


def test_entries_follow_their_project_when_it_goes(project):
    _make(project)
    with closing(db.connect()) as conn:
        conn.execute("DELETE FROM projects WHERE id = 'p1'")
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM suppressions").fetchone()[0] == 0


def _s(scope, **kw):
    base = {
        "id": scope, "project": "p", "scope": scope, "rule": "", "file": "", "message": "",
        "status": "false_positive", "reason": "r", "created_by": "d", "created": 1, "since": 1,
        "expires": None, "ended_from": None,
    }  # fmt: skip
    return Suppression(**{**base, **kw})


def _f(rule="r", file="a.py", message="m"):
    return {"rule": rule, "file": file, "message": message, "line": 1}


def test_each_scope_covers_what_it_says():
    findings = [_f("r", "a.py", "m"), _f("r", "a.py", "other"), _f("r", "b.py"), _f("x", "b.py")]
    only_this = [_s("finding", rule="r", file="a.py", message="m")]
    assert len(suppressions.split(findings, only_this)[1]) == 1
    rule_file = [_s("rule_file", rule="r", file="a.py")]
    assert len(suppressions.split(findings, rule_file)[1]) == 2
    whole_file = [_s("file", file="b.py")]
    assert len(suppressions.split(findings, whole_file)[1]) == 2
    whole_rule = [_s("rule", rule="r")]
    live, ignored = suppressions.split(findings, whole_rule)
    assert [f["rule"] for f in live] == ["x"] and len(ignored) == 3


def test_the_most_specific_and_then_the_newest_entry_is_reported():
    findings = [_f()]
    rules = [
        _s("rule", rule="r", id="rule"),
        _s("finding", rule="r", file="a.py", message="m", id="one"),
    ]
    assert suppressions.split(findings, rules)[1][0][1].id == "one"
    newer_first = [_s("rule", rule="r", id="new"), _s("rule", rule="r", id="old")]
    assert suppressions.split(findings, newer_first)[1][0][1].id == "new"


def test_split_keeps_the_order_and_hide_is_a_no_op_without_entries():
    findings = [_f("a"), _f("b"), _f("c")]
    live, _ = suppressions.split(findings, [_s("rule", rule="b")])
    assert [f["rule"] for f in live] == ["a", "c"]
    assert suppressions.hide(findings, []) is findings


def test_secrets_are_recognized_by_tool_or_rule():
    assert suppressions.is_secret({"tool": "gitleaks:secrets", "rule": "x"})
    assert suppressions.is_secret({"tool": "semgrep:secrets", "rule": "x"})
    assert suppressions.is_secret({"rule": "gitleaks.aws"})
    assert not suppressions.is_secret({"tool": "bandit:python", "rule": "bandit.B602"})


def test_entries_are_described_for_the_list():
    assert "r1 in a.py" in suppressions.describe(_s("rule_file", rule="r1", file="a.py"))
    assert "whole project" in suppressions.describe(_s("rule", rule="r1"))
    assert "Everything in a.py" == suppressions.describe(_s("file", file="a.py"))


def test_the_database_refuses_unknown_scopes_and_statuses(project):
    with closing(db.connect()) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO suppressions (id, project, scope, status, reason, created_by, created,"
            " since) VALUES ('x', 'p1', 'everything', 'false_positive', 'r', 'd', 1, 1)"
        )
