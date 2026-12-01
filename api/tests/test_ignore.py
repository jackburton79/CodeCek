"""Ignoring issues: only the owner, what it covers, and which scans it applies to."""

import json
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, history, store
from app.main import app

ORIGIN = {"Origin": "http://testserver"}
REPO = "https://github.com/acme/widgets"
PID = store.project_id(REPO)
SECRET = {"tool": "gitleaks:secrets", "rule": "gitleaks.generic-api-key", "file": "k.py"}


def _client(env, login):
    c = TestClient(app, follow_redirects=False)
    c.post("/auth/dev/login", data={"login": login}, headers=ORIGIN)
    c.login = login
    return c


def _sess(env, login):
    for key in env.keys("session:*"):
        if env.hget(key, "login") == login:
            return env.hgetall(key)
    raise AssertionError(f"no session for {login}")


def _post(c, env, url, **data):
    return c.post(url, data={"csrf_token": _sess(env, c.login)["csrf"], **data}, headers=ORIGIN)


def _finding(rule, file="a.py", line=1, severity="high", **extra):
    return {"tool": "semgrep:python", "severity": severity, "category": "security", "cwe": None,
            "rule": rule, "file": file, "line": line, "end_line": line, "message": f"msg {rule}",
            **extra}  # fmt: skip


def _scan(c, env, findings, created):
    """A completed scan of the repository that started at `created`."""
    res = _post(c, env, "/analyses", repo_url=REPO)
    assert res.status_code == 303, res.text
    env.delete("rl:submit:" + _sess(env, c.login)["uid"])
    job_id = res.headers["location"].rsplit("/", 1)[1]
    env.lpop("analysis:jobs")
    env.set(f"analysis:{job_id}:findings", json.dumps(findings))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium", "low")}
    env.hset(
        f"analysis:{job_id}",
        mapping={"status": "completed", "created": str(created),
                 **{f"findings_{s}": n for s, n in counts.items()}},
    )  # fmt: skip
    history.sweep(env)
    with closing(db.connect()) as conn:  # the start time is stored when the scan is queued
        conn.execute("UPDATE scans SET created = ? WHERE id = ?", (created, job_id))
        conn.commit()
    return job_id


def _row(rule):
    return f'<span class="mono">{rule}</span>'


def _ignore(c, env, job, **data):
    base = {"scope": "finding", "status": "false_positive", "reason": "checked by hand"}
    return _post(c, env, f"/analyses/{job}/ignore", **{**base, **data})


@pytest.fixture
def team(env):
    alice, bob, carol = (_client(env, n) for n in ("dev-alice", "dev-bob", "dev-carol"))
    return alice, bob, carol


def test_the_owner_ignores_an_issue_and_it_stops_counting(env, team):
    alice, *_ = team
    job = _scan(alice, env, [_finding("r1"), _finding("r2", "b.py", severity="low")], 1000)
    form = alice.get(f"/analyses/{job}/ignore?seq=0")
    assert form.status_code == 200 and "msg r1" in form.text
    res = _ignore(alice, env, job, seq="0")
    assert res.status_code == 303 and res.headers["location"].endswith("?notice=ignored")
    page = alice.get(f"/analyses/{job}").text
    assert _row("r1") not in page and _row("r2") in page
    assert "1 ignored, not counted" in page and "Show ignored (1)" in page
    shown = alice.get(f"/analyses/{job}?ignored=1").text
    assert _row("r1") in shown and "checked by hand" in shown and "False positive" in shown
    assert "Reactivate" in shown and "Ignored in this project" in shown
    with closing(db.connect()) as conn:
        who = conn.execute("SELECT created_by, created_by_uid FROM suppressions").fetchone()
    # the id is stored, not only the name
    assert (who[0], who[1]) == ("dev-alice", _sess(env, "dev-alice")["uid"])


def test_earlier_scans_are_not_changed_and_later_ones_are_covered(env, team):
    alice, *_ = team
    old = _scan(alice, env, [_finding("r1")], 1000)
    made_from = _scan(alice, env, [_finding("r1")], 2000)
    later = _scan(alice, env, [_finding("r1")], 3000)
    _ignore(alice, env, made_from, seq="0")
    assert _row("r1") in alice.get(f"/analyses/{old}").text
    assert _row("r1") not in alice.get(f"/analyses/{made_from}").text
    assert _row("r1") not in alice.get(f"/analyses/{later}").text


def test_reactivating_counts_the_issue_again_from_that_scan_on(env, team):
    alice, *_ = team
    first = _scan(alice, env, [_finding("r1")], 1000)
    later = _scan(alice, env, [_finding("r1")], 3000)
    _ignore(alice, env, first, seq="0")
    page = alice.get(f"/analyses/{later}?ignored=1").text
    entry = page.split("/ignored/")[1].split("/reactivate")[0]
    res = _post(alice, env, f"/analyses/{later}/ignored/{entry}/reactivate")
    assert res.status_code == 303 and res.headers["location"].endswith("?notice=reactivated")
    assert _row("r1") in alice.get(f"/analyses/{later}").text
    assert _row("r1") not in alice.get(f"/analyses/{first}").text  # it was in force there


def test_only_the_owner_may_ignore_or_reactivate(env, team):
    alice, bob, carol = team
    job = _scan(alice, env, [_finding("r1")], 1000)
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="scanner")
    _ignore(alice, env, job, seq="0")
    entry = alice.get(f"/analyses/{job}?ignored=1").text.split("/ignored/")[1].split("/")[0]
    for c, status in ((bob, 403), (carol, 404)):
        assert c.get(f"/analyses/{job}/ignore?seq=0").status_code == status
        assert _ignore(c, env, job, seq="0").status_code == status
        assert _post(c, env, f"/analyses/{job}/ignored/{entry}/reactivate").status_code == status
    page = bob.get(f"/analyses/{job}?ignored=1").text
    assert "checked by hand" in page and "Reactivate" not in page and "Ignore&hellip;" not in page


def test_the_owner_sees_an_ignore_link_on_each_issue(env, team):
    alice, *_ = team
    job = _scan(alice, env, [_finding("r1")], 1000)
    assert f"/analyses/{job}/ignore?seq=0" in alice.get(f"/analyses/{job}").text


def test_a_wrong_csrf_token_is_refused(env, team):
    alice, *_ = team
    job = _scan(alice, env, [_finding("r1")], 1000)
    res = alice.post(
        f"/analyses/{job}/ignore",
        data={"csrf_token": "wrong", "seq": "0", "scope": "finding", "status": "false_positive",
              "reason": "x"},
        headers=ORIGIN,
    )  # fmt: skip
    assert res.status_code == 403
    assert _row("r1") in alice.get(f"/analyses/{job}").text


@pytest.mark.parametrize(
    "data, message",
    [
        ({"reason": "  "}, "Give a reason."),
        ({"reason": "x" * 501}, "too long"),
        ({"scope": "everything"}, "Choose what to ignore."),
        ({"status": "whatever"}, "Choose what to ignore"),
        ({"expires": "2001-01-01"}, "must be in the future"),
        ({"expires": "soon"}, "not valid"),
    ],
)
def test_a_refused_form_keeps_what_was_typed_and_ignores_nothing(env, team, data, message):
    alice, *_ = team
    job = _scan(alice, env, [_finding("r1")], 1000)
    res = _ignore(alice, env, job, seq="0", **{"reason": "my reason", **data})
    assert res.status_code == 422 and message in res.text
    assert _row("r1") in alice.get(f"/analyses/{job}").text


def test_a_secret_can_only_be_a_false_positive(env, team):
    alice, *_ = team
    job = _scan(
        alice, env, [_finding("gitleaks.generic-api-key", "k.py", tool="gitleaks:secrets")], 1000
    )
    form = alice.get(f"/analyses/{job}/ignore?seq=0").text
    assert 'value="accepted_risk"' not in form
    res = _ignore(alice, env, job, seq="0", status="accepted_risk")
    assert res.status_code == 422 and "revoked" in res.text
    assert _ignore(alice, env, job, seq="0").status_code == 303


def test_only_things_that_exist_in_the_scan_can_be_targeted(env, team):
    alice, *_ = team
    job = _scan(alice, env, [_finding("r1")], 1000)
    for query in (
        "",
        "?seq=5",
        "?seq=x",
        "?seq=-1",
        "?path=nope.py",
        "?rule=nope",
        "?seq=0&path=a.py",
    ):
        assert alice.get(f"/analyses/{job}/ignore{query}").status_code == 404, query
    assert _ignore(alice, env, job, path="nope.py", scope="file").status_code == 404
    assert _ignore(alice, env, job, seq="0", scope="file").status_code == 422  # scope not offered


def test_a_whole_file_or_a_whole_rule_can_be_ignored_at_once(env, team):
    alice, *_ = team
    findings = [_finding("r1", "a.py", 1), _finding("r2", "a.py", 2),
                _finding("r1", "b.py", 3), _finding("r3", "c.py", 4)]  # fmt: skip
    job = _scan(alice, env, findings, 1000)
    assert _ignore(alice, env, job, path="a.py", scope="file").status_code == 303
    page = alice.get(f"/analyses/{job}").text
    assert _row("r2") not in page and _row("r3") in page and _row("r1") in page  # b.py's r1 stays
    assert _ignore(alice, env, job, rule="r1", scope="rule").status_code == 303
    page = alice.get(f"/analyses/{job}").text
    assert _row("r1") not in page and _row("r3") in page
    grouped = alice.get(f"/analyses/{job}?group=file&ignored=1").text
    assert "2 ignored</span>" in grouped and "1 ignored</span>" in grouped


def test_the_comparison_between_scans_leaves_ignored_issues_out(env, team):
    alice, *_ = team
    _scan(alice, env, [_finding("r1"), _finding("r2")], 1000)
    newest = _scan(alice, env, [_finding("r1"), _finding("r2")], 2000)
    assert "<strong>2</strong> unchanged" in alice.get(f"/projects/{PID}").text
    _ignore(alice, env, newest, seq="0", scope="rule")
    page = alice.get(f"/projects/{PID}").text
    assert "<strong>1</strong> unchanged" in page and "<strong>0</strong> resolved" in page


def test_counts_in_the_lists_and_the_api_leave_out_ignored_issues(env, team):
    alice, *_ = team
    old = _scan(alice, env, [_finding("r1"), _finding("r2", severity="low")], 1000)
    new = _scan(alice, env, [_finding("r1"), _finding("r2", severity="low")], 2000)
    _ignore(alice, env, new, seq="0", scope="rule")
    page = alice.get(f"/projects/{PID}").text
    assert page.count('<td class="num t-high">0</td>') == 1  # the scan it was made from
    assert page.count('<td class="num t-high">1</td>') == 1  # the earlier one is unchanged
    assert "+1 ignored" in page
    assert alice.get(f"/api/analyses/{old}").json()["findings_ignored"] == "0"
    api = alice.get(f"/api/analyses/{new}").json()
    assert (api["findings_high"], api["findings_low"], api["findings_ignored"]) == ("0", "1", "1")
    assert alice.get("/projects").status_code == 200 and alice.get("/").status_code == 200


def test_the_findings_api_hides_ignored_issues_unless_asked(env, team):
    alice, bob, _ = team
    job = _scan(alice, env, [_finding("r1"), _finding("r2", severity="low")], 1000)
    _ignore(alice, env, job, seq="0", reason="by hand")
    assert [f["rule"] for f in alice.get(f"/api/analyses/{job}/findings").json()] == ["r2"]
    both = alice.get(f"/api/analyses/{job}/findings?ignored=1").json()
    assert [f["rule"] for f in both] == ["r2", "r1"]
    note = both[1]["ignored"]
    assert note["status"] == "false_positive" and note["reason"] == "by hand"
    assert note["by"] == "dev-alice" and note["review_by"] is None
    assert bob.get(f"/api/analyses/{job}/findings").status_code == 404  # not a member
