"""Scan history in SQLite: scans outlive Redis, and only their owner sees them."""

import json
import uuid

from fastapi.testclient import TestClient

from app import history, store
from app.main import app

ORIGIN = {"Origin": "http://testserver"}
REPO = "https://github.com/owner/repo"


def _login(client, name="dev-a"):
    return client.post("/auth/dev/login", data={"login": name}, headers=ORIGIN)


def _session(env, login="dev-a"):
    for key in env.keys("session:*"):
        if env.hget(key, "login") == login:
            return env.hgetall(key)
    raise AssertionError("no session")


def _create(client, env, repo=REPO, login="dev-a"):
    res = client.post(
        "/analyses",
        data={"repo_url": repo, "csrf_token": _session(env, login)["csrf"]},
        headers=ORIGIN,
    )
    assert res.status_code == 303
    env.delete("rl:submit:" + _session(env, login)["uid"])  # keep the hourly budget out of it
    return res.headers["location"].rsplit("/", 1)[1]


def _finding(rule="r1", severity="high"):
    return {"rule": rule, "tool": "semgrep", "severity": severity, "category": "security",
            "cwe": None, "file": "a.py", "line": 3, "end_line": 3, "message": "m"}  # fmt: skip


def _complete(env, job_id, findings, **extra):
    env.set(f"analysis:{job_id}:findings", json.dumps(findings))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium", "low")}
    env.hset(
        f"analysis:{job_id}",
        mapping={"status": "completed", "tools_run": "semgrep",
                 **{f"findings_{k}": v for k, v in counts.items()}, **extra},
    )  # fmt: skip


def _expire(env, job_id):
    env.delete(f"analysis:{job_id}", f"analysis:{job_id}:findings")


def test_a_queued_scan_has_a_row_before_it_reaches_the_queue(client, env):
    _login(client)
    job_id = _create(client, env)
    uid = _session(env)["uid"]
    scan = history.get_scan(env, uid, job_id)
    assert scan["status"] == "queued" and scan["repo_url"] == REPO
    assert not env.exists(f"user:{uid}:analyses")  # the old Redis index is no longer written


def test_finished_scan_survives_redis_expiry(client, env):
    _login(client)
    job_id = _create(client, env)
    _complete(env, job_id, [_finding(), _finding("r2", "low")], commit="a" * 40, branch="main")
    assert client.get(f"/analyses/{job_id}").status_code == 200  # copies it
    _expire(env, job_id)
    page = client.get(f"/analyses/{job_id}")
    assert page.status_code == 200
    assert "aaaaaaaaaaaa" in page.text and "main" in page.text
    findings = client.get(f"/api/analyses/{job_id}/findings").json()
    assert [f["rule"] for f in findings] == ["r1", "r2"]
    assert client.get(f"/api/analyses/{job_id}").json()["status"] == "completed"


def test_sweep_copies_results_nobody_looked_at(client, env):
    _login(client)
    job_id = _create(client, env)
    _complete(env, job_id, [_finding()])
    assert history.sweep(env) == 1
    _expire(env, job_id)
    assert history.sweep(env) == 0  # nothing active left
    uid = _session(env)["uid"]
    assert history.get_scan(env, uid, job_id)["findings_high"] == "1"
    assert len(history.load_findings(env, job_id)) == 1


def test_a_scan_whose_redis_state_vanished_is_marked_lost(client, env):
    _login(client)
    job_id = _create(client, env)
    _expire(env, job_id)  # Redis restarted while the scan was queued
    history.sweep(env)
    scan = history.get_scan(env, _session(env)["uid"], job_id)
    assert scan["status"] == "failed" and "lost" in scan["error"]


def test_running_scan_is_shown_live_and_not_stored(client, env):
    _login(client)
    job_id = _create(client, env)
    env.hset(f"analysis:{job_id}", mapping={"status": "running", "stage": "semgrep"})
    uid = _session(env)["uid"]
    assert history.get_scan(env, uid, job_id)["status"] == "running"
    _expire(env, job_id)
    assert history.get_scan(env, uid, job_id)["status"] == "failed"


def test_finishing_twice_stores_the_findings_once(client, env):
    _login(client)
    job_id = _create(client, env)
    _complete(env, job_id, [_finding()])
    history.sweep(env)
    # A second copy (another request racing the sweeper) finds the row already finished.
    history.sync(env, [_raw_row(job_id)])
    assert len(history.load_findings(env, job_id)) == 1


def _raw_row(job_id):
    from contextlib import closing

    from app import db

    with closing(db.connect()) as conn:
        return conn.execute("SELECT * FROM scans WHERE id = ?", (job_id,)).fetchone()


def test_other_users_never_see_stored_scans(client, env):
    _login(client, "dev-a")
    job_id = _create(client, env)
    _complete(env, job_id, [_finding()])
    history.sweep(env)
    _expire(env, job_id)
    other = TestClient(app, follow_redirects=False)
    _login(other, "dev-b")
    assert other.get(f"/analyses/{job_id}").status_code == 404
    assert other.get(f"/api/analyses/{job_id}/findings").status_code == 404
    assert other.get(f"/projects/{store.project_id(REPO)}").status_code == 404
    assert history.get_scan(env, _session(env, "dev-b")["uid"], job_id) is None


def test_project_history_outlives_redis(client, env):
    _login(client)
    first = _create(client, env)
    _complete(env, first, [_finding("gone")])
    history.sweep(env)
    second = _create(client, env)
    _complete(env, second, [_finding("fresh")])
    history.sweep(env)
    _expire(env, first)
    _expire(env, second)
    page = client.get(f"/projects/{store.project_id(REPO)}").text
    assert "fresh" in page and "gone" in page  # the comparison still works
    assert "/analyses/" + first in page and "/analyses/" + second in page


def test_old_scans_of_a_project_are_pruned(client, env, monkeypatch):
    monkeypatch.setattr(history, "MAX_SCANS_PER_PROJECT", 2)
    _login(client)
    ids = []
    for _ in range(3):
        job_id = _create(client, env)
        _complete(env, job_id, [_finding()])
        history.sweep(env)
        ids.append(job_id)
    kept = [s["id"] for s in history.project_scans(env, store.project_id(REPO))]
    assert kept == [ids[2], ids[1]]
    _expire(env, ids[0])
    assert history.load_findings(env, ids[0]) == []  # its findings went with it


def test_deleting_a_scan_removes_it_everywhere(client, env):
    _login(client)
    job_id = _create(client, env)
    _complete(env, job_id, [_finding()])
    history.sweep(env)
    res = client.post(
        f"/analyses/{job_id}/delete",
        data={"csrf_token": _session(env)["csrf"], "confirm": "yes"},
        headers=ORIGIN,
    )
    assert res.status_code == 303
    assert client.get(f"/analyses/{job_id}").status_code == 404
    assert history.load_findings(env, job_id) == []


def test_scans_from_the_redis_only_version_are_imported_once(client, env):
    _login(client)
    uid = _session(env)["uid"]
    job_id = str(uuid.uuid4())
    env.hset(
        f"analysis:{job_id}",
        mapping={"status": "completed", "repo_url": REPO, "owner": uid, "created": "1700000000",
                 "findings_high": "1", "findings_medium": "0", "findings_low": "0"},
    )  # fmt: skip
    env.set(f"analysis:{job_id}:findings", json.dumps([_finding()]))
    foreign = str(uuid.uuid4())  # a hash that names another owner is never imported
    env.hset(
        f"analysis:{foreign}",
        mapping={"status": "completed", "repo_url": REPO, "owner": "gh999", "created": "1"},
    )
    env.zadd(f"user:{uid}:analyses", {job_id: 1700000000, foreign: 1700000000})
    assert client.get("/").status_code == 200
    assert not env.exists(f"user:{uid}:analyses")
    _expire(env, job_id)
    assert history.get_scan(env, uid, job_id)["status"] == "completed"
    assert len(history.load_findings(env, job_id)) == 1
    assert history.get_scan(env, uid, foreign) is None


def test_findings_link_to_the_line_at_the_scanned_commit(client, env):
    _login(client)
    job_id = _create(client, env)
    finding = {**_finding(), "file": "src/a b.py", "line": 7}
    _complete(env, job_id, [finding], commit="d" * 40)
    page = client.get(f"/analyses/{job_id}").text
    assert f'href="{REPO}/blob/{"d" * 40}/src/a%20b.py#L7"' in page


def test_source_links_are_built_only_from_safe_values():
    sha = "e" * 40
    ok = {"repo_url": "https://codeberg.org/o/r.git", "commit": sha}
    assert store.source_url(ok, {"file": "x.py", "line": 2}) == (
        f"https://codeberg.org/o/r/src/commit/{sha}/x.py#L2"
    )
    gitlab = {"repo_url": "https://gitlab.com/o/r", "commit": sha}
    assert store.source_url(gitlab, {"file": "x.py", "line": 0}).endswith(f"/-/blob/{sha}/x.py#L1")
    assert store.source_url({"repo_url": REPO}, {"file": "x.py"}) is None  # no commit recorded
    assert store.source_url({**ok, "commit": "HEAD"}, {"file": "x.py"}) is None
    assert store.source_url({**ok, "repo_url": "https://evil.example/o/r"}, {"file": "x"}) is None
    for bad in ("../x.py", "/etc/passwd", "a//b", "./a"):
        assert store.source_url(ok, {"file": bad, "line": 1}) is None
    quoted = store.source_url(ok, {"file": 'a"><script>.py', "line": 1})
    assert '"' not in quoted and "<" not in quoted


def test_export_downloads_the_findings_with_the_filters(client, env):
    _login(client)
    job_id = _create(client, env)
    _complete(env, job_id, [_finding("sql", "high"), _finding("style", "low")])
    res = client.get(f"/analyses/{job_id}/export.md")
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/markdown")
    assert res.headers["content-disposition"].startswith('attachment; filename="codecek-')
    assert "`sql`" in res.text and "`style`" in res.text
    only = client.get(f"/analyses/{job_id}/export.md?severity=high").text
    assert "`sql`" in only and "`style`" not in only
    assert "Filters: severity high" in only


def test_export_is_for_members_only(client, env):
    _login(client)
    job_id = _create(client, env)
    _complete(env, job_id, [_finding()])
    other = TestClient(app, follow_redirects=False)
    _login(other, "dev-b")
    assert other.get(f"/analyses/{job_id}/export.md").status_code == 404
