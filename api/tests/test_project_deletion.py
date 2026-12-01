"""Owners can delete a whole project (app/erasure.py delete_project, GDPR review point G-04)."""

from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, erasure, events, exclusions, history, membership, uploads
from app.main import app
from app.sessions import create_session
from app.settings import cookie_name

ORIGIN = {"Origin": "http://testserver"}
REPO = "https://github.com/alice/app"


def _count(sql, *args):
    with closing(db.connect()) as conn:
        return conn.execute(sql, args).fetchone()[0]


# What a finished scan carries: the project page reads the counts.
COUNTS = {"findings_high": "1", "findings_medium": "0", "findings_low": "2"}


def _scan(project, job, status="completed"):
    data = {"status": status, "created": "1", **(COUNTS if status == "completed" else {})}
    history.record_queued(job, "gh2", REPO, project, data)


@pytest.fixture
def project(env):
    """alice (id 2) owns a project shared with bob (id 3), with two finished scans."""
    db.record_login(2, "alice", trusted=True)
    db.record_login(3, "bob", trusted=True)
    pid = membership.for_new_scan("gh2", REPO)
    membership.add(pid, "bob", "scanner")
    for job in ("job-1", "job-2"):
        _scan(pid, job)
        env.hset(
            history.job_key(job),
            mapping={"status": "completed", "owner": "gh2", "repo_url": REPO, **COUNTS},
        )
    with closing(db.connect()) as conn:
        conn.execute("UPDATE scans SET status = 'completed' WHERE project = ?", (pid,))
        conn.commit()
    uploads.create(pid, "ci", "gh2")
    exclusions.set_project(pid, ["vendor/**"], "alice")
    return pid


def _client(env, monkeypatch, github_id, login):
    monkeypatch.setenv("AUTH_MODE", "github")
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(cookie_name(), create_session(env, github_id, login))
    return client


def _csrf(env, github_id):
    for key in env.keys("session:*"):
        if env.hget(key, "gid") == str(github_id):
            return env.hget(key, "csrf")
    raise AssertionError("no session")


def test_deleting_removes_everything_in_the_project(project, env):
    assert erasure.delete_project(env, project) == 2
    for table in ("projects WHERE id", "project_members WHERE project", "scans WHERE project",
                  "upload_tokens WHERE project", "project_exclusions WHERE project"):  # fmt: skip
        assert _count(f"SELECT COUNT(*) FROM {table} = ?", project) == 0  # noqa: S608
    assert not env.exists(history.job_key("job-1"))


def test_a_project_with_a_running_scan_is_not_deleted(project, env):
    _scan(project, "job-3", status="running")
    with pytest.raises(erasure.ProjectBusyError):
        erasure.delete_project(env, project)
    assert _count("SELECT COUNT(*) FROM scans WHERE project = ?", project) == 3


def test_the_busy_query_lists_every_active_status():
    for status in history.ACTIVE:
        assert f"'{status}'" in erasure._SQL_PROJECT_BUSY
    assert erasure._SQL_PROJECT_BUSY.count("'") == 2 * len(history.ACTIVE)


def test_the_owner_confirms_then_deletes(project, env, monkeypatch):
    alice = _client(env, monkeypatch, 2, "alice")
    assert "Delete this project" in alice.get(f"/projects/{project}/settings").text
    form = {"csrf_token": _csrf(env, 2)}
    page = alice.post(f"/projects/{project}/delete", data=form, headers=ORIGIN)
    assert page.status_code == 200 and "Delete the project" in page.text and "2 scans" in page.text
    assert _count("SELECT COUNT(*) FROM projects WHERE id = ?", project) == 1
    done = alice.post(
        f"/projects/{project}/delete", data={**form, "confirm": "yes"}, headers=ORIGIN
    )
    assert done.status_code == 303 and done.headers["location"] == "/projects?notice=deleted"
    assert _count("SELECT COUNT(*) FROM projects WHERE id = ?", project) == 0
    assert "Project deleted" in alice.get("/projects?notice=deleted").text
    assert events.recent(kind="project.deleted")[0][0]["actor"] == "alice"


def test_other_roles_cannot_delete(project, env, monkeypatch):
    bob = _client(env, monkeypatch, 3, "bob")
    assert "Delete this project" not in bob.get(f"/projects/{project}/settings").text
    form = {"csrf_token": _csrf(env, 3), "confirm": "yes"}
    assert bob.post(f"/projects/{project}/delete", data=form, headers=ORIGIN).status_code == 403
    assert _count("SELECT COUNT(*) FROM projects WHERE id = ?", project) == 1


def test_non_members_get_not_found(project, env, monkeypatch):
    db.record_login(4, "carol", trusted=True)
    carol = _client(env, monkeypatch, 4, "carol")
    form = {"csrf_token": _csrf(env, 4), "confirm": "yes"}
    assert carol.post(f"/projects/{project}/delete", data=form, headers=ORIGIN).status_code == 404


def test_a_running_scan_is_reported_on_the_page(project, env, monkeypatch):
    _scan(project, "job-3", status="running")
    alice = _client(env, monkeypatch, 2, "alice")
    form = {"csrf_token": _csrf(env, 2), "confirm": "yes"}
    res = alice.post(f"/projects/{project}/delete", data=form, headers=ORIGIN)
    assert res.status_code == 409 and "still running" in res.text
