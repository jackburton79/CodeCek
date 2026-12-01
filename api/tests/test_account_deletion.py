"""Deleting an account and its personal data (app/erasure.py, GDPR review point G-01)."""

import json
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, erasure, events, exclusions, history, membership, uploads
from app.main import app
from app.sessions import create_session
from app.settings import cookie_name

ORIGIN = {"Origin": "http://testserver"}
SOLO = "https://github.com/alice/solo"
SHARED = "https://github.com/bob/shared"


def _scan(project, uid, repo, job, by):
    history.record_queued(job, uid, repo, project, {"status": "queued", "created": "1", "by": by})


def _rows(sql, *args):
    with closing(db.connect()) as conn:
        return conn.execute(sql, args).fetchall()


@pytest.fixture
def world(env):
    """alice (id 2) has a project of her own and is a scanner in bob's (id 3) shared project."""
    db.record_login(2, "alice", trusted=True)
    db.record_login(3, "bob", trusted=True)
    solo = membership.for_new_scan("gh2", SOLO)
    shared = membership.for_new_scan("gh3", SHARED)
    membership.add(shared, "alice", "scanner")
    _scan(solo, "gh2", SOLO, "job-solo", "alice")
    _scan(shared, "gh2", SHARED, "job-alice", "alice")
    _scan(shared, "gh3", SHARED, "job-bob", "bob")
    env.hset(history.job_key("job-solo"), mapping={"status": "queued", "owner": "gh2"})
    uploads.create(solo, "solo-ci", "gh2")
    uploads.create(shared, "alice-ci", "gh2")
    exclusions.set_project(shared, ["vendor/**"], "alice")
    with closing(db.connect()) as conn:
        conn.execute(
            "INSERT INTO suppressions (id, project, scope, rule, status, reason, created_by,"
            " created, since) VALUES ('s1', ?, 'rule', 'r', 'false_positive', 'x', 'alice', 1, 1)",
            (shared,),
        )
        conn.commit()
    events.record("info", "member.added", "added alice (gh2) as scanner", actor="bob")
    events.record("info", "admin.block", "account 2", actor="boss")
    events.record("info", "scan.created", "scan by alicejones", actor="alice")
    events.record("info", "backup", "copy made: 2 MB", source="backup")
    return {"solo": solo, "shared": shared}


def test_the_plan_lists_what_will_happen_and_changes_nothing(world):
    todo = erasure.plan("alice")
    assert (todo.github_id, todo.login, todo.problem) == (2, "alice", "")
    assert todo.delete_projects == [SOLO] and todo.leave_projects == [SHARED]
    assert _rows("SELECT 1 FROM accounts WHERE github_id = 2")


def test_deleting_removes_the_account_and_its_traces(world, env):
    erasure.delete_account(env, "@Alice")
    assert not _rows("SELECT 1 FROM accounts WHERE github_id = 2")
    assert not _rows("SELECT 1 FROM project_members WHERE uid = 'gh2'")
    # Her own project goes with its scans, tokens and Redis state.
    assert not _rows("SELECT 1 FROM projects WHERE id = ?", world["solo"])
    assert not _rows("SELECT 1 FROM scans WHERE project = ?", world["solo"])
    assert not _rows("SELECT 1 FROM upload_tokens WHERE project = ?", world["solo"])
    assert not env.exists(history.job_key("job-solo"))
    # The shared project stays, with her scan, under the neutral label.
    scan = _rows("SELECT owner, meta FROM scans WHERE id = 'job-alice'")[0]
    assert scan["owner"] == erasure.DELETED_LABEL
    assert json.loads(scan["meta"])["by"] == erasure.DELETED_LABEL
    bob = _rows("SELECT meta FROM scans WHERE id = 'job-bob'")[0]
    assert json.loads(bob["meta"])["by"] == "bob"
    token = _rows("SELECT revoked, created_by FROM upload_tokens WHERE name = 'alice-ci'")[0]
    assert (token["revoked"], token["created_by"]) == (1, erasure.DELETED_LABEL)
    assert _rows("SELECT created_by FROM suppressions")[0][0] == erasure.DELETED_LABEL
    assert _rows("SELECT updated_by FROM project_exclusions")[0][0] == erasure.DELETED_LABEL


def test_entries_are_found_by_id_and_a_reused_login_is_left_alone(world, env):
    shared = world["shared"]
    with closing(db.connect()) as conn:
        conn.executemany(
            "INSERT INTO suppressions (id, project, scope, rule, status, reason, created_by,"
            " created_by_uid, created, since)"
            " VALUES (?, ?, 'rule', 'r', 'false_positive', 'x', ?, ?, 1, 1)",
            [
                ("s2", shared, "alice-old", "gh2"),  # hers, written before she changed her login
                ("s3", shared, "alice", "gh9"),  # someone else who now has the login "alice"
            ],
        )
        conn.commit()
    erasure.delete_account(env, "alice")
    got = {r[0]: r[1] for r in _rows("SELECT id, created_by FROM suppressions")}
    assert got["s1"] == erasure.DELETED_LABEL  # older entry without an id: found by login
    assert got["s2"] == erasure.DELETED_LABEL  # found by id although the login differs
    assert got["s3"] == "alice"  # has an id of its own: not touched because of the login


def test_an_exclusion_written_with_an_id_is_found_by_id(world, env):
    exclusions.set_project(world["shared"], ["x/**"], "alice-old", "gh2")
    erasure.delete_account(env, "alice")
    row = _rows("SELECT updated_by, updated_by_uid FROM project_exclusions")[0]
    assert (row[0], row[1]) == (erasure.DELETED_LABEL, None)


def test_the_event_log_no_longer_names_the_person(world, env):
    erasure.delete_account(env, "alice")
    log = [(r["actor"], r["message"]) for r in _rows("SELECT actor, message FROM events")]
    assert ("bob", "added deleted-user (deleted-user) as scanner") in log
    assert ("boss", "account deleted-user") in log
    # Whole words only: another login that contains hers is left alone.
    assert ("deleted-user", "scan by alicejones") in log
    assert ("", "copy made: 2 MB") in log  # numbers that are not her id stay


def test_an_invitation_alone_is_deleted_too(env):
    db.invite("carol")
    db.invite("12345")
    assert erasure.delete_account(env, "carol").exists
    assert erasure.delete_account(env, "12345").exists
    assert db.list_invites() == []
    assert not erasure.plan("nobody").exists


def test_the_only_owner_of_a_shared_project_cannot_be_deleted(world, env):
    todo = erasure.delete_account(env, "bob")
    assert "only owner" in todo.problem and SHARED in todo.problem
    assert _rows("SELECT 1 FROM accounts WHERE github_id = 3")
    # Once alice is an owner too, bob can go and the project stays with her.
    membership.set_role(world["shared"], "gh2", "owner")
    assert erasure.delete_account(env, "bob").problem == ""
    assert _rows("SELECT 1 FROM projects WHERE id = ?", world["shared"])


def test_administrators_cannot_be_deleted(world, env, monkeypatch):
    monkeypatch.setenv("ADMIN_LOGINS", "alice")
    assert "ADMIN_LOGINS" in erasure.delete_account(env, "alice").problem
    assert _rows("SELECT 1 FROM accounts WHERE github_id = 2")


def test_a_blocked_account_keeps_only_its_id_and_the_block(world, env):
    db.set_blocked_by_id(2, True)
    erasure.delete_account(env, "alice")
    row = _rows("SELECT login, blocked, allowed FROM accounts WHERE github_id = 2")[0]
    assert (row["login"], row["blocked"], row["allowed"]) == ("(deleted)", 1, 0)
    assert db.record_login(2, "alice") is False


def test_an_open_session_ends_on_the_next_request(world, env, monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "github")
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(cookie_name(), create_session(env, 2, "alice"))
    assert client.get("/").status_code == 200
    erasure.delete_account(env, "alice")
    assert client.get("/").status_code == 303


def _csrf_of(env, github_id):
    for key in env.keys("session:*"):
        if env.hget(key, "gid") == str(github_id):
            return env.hget(key, "csrf")
    raise AssertionError("no session")


def test_the_admin_page_asks_for_confirmation_then_deletes(world, env, monkeypatch):
    monkeypatch.setenv("ADMIN_LOGINS", "boss")
    monkeypatch.setenv("AUTH_MODE", "github")
    admin = TestClient(app, follow_redirects=False)
    admin.cookies.set(cookie_name(), create_session(env, 1, "boss"))
    form = {"csrf_token": _csrf_of(env, 1), "who": "2", "action": "delete"}
    page = admin.post("/admin/account", data=form, headers=ORIGIN)
    assert page.status_code == 200 and "Delete the account" in page.text and SOLO in page.text
    assert _rows("SELECT 1 FROM accounts WHERE github_id = 2")  # nothing deleted yet
    done = admin.post("/admin/account", data={**form, "confirm": "yes"}, headers=ORIGIN)
    assert done.status_code == 303 and "notice=deleted" in done.headers["location"]
    assert not _rows("SELECT 1 FROM accounts WHERE github_id = 2")
    last = events.recent(kind="admin.delete_account")[0][0]
    assert last["actor"] == "boss" and "alice" not in last["message"]


def test_the_admin_page_refuses_the_only_owner_of_a_shared_project(world, env, monkeypatch):
    monkeypatch.setenv("ADMIN_LOGINS", "boss")
    monkeypatch.setenv("AUTH_MODE", "github")
    admin = TestClient(app, follow_redirects=False)
    admin.cookies.set(cookie_name(), create_session(env, 1, "boss"))
    form = {"csrf_token": _csrf_of(env, 1), "who": "3", "action": "delete", "confirm": "yes"}
    res = admin.post("/admin/account", data=form, headers=ORIGIN)
    assert "notice=sole_owner" in res.headers["location"]
    assert _rows("SELECT 1 FROM accounts WHERE github_id = 3")


def test_the_command_line_deletes_only_after_the_login_is_typed_again(world, env, monkeypatch):
    from app import manage, redis_client

    monkeypatch.setattr(redis_client, "get_redis", lambda: env)
    monkeypatch.setattr("builtins.input", lambda prompt: "bob")
    assert manage._delete_account("alice", yes=False) == 1
    assert _rows("SELECT 1 FROM accounts WHERE github_id = 2")
    monkeypatch.setattr("builtins.input", lambda prompt: "Alice")
    assert manage._delete_account("alice", yes=False) == 0
    assert not _rows("SELECT 1 FROM accounts WHERE github_id = 2")
    assert events.recent(kind="account.deleted")[0][0]["actor"] == "cli"
