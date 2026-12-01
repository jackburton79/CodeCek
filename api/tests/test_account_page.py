"""The user's own account page and self-service deletion (app/account_routes.py)."""

from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, events, membership
from app.main import app
from app.sessions import create_session
from app.settings import cookie_name

ORIGIN = {"Origin": "http://testserver"}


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


def _exists(github_id):
    with closing(db.connect()) as conn:
        row = conn.execute("SELECT 1 FROM accounts WHERE github_id = ?", (github_id,)).fetchone()
    return row is not None


@pytest.fixture
def alice(env, monkeypatch):
    db.record_login(2, "alice", trusted=True)
    membership.for_new_scan("gh2", "https://github.com/alice/solo")
    return _client(env, monkeypatch, 2, "alice")


def test_the_page_shows_what_would_be_deleted(alice):
    page = alice.get("/account")
    assert page.status_code == 200
    assert "Delete my account" in page.text and "https://github.com/alice/solo" in page.text
    assert 'href="/account"' in alice.get("/").text


def test_the_page_needs_a_session():
    anonymous = TestClient(app, follow_redirects=False)
    assert anonymous.get("/account").status_code == 303


def test_a_wrong_login_deletes_nothing(alice, env):
    res = alice.post(
        "/account/delete", data={"csrf_token": _csrf(env, 2), "login": "bob"}, headers=ORIGIN
    )
    assert res.status_code == 422 and "exactly" in res.text
    assert _exists(2)


def test_a_missing_csrf_token_is_refused(alice, env):
    res = alice.post("/account/delete", data={"csrf_token": "x", "login": "alice"}, headers=ORIGIN)
    assert res.status_code == 403
    assert _exists(2)


def test_deleting_signs_out_and_says_so(alice, env):
    res = alice.post(
        "/account/delete", data={"csrf_token": _csrf(env, 2), "login": "@Alice"}, headers=ORIGIN
    )
    assert res.status_code == 303 and res.headers["location"] == "/login?notice=deleted"
    assert not _exists(2)
    assert env.keys("session:*") == []
    assert "have been deleted" in alice.get("/login?notice=deleted").text
    assert alice.get("/").status_code == 303
    last = events.recent(kind="account.deleted")[0][0]
    assert "alice" not in last["actor"] + last["message"]


def test_the_only_owner_of_a_shared_project_is_told_what_to_do(env, monkeypatch):
    db.record_login(2, "alice", trusted=True)
    db.record_login(3, "bob", trusted=True)
    project = membership.for_new_scan("gh2", "https://github.com/alice/shared")
    membership.add(project, "bob", "viewer")
    alice = _client(env, monkeypatch, 2, "alice")
    assert "make another member owner" in alice.get("/account").text
    res = alice.post(
        "/account/delete", data={"csrf_token": _csrf(env, 2), "login": "alice"}, headers=ORIGIN
    )
    assert res.status_code == 409
    assert _exists(2)


def test_an_unknown_notice_shows_nothing(client):
    assert "alert ok" not in client.get("/login?notice=<b>x</b>").text
