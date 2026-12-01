import pytest
from fastapi.testclient import TestClient

from app import db, events
from app.main import app
from app.sessions import create_session
from app.settings import cookie_name

ORIGIN = {"Origin": "http://testserver"}


def _sign_in_as(env, monkeypatch, github_id, login):
    """A client with a real session for this account, in GitHub mode (no fake dev login)."""
    monkeypatch.setenv("AUTH_MODE", "github")
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(cookie_name(), create_session(env, github_id, login))
    return client


def _csrf_of(env, github_id):
    for key in env.keys("session:*"):
        if env.hget(key, "gid") == str(github_id):
            return env.hget(key, "csrf")
    raise AssertionError("no session")


@pytest.fixture
def admin(env, monkeypatch):
    monkeypatch.setenv("ADMIN_LOGINS", "boss")
    return _sign_in_as(env, monkeypatch, 1, "boss")


@pytest.fixture
def member(env, monkeypatch):
    db.record_login(2, "member", trusted=True)
    return _sign_in_as(env, monkeypatch, 2, "member")


def _post(client, env, gid, path, **data):
    return client.post(path, data={"csrf_token": _csrf_of(env, gid), **data}, headers=ORIGIN)


def test_the_page_is_invisible_to_everyone_but_administrators(member, env, monkeypatch):
    assert member.get("/admin").status_code == 404
    for path, data in (
        ("/admin/invite", {"who": "x"}),
        ("/admin/cancel-invite", {"key": "x"}),
        ("/admin/account", {"who": "1", "action": "block"}),
    ):
        assert _post(member, env, 2, path, **data).status_code == 404
    assert db.list_invites() == []
    anonymous = TestClient(app, follow_redirects=False)
    assert anonymous.get("/admin").status_code == 303


def test_administrators_see_the_page_and_the_menu_link(admin, env):
    page = admin.get("/admin")
    assert page.status_code == 200 and "Administration" in page.text
    assert 'href="/admin"' in admin.get("/").text


def test_members_do_not_get_the_menu_link(member):
    assert 'href="/admin"' not in member.get("/").text


def test_inviting_creates_an_invitation_and_cancelling_removes_it(admin, env):
    res = _post(admin, env, 1, "/admin/invite", who="@NewPerson")
    assert res.status_code == 303 and "notice=invited" in res.headers["location"]
    assert [r["key"] for r in db.list_invites()] == ["newperson"]
    assert "newperson" in admin.get("/admin").text
    res = _post(admin, env, 1, "/admin/cancel-invite", key="newperson", confirm="yes")
    assert "notice=cancelled" in res.headers["location"] and db.list_invites() == []


def test_an_invalid_name_is_refused_with_a_message(admin, env):
    res = _post(admin, env, 1, "/admin/invite", who="not a login!")
    assert "notice=invalid" in res.headers["location"]
    assert "GitHub login" in admin.get(res.headers["location"]).text
    assert db.list_invites() == []


def test_every_change_needs_the_csrf_token(admin, env):
    res = admin.post("/admin/invite", data={"who": "x", "csrf_token": "wrong"}, headers=ORIGIN)
    assert res.status_code == 403 and db.list_invites() == []


def test_revoking_blocking_and_allowing_an_account(admin, env, member):
    db.record_login(3, "other", trusted=True)
    assert (
        _post(admin, env, 1, "/admin/account", who="3", action="revoke", confirm="yes").status_code
        == 303
    )
    assert not db.access_allowed(3, "other")
    _post(admin, env, 1, "/admin/account", who="3", action="allow")
    assert db.access_allowed(3, "other")
    _post(admin, env, 1, "/admin/account", who="3", action="block", confirm="yes")
    assert db.is_blocked(3) and not db.access_allowed(3, "other")
    _post(admin, env, 1, "/admin/account", who="3", action="unblock")
    assert not db.is_blocked(3)


def test_revoking_ends_the_members_session(admin, member, env):
    assert member.get("/").status_code == 200
    _post(admin, env, 1, "/admin/account", who="2", action="revoke", confirm="yes")
    assert member.get("/").status_code == 303


def test_an_administrator_cannot_lock_themselves_or_another_administrator_out(
    admin, env, monkeypatch
):
    monkeypatch.setenv("ADMIN_LOGINS", "boss,9")
    db.record_login(1, "boss", trusted=True)
    db.record_login(9, "second-admin", trusted=True)
    res = _post(admin, env, 1, "/admin/account", who="1", action="block")
    assert "notice=self" in res.headers["location"]
    res = _post(admin, env, 1, "/admin/account", who="9", action="block")
    assert "notice=admin" in res.headers["location"]
    assert not db.is_blocked(1) and not db.is_blocked(9)


def test_unknown_targets_and_actions_are_refused(admin, env):
    res = _post(admin, env, 1, "/admin/account", who="12345", action="block")
    assert "notice=unknown" in res.headers["location"]
    res = _post(admin, env, 1, "/admin/account", who="abc", action="block")
    assert "notice=invalid" in res.headers["location"]
    assert _post(admin, env, 1, "/admin/account", who="1", action="explode").status_code == 422


def test_unknown_notice_keys_show_nothing(admin):
    page = admin.get("/admin?notice=<script>alert(1)</script>")
    assert page.status_code == 200 and "<script>alert" not in page.text


def test_a_numeric_admin_entry_survives_a_rename(monkeypatch):
    monkeypatch.setenv("ADMIN_LOGINS", "4242")
    assert db.is_admin(4242, "any-name-now")
    assert not db.is_admin(4243, "any-name-now")


def test_in_dev_mode_the_fake_user_is_an_administrator(client):
    client.post("/auth/dev/login", data={"login": "dev-a"}, headers=ORIGIN)
    assert client.get("/admin").status_code == 200


def test_the_event_log_is_for_administrators_only(admin, member):
    assert member.get("/admin/log").status_code == 404
    page = admin.get("/admin/log")
    assert page.status_code == 200 and "Event log" in page.text


def test_admin_actions_and_rejected_requests_are_logged(admin, env):
    from app import events

    _post(admin, env, 1, "/admin/invite", who="newperson")
    admin.post("/admin/invite", data={"who": "x", "csrf_token": "wrong"}, headers=ORIGIN)
    kinds = {(e["kind"], e["actor"]) for e in events.recent()[0]}
    assert ("admin.invite", "boss") in kinds and ("csrf_rejected", "boss") in kinds
    page = admin.get("/admin/log?level=warning").text
    # "admin.invite" is also an option of the kind filter: look at the table cells only
    assert '<td class="nowrap">csrf_rejected</td>' in page
    assert '<td class="nowrap">admin.invite</td>' not in page
    assert "newperson" in admin.get("/admin/log?kind=admin.invite").text


def test_event_text_from_users_is_escaped_in_the_page(admin):
    from app import events

    events.record("info", "x", "<script>alert(1)</script>", actor="a<b>")
    page = admin.get("/admin/log").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


def test_unhandled_errors_are_logged_without_their_message(env, monkeypatch):
    from app import events

    @app.get("/boom-test")
    def boom():
        raise RuntimeError("secret detail")

    try:
        quiet = TestClient(app, raise_server_exceptions=False)
        assert quiet.get("/boom-test").status_code == 500
    finally:
        app.router.routes[:] = [
            r for r in app.router.routes if getattr(r, "path", "") != "/boom-test"
        ]
    row = events.recent(min_level="error")[0][0]
    assert row["kind"] == "server_error" and "RuntimeError" in row["message"]
    assert "secret detail" not in row["message"]


def test_revoking_and_blocking_ask_first_but_allowing_does_not(admin, member, env):
    res = _post(admin, env, 1, "/admin/account", who="2", action="block")
    assert res.status_code == 200 and "Block account 2?" in res.text
    assert not db.is_blocked(2)
    res = _post(admin, env, 1, "/admin/account", who="2", action="revoke")
    assert res.status_code == 200 and "Revoke access of account 2?" in res.text
    assert member.get("/").status_code == 200
    res = _post(admin, env, 1, "/admin/cancel-invite", key="x")
    assert res.status_code == 200 and "Cancel this invitation?" in res.text


def test_the_admin_page_shows_the_state_of_the_backup(admin, env):
    page = admin.get("/admin").text
    assert "Database backup" in page and "No backup has been reported" in page
    events.record("info", "backup", "copy made: a.db.gpg, 241 bytes, encrypted", source="backup")
    assert "Last copy made" in admin.get("/admin").text
    events.record("error", "backup", "backup failed: gpg", source="backup")
    page = admin.get("/admin").text
    assert "The last backup failed" in page and "journalctl -u codecheck-backup" in page
