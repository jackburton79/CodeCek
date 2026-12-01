"""Sign in with GitHub through the real routes, with a scripted GitHub (no network)."""

import base64
import hashlib
import json
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from app import auth_routes, db
from app.auth_routes import get_github_http
from app.github_oauth import GitHubAuthError
from app.main import app
from app.security import sha256_hex
from app.sessions import create_session

ORIGIN = {"Origin": "http://testserver"}


class FakeGitHub:
    """Stands in for GitHub: records what the app sends and answers as scripted."""

    def __init__(self):
        self.user = {"id": 4242, "login": "octocat"}
        self.token = {"access_token": "gho_fake", "token_type": "bearer"}
        self.fail = False
        self.requests = []

    def request(self, method, url, *, headers, data=None):
        self.requests.append((method, url, headers, data))
        if self.fail:
            raise GitHubAuthError("network error: simulated")
        if url.endswith("/access_token"):
            return 200, json.dumps(self.token).encode()
        return 200, json.dumps(self.user).encode()


@pytest.fixture
def github(env, monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "github")
    monkeypatch.setenv("GITHUB_CLIENT_ID", "client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "client-secret-value")
    monkeypatch.setenv("PUBLIC_URL", "https://codecek.example")
    fake = FakeGitHub()
    app.dependency_overrides[get_github_http] = lambda: fake
    db.record_login(
        4242, "octocat", trusted=True
    )  # the fake user is a member unless a test says no
    return fake


def _start(client):
    res = client.get("/auth/github/login")
    assert res.status_code == 303
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(res.headers["location"]).query))
    return res, query


def _sessions(env):
    return env.keys("session:*")


def test_login_page_offers_github_and_no_password_form(client, github):
    page = client.get("/login").text
    assert 'href="/auth/github/login"' in page
    assert "password" not in page.lower() and "/auth/dev/login" not in page


def test_dev_login_page_has_no_github_link(client, env):
    page = client.get("/login").text
    assert "/auth/dev/login" in page and "/auth/github/login" not in page


def test_start_redirects_to_github_with_state_and_pkce(client, github, env):
    res, query = _start(client)
    assert res.headers["location"].startswith("https://github.com/login/oauth/authorize?")
    assert query["client_id"] == "client-id"
    assert query["redirect_uri"] == "https://codecek.example/auth/github/callback"
    assert query["code_challenge_method"] == "S256" and "scope" not in query
    assert "client-secret-value" not in res.headers["location"]
    cookie = res.headers["set-cookie"].lower()
    assert "oauth-state=" in cookie and "httponly" in cookie and "samesite=lax" in cookie
    key = f"oauth:{sha256_hex(query['state'])}"
    assert env.exists(key) and 0 < env.ttl(key) <= 600
    # The challenge sent to GitHub is the hash of the verifier kept on the server.
    digest = hashlib.sha256(env.hget(key, "verifier").encode()).digest()
    assert query["code_challenge"] == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def test_full_sign_in(client, github, env):
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "the-code", "state": query["state"]})
    assert res.status_code == 303 and res.headers["location"] == "/"
    (key,) = _sessions(env)
    assert env.hget(key, "login") == "octocat" and env.hget(key, "gid") == "4242"
    assert env.hget(key, "uid") == "gh4242"
    assert not env.keys("oauth:*")  # the state was used up
    assert [r["github_id"] for r in db.list_accounts()] == [4242]
    assert client.get("/").status_code == 200
    # What was sent to GitHub: the code and the stored verifier, never the state or the cookie.
    token_request = github.requests[0]
    form = dict(urllib.parse.parse_qsl(token_request[3].decode()))
    assert form["code"] == "the-code" and form["client_secret"] == "client-secret-value"
    sent = hashlib.sha256(form["code_verifier"].encode()).digest()
    assert query["code_challenge"] == base64.urlsafe_b64encode(sent).rstrip(b"=").decode()
    assert github.requests[1][2]["Authorization"] == "Bearer gho_fake"
    # The state cookie is cleared with the same attributes it was set with.
    assert any(
        "oauth-state=" in c and "max-age=0" in c.lower() for c in res.headers.get_list("set-cookie")
    )


def test_state_must_match_the_browser_that_started_the_sign_in(client, github, env):
    _, query = _start(client)
    attacker = TestClient(app, follow_redirects=False)  # no state cookie: login CSRF attempt
    res = attacker.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 400 and not _sessions(env) and not github.requests


def test_wrong_state_is_refused(client, github, env):
    _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": "not-the-state"})
    assert res.status_code == 400 and not _sessions(env) and not github.requests


@pytest.mark.parametrize("bad", ["é", "stato-ß", "\u202e", "😀"])
def test_non_ascii_state_is_a_400_not_a_crash(client, github, env, bad):
    """SEC-014: hmac.compare_digest raises TypeError on non-ASCII str."""
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": bad})
    assert res.status_code == 400
    # httpx cannot put a non-ASCII value in its cookie jar, so the Cookie header goes out as bytes.
    cookie = {"Cookie": f"oauth-state={bad}".encode()}
    res = client.get(
        "/auth/github/callback", params={"code": "c", "state": query["state"]}, headers=cookie
    )
    assert res.status_code == 400
    assert not _sessions(env) and not github.requests


def test_missing_parameters_are_refused(client, github, env):
    _, query = _start(client)
    assert client.get("/auth/github/callback").status_code == 400
    assert client.get("/auth/github/callback", params={"state": query["state"]}).status_code == 400
    assert client.get("/auth/github/callback", params={"code": "c"}).status_code == 400
    assert not _sessions(env) and not github.requests


def test_a_state_works_only_once(client, github, env):
    _, query = _start(client)
    params = {"code": "c", "state": query["state"]}
    cookies = dict(client.cookies)
    assert client.get("/auth/github/callback", params=params).status_code == 303
    replay = TestClient(app, follow_redirects=False, cookies=cookies)
    assert replay.get("/auth/github/callback", params=params).status_code == 400
    assert len(github.requests) == 2  # one sign-in: token exchange and user lookup


def test_expired_state_is_refused(client, github, env):
    _, query = _start(client)
    env.delete(*env.keys("oauth:*"))
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 400 and not _sessions(env)


def test_user_cancelling_at_github(client, github, env):
    _start(client)
    res = client.get("/auth/github/callback", params={"error": "access_denied"})
    assert res.status_code == 400 and not _sessions(env) and not github.requests


def test_github_failure_gives_no_session(client, github, env):
    _, query = _start(client)
    github.fail = True
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 502 and not _sessions(env)
    assert "simulated" not in res.text  # details stay in the log


def test_blocked_account_cannot_sign_in(client, github, env):
    db.set_blocked_by_id(4242, True)
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 403 and not _sessions(env)


def test_blocking_ends_an_open_session(client, github, env):
    _, query = _start(client)
    client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert client.get("/").status_code == 200
    db.set_blocked_by_id(4242, True)
    res = client.get("/")
    assert res.status_code == 303 and res.headers["location"] == "/login"
    assert not _sessions(env)


def test_each_sign_in_gets_a_new_session_and_ends_the_old_one(client, github, env):
    for _ in range(2):
        _, query = _start(client)
        client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert len(_sessions(env)) == 1  # the first one was destroyed, not left valid


def test_dev_login_does_not_exist_in_github_mode(client, github, env):
    res = client.post("/auth/dev/login", data={"login": "dev-a"}, headers=ORIGIN)
    assert res.status_code == 404 and not _sessions(env)


def test_github_login_does_not_exist_in_dev_mode(client, env):
    assert client.get("/auth/github/login").status_code == 404
    assert (
        client.get("/auth/github/callback", params={"code": "c", "state": "s"}).status_code == 404
    )


def test_old_password_sessions_are_not_accepted(client, github, env):
    env.hset(
        f"session:{sha256_hex('old-token')}", mapping={"uid": "1", "email": "a@b.c", "csrf": "x"}
    )
    res = client.get("/", headers={"Cookie": "session=old-token"})
    assert res.status_code == 303 and res.headers["location"] == "/login"


def test_sign_in_steps_are_rate_limited_per_address(client, github, env, monkeypatch):
    monkeypatch.setattr(auth_routes, "OAUTH_IP_LIMIT", 2)
    assert [client.get("/auth/github/login").status_code for _ in range(4)] == [303, 303, 429, 429]


def test_rate_limit_counter_expires(client, github, env):
    client.get("/auth/github/login")
    (key,) = env.keys("rl:oauth:*")
    assert 0 < env.ttl(key) <= auth_routes.OAUTH_WINDOW_SECONDS


def test_logout_clears_the_cookie_with_the_secure_attributes(client, github, env, monkeypatch):
    monkeypatch.setenv("COOKIE_SECURE", "true")
    token = create_session(env, 4242, "octocat")
    csrf = env.hget(f"session:{sha256_hex(token)}", "csrf")
    res = client.post(
        "/logout",
        data={"csrf_token": csrf},
        headers={**ORIGIN, "Cookie": f"__Host-session={token}"},
    )
    cleared = [c for c in res.headers.get_list("set-cookie") if c.startswith("__Host-session=")]
    assert cleared and "Secure" in cleared[0] and "Max-Age=0" in cleared[0]
    assert not _sessions(env)


def test_an_account_that_was_not_invited_cannot_sign_in(client, github, env):
    db.revoke("octocat")
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 403 and not _sessions(env)
    assert "invitation" in res.text


def test_a_stranger_leaves_no_account_behind(client, github, env, tmp_path):
    github.user = {"id": 777, "login": "stranger"}
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 403
    assert [r["github_id"] for r in db.list_accounts()] == [4242]


def test_an_invited_login_can_sign_in_once_and_the_invitation_is_used_up(client, github, env):
    github.user = {"id": 888, "login": "Newcomer"}
    db.invite("newcomer")
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 303 and len(_sessions(env)) == 1
    assert db.list_invites() == []


def test_revoking_ends_an_open_session(client, github, env):
    _, query = _start(client)
    client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert client.get("/").status_code == 200
    db.revoke("octocat")
    res = client.get("/")
    assert res.status_code == 303 and res.headers["location"] == "/login"
    assert not _sessions(env)


def test_admin_logins_can_sign_in_without_an_invitation(client, github, env, monkeypatch):
    db.revoke("octocat")
    monkeypatch.setenv("ADMIN_LOGINS", "octocat")
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 303 and len(_sessions(env)) == 1


def test_login_page_says_that_access_is_by_invitation(client, github):
    assert "invitation only" in client.get("/login").text


# --- SIGNUP_MODE=open: anyone with a GitHub account ---


@pytest.fixture
def open_signup(github, monkeypatch):
    monkeypatch.setenv("SIGNUP_MODE", "open")
    return github


def test_with_open_signup_a_stranger_can_sign_in(client, open_signup, env):
    open_signup.user = {"id": 777, "login": "stranger"}
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 303 and len(_sessions(env)) == 1
    assert 777 in [r["github_id"] for r in db.list_accounts()]
    assert client.get("/").status_code == 200


def test_with_open_signup_a_blocked_account_still_cannot(client, open_signup, env):
    db.set_blocked_by_id(4242, True)
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 403 and not _sessions(env)
    assert "invitation" not in res.text


def test_with_open_signup_revoking_does_not_lock_anyone_out(client, open_signup, env):
    db.revoke("octocat")
    _, query = _start(client)
    res = client.get("/auth/github/callback", params={"code": "c", "state": query["state"]})
    assert res.status_code == 303
    assert db.access_allowed(4242, "octocat")


def test_the_login_page_mentions_invitations_only_when_they_are_needed(client, github, monkeypatch):
    assert "by invitation only" in client.get("/login").text
    monkeypatch.setenv("SIGNUP_MODE", "open")
    assert "by invitation only" not in client.get("/login").text


@pytest.mark.parametrize("value", ["", "invite", "INVITE", " open "])
def test_signup_mode_accepts_its_two_values(monkeypatch, value):
    from app.settings import signup_mode

    monkeypatch.setenv("SIGNUP_MODE", value)
    assert signup_mode() == (value.strip().lower() or "invite")


@pytest.mark.parametrize("value", ["opne", "public", "true", "1"])
def test_an_unknown_signup_mode_stops_the_start_up(github, monkeypatch, value):
    from app.settings import SettingsError, validate_auth_settings

    monkeypatch.setenv("SIGNUP_MODE", value)
    with pytest.raises(SettingsError, match="SIGNUP_MODE"):
        validate_auth_settings()


def test_open_signup_needs_the_privacy_notice(github, monkeypatch):
    from app import privacy
    from app.settings import SettingsError

    monkeypatch.setenv("SIGNUP_MODE", "open")
    for name in ("PRIVACY_CONTROLLER_NAME", "PRIVACY_CONTACT_EMAIL", "PRIVACY_NOTICE_FILE"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SettingsError, match="PRIVACY_CONTROLLER_NAME"):
        privacy.require_for_open_signup()
    monkeypatch.setenv("PRIVACY_CONTROLLER_NAME", "Ada Rossi")
    monkeypatch.setenv("PRIVACY_CONTACT_EMAIL", "privacy@example.org")
    privacy.require_for_open_signup()  # configured: starts
    monkeypatch.setenv("PRIVACY_NOTICE_ENABLED", "false")
    with pytest.raises(SettingsError, match="PRIVACY_NOTICE_ENABLED"):
        privacy.require_for_open_signup()


def test_invite_only_does_not_need_the_privacy_notice(github, monkeypatch):
    from app import privacy

    monkeypatch.setenv("PRIVACY_NOTICE_ENABLED", "false")
    privacy.require_for_open_signup()  # invite (the default): nothing required


def test_with_open_signup_the_admin_page_offers_no_invitations(
    client, open_signup, env, monkeypatch
):
    from app.settings import cookie_name

    monkeypatch.setenv("ADMIN_LOGINS", "octocat")
    client.cookies.set(cookie_name(), create_session(env, 4242, "octocat"))
    page = client.get("/admin").text
    assert "Sign-up is open" in page and 'action="/admin/invite"' not in page
    csrf = next(env.hget(k, "csrf") for k in env.keys("session:*") if env.hget(k, "gid") == "4242")
    res = client.post("/admin/invite", data={"csrf_token": csrf, "who": "someone"}, headers=ORIGIN)
    assert "notice=open_signup" in res.headers["location"]
    assert db.list_invites() == []
