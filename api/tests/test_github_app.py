"""Private GitHub repositories through the GitHub App: tokens, authorization, revocation."""

import json
import time

import pytest

from app import github_app, web
from app.settings import SettingsError

ORIGIN = {"Origin": "http://testserver"}
TOKEN = "ghs_" + "T0k3n" * 8
REPO = "https://github.com/acme/secret"
BROKER = "http://token-broker:8080"


@pytest.fixture
def app_env(monkeypatch):
    monkeypatch.setenv("GITHUB_APP_SLUG", "code-check")
    monkeypatch.delenv("TOKEN_BROKER_URL", raising=False)
    return github_app.app_config()


class FakeGitHub:
    """Answers the GitHub API calls the App makes, and records them."""

    def __init__(self, *, installed=True, private=True, permission="read", fail=None):
        self.installed, self.private, self.permission, self.fail = (
            installed, private, permission, fail
        )  # fmt: skip
        self.calls: list[tuple[str, str, str, dict | None]] = []

    def request(self, method, url, *, headers, data=None):
        body = json.loads(data) if data else None
        auth = headers.get("Authorization", "").removeprefix("Bearer ")
        path = url.removeprefix(github_app.API)
        self.calls.append((method, path.removeprefix(BROKER), auth, body))
        if url.startswith(BROKER):  # the token broker (it holds the App key, not this process)
            if self.fail and self.fail in "/token":
                return 503, b'{"error": "disabled"}'
            if not self.installed:
                return 404, b'{"error": "not_installed"}'
            return 200, json.dumps({"token": TOKEN}).encode()
        if self.fail and self.fail in path:
            return 500, b"{}"
        if path == "/installation/token":
            return 204, b""
        if path.endswith("/permission"):
            if self.permission is None:
                return 404, b"{}"
            return 200, json.dumps({"permission": self.permission}).encode()
        if method == "GET" and path.startswith("/repos/"):
            return 200, json.dumps({"private": self.private}).encode()
        return 404, b"{}"

    def paths(self):
        return [(m, p) for m, p, _, _ in self.calls]

    def revoked(self):
        return ("DELETE", "/installation/token") in self.paths()


# --- configuration ------------------------------------------------------------------------------


def test_not_configured_means_public_repositories_only(monkeypatch):
    monkeypatch.delenv("GITHUB_APP_SLUG", raising=False)
    assert github_app.app_config() is None and github_app.install_url() is None
    github_app.validate_settings()  # nothing to check


def test_the_api_holds_no_app_key(app_env):
    """SEC-016: no key file, no App id and no signing code in the API process."""
    assert not hasattr(github_app, "app_jwt") and not hasattr(github_app, "_private_key")
    assert set(vars(app_env)) == {"slug", "broker_url"}


def test_malformed_settings_stop_the_api(app_env, monkeypatch):
    github_app.validate_settings()
    monkeypatch.setenv("TOKEN_BROKER_URL", "ftp://broker")
    with pytest.raises(SettingsError, match="TOKEN_BROKER_URL"):
        github_app.validate_settings()
    monkeypatch.setenv("TOKEN_BROKER_URL", "http://broker:8080/token")
    with pytest.raises(SettingsError, match="TOKEN_BROKER_URL"):
        github_app.validate_settings()
    monkeypatch.delenv("TOKEN_BROKER_URL")
    monkeypatch.setenv("GITHUB_APP_SLUG", "Not A Slug!")
    with pytest.raises(SettingsError, match="GITHUB_APP_SLUG"):
        github_app.validate_settings()


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/acme/secret", ("acme", "secret")),
        ("https://github.com/Acme/Secret.git", ("Acme", "Secret")),
        ("https://github.com/acme/secret/", ("acme", "secret")),
        ("https://gitlab.com/acme/secret", None),
        ("https://github.com/acme", None),
        ("https://github.com/acme/secret/tree/main", None),
        ("https://github.com/-acme/secret", None),
        ("https://github.com/acme/..", None),
    ],
)
def test_parse_repo(url, expected):
    assert github_app.parse_repo(url) == expected


# --- token and authorization ------------------------------------------------------------------


def test_private_repository_readable_by_the_user_gets_a_narrow_token(app_env):
    gh = FakeGitHub()
    assert github_app.private_repo_token(gh, app_env, "acme", "secret", "alice", gh) == TOKEN
    # The broker is asked for one repository only; what the token may do is fixed by the broker.
    assert ("POST", "/token", "", {"owner": "acme", "repo": "secret"}) in gh.calls
    assert ("GET", "/repos/acme/secret/collaborators/alice/permission") in gh.paths()
    assert not gh.revoked()


def test_app_not_installed_means_an_anonymous_clone(app_env):
    gh = FakeGitHub(installed=False)
    assert github_app.private_repo_token(gh, app_env, "acme", "secret", "alice", gh) is None
    assert gh.paths() == [("POST", "/token")]  # nothing else was asked of GitHub


def test_public_repository_with_the_app_installed_needs_no_token(app_env):
    gh = FakeGitHub(private=False)
    assert github_app.private_repo_token(gh, app_env, "acme", "public", "alice", gh) is None
    assert gh.revoked()
    assert not any(p.endswith("/permission") for _, p in gh.paths())


@pytest.mark.parametrize("permission", ["none", None])
def test_user_without_access_on_github_is_refused(app_env, permission):
    gh = FakeGitHub(permission=permission)
    with pytest.raises(github_app.RepoAccessDeniedError):
        github_app.private_repo_token(gh, app_env, "acme", "secret", "mallory", gh)
    assert gh.revoked()  # the token that was created for the check is not left valid


def test_github_errors_are_not_mistaken_for_access(app_env):
    gh = FakeGitHub(fail="/permission")
    with pytest.raises(github_app.GitHubAppError):
        github_app.private_repo_token(gh, app_env, "acme", "secret", "alice", gh)
    assert gh.revoked()


def test_a_bad_login_never_reaches_github(app_env):
    gh = FakeGitHub()
    with pytest.raises(github_app.RepoAccessDeniedError):
        github_app.private_repo_token(gh, app_env, "acme", "secret", "dev-a/../x", gh)
    assert gh.calls == []


# --- the web flow -----------------------------------------------------------------------------


def _login(client, name="dev-alice"):
    client.post("/auth/dev/login", data={"login": name}, headers=ORIGIN)


def _session(env):
    return env.hgetall(next(iter(env.keys("session:*"))))


def _submit(client, env, url=REPO):
    return client.post(
        "/analyses", data={"repo_url": url, "csrf_token": _session(env)["csrf"]}, headers=ORIGIN
    )


def test_private_scan_hands_the_token_to_the_fetcher_only(client, env, app_env, monkeypatch):
    gh = FakeGitHub()
    monkeypatch.setattr(github_app, "client", lambda: gh)
    monkeypatch.setattr(github_app, "broker_client", lambda: gh)
    _login(client)
    res = _submit(client, env)
    assert res.status_code == 303
    job_id = res.headers["location"].rsplit("/", 1)[1]
    job = json.loads(env.lpop(web.QUEUE))
    assert job["token"] == TOKEN and job["id"] == job_id
    data = env.hgetall(f"analysis:{job_id}")
    assert data["private"] == "1" and TOKEN not in json.dumps(data)  # not in the job's state
    assert env.zrange(github_app.ISSUED_INDEX, 0, -1) == [job_id]
    page = client.get(f"/analyses/{job_id}").text
    assert "private" in page and TOKEN not in page
    # The login checked on GitHub is the signed-in one.
    assert ("GET", "/repos/acme/secret/collaborators/dev-alice/permission") in gh.paths()


def test_private_scan_refused_when_the_user_cannot_read_it(client, env, app_env, monkeypatch):
    gh = FakeGitHub(permission="none")
    monkeypatch.setattr(github_app, "client", lambda: gh)
    monkeypatch.setattr(github_app, "broker_client", lambda: gh)
    _login(client)
    res = _submit(client, env)
    assert res.status_code == 404 and "cannot read it" in res.text
    assert env.llen(web.QUEUE) == 0


def test_github_down_is_a_temporary_refusal(client, env, app_env, monkeypatch):
    gh = FakeGitHub(fail="/token")
    monkeypatch.setattr(github_app, "client", lambda: gh)
    monkeypatch.setattr(github_app, "broker_client", lambda: gh)
    _login(client)
    res = _submit(client, env)
    assert res.status_code == 503 and res.headers["retry-after"] == "60"
    assert env.llen(web.QUEUE) == 0


def test_other_hosts_never_ask_github(client, env, app_env, monkeypatch):
    def boom():
        raise AssertionError("GitHub must not be asked")

    monkeypatch.setattr(github_app, "client", boom)
    monkeypatch.setattr(github_app, "broker_client", boom)
    _login(client)
    assert _submit(client, env, "https://gitlab.com/acme/secret").status_code == 303
    assert "token" not in json.loads(env.lpop(web.QUEUE))


def test_dashboard_links_to_the_app_installation(client, env, app_env):
    _login(client)
    assert "https://github.com/apps/code-check/installations/new" in client.get("/").text


# --- revocation -------------------------------------------------------------------------------


def test_tokens_are_revoked_once_the_clone_is_over(env):
    gh = FakeGitHub()
    for job_id, status in (("a" * 8, "fetching"), ("b" * 8, "fetched")):
        env.hset(f"analysis:{job_id}", mapping={"status": status})
        github_app.remember(env, job_id, TOKEN)
    assert github_app.revoke_used(env, gh) == 1
    assert [c[2] for c in gh.calls] == [TOKEN]  # one revoke, with the token itself
    assert env.zrange(github_app.ISSUED_INDEX, 0, -1) == ["a" * 8]  # still cloning
    assert not env.exists("analysis:" + "b" * 8 + ":gh")


def test_expired_tokens_are_dropped_without_calling_github(env, monkeypatch):
    gh = FakeGitHub()
    env.hset("analysis:cccc", mapping={"status": "fetching"})
    github_app.remember(env, "cccc", TOKEN)
    env.hset("analysis:cccc:gh", "issued", str(int(time.time()) - 4000))
    assert github_app.revoke_used(env, gh) == 1
    assert gh.calls == [] and env.zrange(github_app.ISSUED_INDEX, 0, -1) == []


# --- the broker's answers ---------------------------------------------------------------------


class _Broker:
    def __init__(self, status, body):
        self.status, self.body = status, body

    def request(self, method, url, *, headers, data=None):
        return self.status, self.body


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (404, b'{"error": "not_found"}'),  # a wrong address is not "not installed"
        (404, b"<html>"),
        (503, b'{"error": "disabled"}'),
        (429, b'{"error": "rate_limited"}'),
        (403, b'{"error": "owner_not_allowed"}'),
        (200, b'{"token": "not-a-token"}'),
        (200, b"[]"),
        (200, b""),
    ],
)
def test_only_the_brokers_not_installed_answer_means_anonymous(app_env, status, body):
    with pytest.raises(github_app.GitHubAppError):
        github_app.mint_token(_Broker(status, body), app_env, "acme", "secret")


def test_not_installed_and_a_good_token(app_env):
    broker = _Broker(404, b'{"error": "not_installed"}')
    assert github_app.mint_token(broker, app_env, "acme", "secret") is None
    good = _Broker(200, json.dumps({"token": TOKEN}).encode())
    assert github_app.mint_token(good, app_env, "acme", "secret") == TOKEN
