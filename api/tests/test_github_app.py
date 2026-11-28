"""Private GitHub repositories through the GitHub App: tokens, authorization, revocation."""

import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import github_app, web
from app.settings import SettingsError

ORIGIN = {"Origin": "http://testserver"}
TOKEN = "ghs_" + "T0k3n" * 8
REPO = "https://github.com/acme/secret"


@pytest.fixture
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def app_env(tmp_path, monkeypatch, rsa_key):
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,  # what GitHub hands out
        serialization.NoEncryption(),
    )
    key_file = tmp_path / "github-app.pem"
    key_file.write_bytes(pem)
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_SLUG", "code-check")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_FILE", str(key_file))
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
        auth = headers["Authorization"].removeprefix("Bearer ")
        self.calls.append((method, url.removeprefix(github_app.API), auth, body))
        path = url.removeprefix(github_app.API)
        if self.fail and self.fail in path:
            return 500, b"{}"
        if path.endswith("/installation") and method == "GET":
            return (200, b'{"id": 77}') if self.installed else (404, b"{}")
        if path == "/app/installations/77/access_tokens":
            return 201, json.dumps({"token": TOKEN}).encode()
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
    for name in ("GITHUB_APP_ID", "GITHUB_APP_SLUG", "GITHUB_APP_PRIVATE_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    assert github_app.app_config() is None and github_app.install_url() is None
    github_app.validate_settings()  # nothing to check


def test_half_configured_app_stops_the_api(app_env, monkeypatch, tmp_path):
    github_app.validate_settings()
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_FILE", str(tmp_path / "missing.pem"))
    with pytest.raises(SettingsError, match="private key"):
        github_app.validate_settings()
    monkeypatch.setenv("GITHUB_APP_ID", "not-a-number")
    with pytest.raises(SettingsError):
        github_app.validate_settings()
    (tmp_path / "junk.pem").write_text("hello")
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_FILE", str(tmp_path / "junk.pem"))
    with pytest.raises(SettingsError, match="not a PEM"):
        github_app.validate_settings()


def test_app_jwt_is_short_lived_and_signed_with_the_app_key(app_env, rsa_key):
    now = time.time()
    claims = jwt.decode(
        github_app.app_jwt(app_env, now), rsa_key.public_key(), algorithms=["RS256"]
    )
    assert claims["iss"] == "12345"
    assert claims["exp"] - claims["iat"] <= 600 and claims["iat"] <= now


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
    assert github_app.private_repo_token(gh, app_env, "acme", "secret", "alice") == TOKEN
    created = next(c for c in gh.calls if c[1].endswith("/access_tokens"))
    # One repository, read only: never the whole installation.
    assert created[3] == {
        "repositories": ["secret"],
        "permissions": {"contents": "read", "metadata": "read"},
    }
    assert ("GET", "/repos/acme/secret/collaborators/alice/permission") in gh.paths()
    assert not gh.revoked()


def test_app_not_installed_means_an_anonymous_clone(app_env):
    gh = FakeGitHub(installed=False)
    assert github_app.private_repo_token(gh, app_env, "acme", "secret", "alice") is None
    assert not any(p.endswith("/access_tokens") for _, p in gh.paths())


def test_public_repository_with_the_app_installed_needs_no_token(app_env):
    gh = FakeGitHub(private=False)
    assert github_app.private_repo_token(gh, app_env, "acme", "public", "alice") is None
    assert gh.revoked()
    assert not any(p.endswith("/permission") for _, p in gh.paths())


@pytest.mark.parametrize("permission", ["none", None])
def test_user_without_access_on_github_is_refused(app_env, permission):
    gh = FakeGitHub(permission=permission)
    with pytest.raises(github_app.RepoAccessDeniedError):
        github_app.private_repo_token(gh, app_env, "acme", "secret", "mallory")
    assert gh.revoked()  # the token that was created for the check is not left valid


def test_github_errors_are_not_mistaken_for_access(app_env):
    gh = FakeGitHub(fail="/permission")
    with pytest.raises(github_app.GitHubAppError):
        github_app.private_repo_token(gh, app_env, "acme", "secret", "alice")
    assert gh.revoked()


def test_a_bad_login_never_reaches_github(app_env):
    gh = FakeGitHub()
    with pytest.raises(github_app.RepoAccessDeniedError):
        github_app.private_repo_token(gh, app_env, "acme", "secret", "dev-a/../x")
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
    monkeypatch.setattr(github_app, "client", lambda: FakeGitHub(permission="none"))
    _login(client)
    res = _submit(client, env)
    assert res.status_code == 404 and "cannot read it" in res.text
    assert env.llen(web.QUEUE) == 0


def test_github_down_is_a_temporary_refusal(client, env, app_env, monkeypatch):
    monkeypatch.setattr(github_app, "client", lambda: FakeGitHub(fail="/installation"))
    _login(client)
    res = _submit(client, env)
    assert res.status_code == 503 and res.headers["retry-after"] == "60"
    assert env.llen(web.QUEUE) == 0


def test_other_hosts_never_ask_github(client, env, app_env, monkeypatch):
    def boom():
        raise AssertionError("GitHub must not be asked")

    monkeypatch.setattr(github_app, "client", boom)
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
