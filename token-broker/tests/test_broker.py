import http.client
import json
import threading

import jwt
import pytest
from broker_app import github, server
from broker_app.github import Config, ConfigError, GitHubError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

TOKEN = "ghs_" + "T0k3n" * 8


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def key_file(tmp_path, rsa_key):
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,  # what GitHub hands out
        serialization.NoEncryption(),
    )
    path = tmp_path / "github-app.pem"
    path.write_bytes(pem)
    return path


@pytest.fixture
def config(key_file):
    return Config("12345", str(key_file))


class FakeGitHub:
    def __init__(self, *, installed=True, fail=None, token=TOKEN):
        self.installed, self.fail, self.token = installed, fail, token
        self.calls: list[tuple[str, str, str, dict | None]] = []

    def request(self, method, url, *, headers, data=None):
        path = url.removeprefix(github.API)
        body = json.loads(data) if data else None
        self.calls.append((method, path, headers["Authorization"].removeprefix("Bearer "), body))
        if self.fail:
            raise GitHubError("network error: simulated")
        if path.endswith("/installation"):
            return (200, b'{"id": 77}') if self.installed else (404, b"{}")
        if path == "/app/installations/77/access_tokens":
            return 201, json.dumps({"token": self.token}).encode()
        return 404, b"{}"


class Running:
    """The real HTTP server on a free port, with a fake GitHub behind it."""

    def __init__(self, broker):
        self.broker = broker
        self.server = server.make_server(broker, "127.0.0.1", 0)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def send(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        raw = body if isinstance(body, bytes) else json.dumps(body).encode() if body else None
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        conn.request(method, path, body=raw, headers=hdrs)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, (json.loads(data) if data else {}), res


def _running(config, gh=None, limiter=None):
    return Running(server.Broker(gh or FakeGitHub(), config, limiter))


# --- minting ----------------------------------------------------------------------------------


def test_a_token_is_for_one_repository_and_read_only(config, rsa_key):
    gh = FakeGitHub()
    with _running(config, gh) as srv:
        status, body, _ = srv.send("POST", "/token", {"owner": "acme", "repo": "secret"})
    assert status == 200 and body == {"token": TOKEN}
    created = next(c for c in gh.calls if c[1].endswith("/access_tokens"))
    assert created[3] == {
        "repositories": ["secret"],
        "permissions": {"contents": "read", "metadata": "read"},
    }
    claims = jwt.decode(created[2], rsa_key.public_key(), algorithms=["RS256"])
    assert claims["iss"] == "12345" and claims["exp"] - claims["iat"] <= 600


def test_the_key_never_leaves_the_broker(config, key_file):
    with _running(config) as srv:
        status, body, res = srv.send("POST", "/token", {"owner": "acme", "repo": "secret"})
    assert "PRIVATE KEY" not in json.dumps(body) and "PRIVATE KEY" not in str(res.getheaders())


def test_app_not_installed_is_a_404(config):
    with _running(config, FakeGitHub(installed=False)) as srv:
        status, body, _ = srv.send("POST", "/token", {"owner": "acme", "repo": "secret"})
    assert (status, body) == (404, {"error": "not_installed"})


def test_github_failures_do_not_leak_details(config):
    with _running(config, FakeGitHub(fail=True)) as srv:
        status, body, _ = srv.send("POST", "/token", {"owner": "acme", "repo": "secret"})
    assert (status, body) == (502, {"error": "github"})


def test_a_token_of_the_wrong_shape_is_refused(config):
    with _running(config, FakeGitHub(token="not-a-token")) as srv:  # noqa: S106
        status, body, _ = srv.send("POST", "/token", {"owner": "acme", "repo": "secret"})
    assert status == 502 and "not-a-token" not in json.dumps(body)


def test_disabled_without_an_app():
    with _running(None) as srv:
        assert srv.send("POST", "/token", {"owner": "acme", "repo": "x"})[:2] == (
            503,
            {"error": "disabled"},
        )
        status, body, _ = srv.send("GET", "/health")
    assert status == 200 and body["enabled"] is False


# --- limits on who may get a token ------------------------------------------------------------


def test_owners_can_be_limited(key_file):
    config = Config("12345", str(key_file), frozenset({"acme"}))
    gh = FakeGitHub()
    with _running(config, gh) as srv:
        ok = srv.send("POST", "/token", {"owner": "ACME", "repo": "secret"})[0]
        other = srv.send("POST", "/token", {"owner": "mallory", "repo": "secret"})
    assert ok == 200 and other[:2] == (403, {"error": "owner_not_allowed"})
    assert all("mallory" not in c[1] for c in gh.calls)  # GitHub was never asked about it


def test_tokens_per_minute_are_bounded(config):
    clock = [0.0]
    limiter = server.RateLimit(3, 60.0, clock=lambda: clock[0])
    with _running(config, limiter=limiter) as srv:
        codes = [srv.send("POST", "/token", {"owner": "a", "repo": "r"})[0] for _ in range(5)]
        clock[0] = 61.0
        later = srv.send("POST", "/token", {"owner": "a", "repo": "r"})[0]
    assert codes == [200, 200, 200, 429, 429] and later == 200


# --- what the caller may send -----------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"owner": "acme"},
        {"owner": "acme", "repo": ["secret"]},
        {"owner": "-acme", "repo": "secret"},
        {"owner": "acme/evil", "repo": "secret"},
        {"owner": "acme", "repo": ".."},
        {"owner": "acme", "repo": "a/b"},
        {"owner": "acme", "repo": "a b"},
        {"owner": "acme", "repo": "x" * 101},
        {"owner": "é", "repo": "secret"},
        ["acme", "secret"],
    ],
)
def test_invalid_requests_never_reach_github(config, body):
    gh = FakeGitHub()
    with _running(config, gh) as srv:
        status, _, _ = srv.send("POST", "/token", body)
    assert status == 400 and gh.calls == []


def test_body_must_be_small_json(config):
    gh = FakeGitHub()
    with _running(config, gh) as srv:
        assert srv.send("POST", "/token", b"x" * 5000)[0] == 413
        assert srv.send("POST", "/token", b"not json")[0] == 400
        assert srv.send("POST", "/token", b"{}", {"Content-Type": "text/plain"})[0] == 400
        assert srv.send("POST", "/token", b"{}", {"Content-Type": "é"})[0] == 400  # not a crash
        assert srv.send("GET", "/token")[0] == 404
        assert srv.send("POST", "/other", {"owner": "a", "repo": "b"})[0] == 404
        assert srv.send("PUT", "/token", {"owner": "a", "repo": "b"})[0] == 501
    assert gh.calls == []


# --- configuration ----------------------------------------------------------------------------


def test_no_app_id_means_disabled(monkeypatch):
    monkeypatch.delenv("GITHUB_APP_ID", raising=False)
    assert github.config_from_env() is None


def test_wrong_settings_stop_the_broker(monkeypatch, key_file, tmp_path):
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_FILE", str(key_file))
    assert github.config_from_env().app_id == "12345"
    monkeypatch.setenv("GITHUB_APP_ALLOWED_OWNERS", "Acme, other")
    assert github.config_from_env().allowed_owners == {"acme", "other"}
    monkeypatch.setenv("GITHUB_APP_ALLOWED_OWNERS", "bad/owner")
    with pytest.raises(ConfigError):
        github.config_from_env()
    monkeypatch.delenv("GITHUB_APP_ALLOWED_OWNERS")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_FILE", str(tmp_path / "missing.pem"))
    with pytest.raises(ConfigError, match="private key"):
        github.config_from_env()
    (tmp_path / "junk.pem").write_text("hello")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_FILE", str(tmp_path / "junk.pem"))
    with pytest.raises(ConfigError, match="not a PEM"):
        github.config_from_env()
    monkeypatch.setenv("GITHUB_APP_ID", "not-a-number")
    with pytest.raises(ConfigError):
        github.config_from_env()


def test_the_client_only_talks_to_the_github_api():
    client = github.UrllibClient()
    for url in (
        "http://api.github.com/x",
        "https://evil.example/",
        "https://api.github.com.evil/x",
    ):
        with pytest.raises(GitHubError):
            client.request("GET", url, headers={})
