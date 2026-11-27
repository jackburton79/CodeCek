"""The GitHub sign-in flow against a fake GitHub on localhost (no fastapi or redis needed)."""

import base64
import hashlib
import json
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import github_oauth as g
from app.github_oauth import GitHubAuthError, GitHubConfig, UrllibClient

CONFIG = GitHubConfig("client-id", "client-secret-value", "https://codecheck.example/auth/cb")


class FakeGitHub:
    """Serves /token and /user with whatever the test sets, and records the requests."""

    def __init__(self):
        self.token_reply = (200, {"access_token": "gho_fake", "token_type": "bearer"})
        self.user_reply = (200, {"id": 4242, "login": "octocat"})
        self.raw_reply = None  # (status, bytes, headers) overrides both
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode() if length else ""
                fake.requests.append((self.command, self.path, dict(self.headers), body))
                if fake.raw_reply is not None:
                    status, payload, headers = fake.raw_reply
                else:
                    status, obj = fake.token_reply if self.path == "/token" else fake.user_reply
                    payload, headers = json.dumps(obj).encode(), {}
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _serve

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def github(monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr(g, "TOKEN_URL", fake.base + "/token")
    monkeypatch.setattr(g, "USER_URL", fake.base + "/user")
    yield fake
    fake.close()


@pytest.fixture
def http():
    return UrllibClient(allow_http=True)


def test_pkce_challenge_matches_verifier():
    verifier, challenge = g.new_pkce()
    assert 43 <= len(verifier) <= 128
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert g.new_pkce()[0] != verifier


def test_authorize_url_has_state_pkce_and_no_scope():
    url = g.authorize_url(CONFIG, "the-state", "the-challenge")
    parsed = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(parsed.query))
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == g.AUTHORIZE_URL
    assert q["state"] == "the-state" and q["code_challenge"] == "the-challenge"
    assert q["code_challenge_method"] == "S256"
    assert q["redirect_uri"] == CONFIG.redirect_uri and q["client_id"] == "client-id"
    assert "scope" not in q  # identity only
    assert "client-secret-value" not in url


def test_successful_sign_in(github, http):
    user = g.authenticate(http, CONFIG, "the-code", "the-verifier")
    assert user == g.GitHubUser(id=4242, login="octocat")
    token_req, user_req = github.requests
    form = dict(urllib.parse.parse_qsl(token_req[3]))
    assert form == {
        "client_id": "client-id",
        "client_secret": "client-secret-value",
        "code": "the-code",
        "redirect_uri": CONFIG.redirect_uri,
        "code_verifier": "the-verifier",
    }
    assert token_req[2]["Accept"] == "application/json"
    assert user_req[2]["Authorization"] == "Bearer gho_fake"


@pytest.mark.parametrize(
    "reply",
    [
        (200, {"error": "bad_verification_code", "error_description": "x"}),  # GitHub's way
        (200, {"access_token": "", "token_type": "bearer"}),
        (200, {"access_token": 5, "token_type": "bearer"}),
        (200, {"access_token": "t" * 501, "token_type": "bearer"}),
        (200, {"access_token": "gho_x", "token_type": "mac"}),
        (200, {"access_token": "gho_x"}),
        (200, ["not", "an", "object"]),
        (401, {"message": "Bad credentials"}),
        (500, {}),
    ],
)
def test_bad_token_replies_are_refused(github, http, reply):
    github.token_reply = reply
    with pytest.raises(GitHubAuthError):
        g.authenticate(http, CONFIG, "c", "v")
    assert len(github.requests) == 1  # the user lookup is never reached


@pytest.mark.parametrize(
    "reply",
    [
        (200, {"id": "4242", "login": "octocat"}),  # a string, not a number
        (200, {"id": True, "login": "octocat"}),
        (200, {"id": 0, "login": "octocat"}),
        (200, {"id": -5, "login": "octocat"}),
        (200, {"id": 2**60, "login": "octocat"}),
        (200, {"id": 1.5, "login": "octocat"}),
        (200, {"login": "octocat"}),
        (200, {"id": 1}),
        (200, {"id": 1, "login": ""}),
        (200, {"id": 1, "login": "-leading"}),
        (200, {"id": 1, "login": "trailing-"}),
        (200, {"id": 1, "login": "a" * 40}),
        (200, {"id": 1, "login": "<script>"}),
        (200, {"id": 1, "login": "has space"}),
        (200, {"id": 1, "login": "a/b"}),
        (200, {"id": 1, "login": None}),
        (403, {"message": "rate limited"}),
        (200, [1, 2]),
    ],
)
def test_bad_user_replies_are_refused(github, http, reply):
    github.user_reply = reply
    with pytest.raises(GitHubAuthError):
        g.authenticate(http, CONFIG, "c", "v")


@pytest.mark.parametrize("login", ["a", "octocat", "Octo-Cat", "a-b-c", "x" * 39, "0day"])
def test_valid_logins_are_accepted(github, http, login):
    github.user_reply = (200, {"id": 7, "login": login})
    assert g.authenticate(http, CONFIG, "c", "v").login == login


def test_login_is_never_trusted_for_identity(github, http):
    """The numeric id is the identity: a renamed account keeps its id."""
    github.user_reply = (200, {"id": 7, "login": "old-name"})
    first = g.authenticate(http, CONFIG, "c", "v")
    github.user_reply = (200, {"id": 7, "login": "new-name"})
    second = g.authenticate(http, CONFIG, "c", "v")
    assert first.id == second.id and first.login != second.login


def test_redirects_are_not_followed(github, http):
    github.raw_reply = (302, b"", {"Location": github.base + "/user"})
    with pytest.raises(GitHubAuthError, match="HTTP 302"):
        g.exchange_code(http, CONFIG, "c", "v")
    assert len(github.requests) == 1


def test_oversized_reply_is_cut_off(github, http):
    github.raw_reply = (200, b"x" * (g.MAX_RESPONSE_BYTES * 4), {})
    status, body = http.request("GET", github.base + "/user", headers={})
    assert status == 200 and len(body) == g.MAX_RESPONSE_BYTES
    with pytest.raises(GitHubAuthError, match="not JSON"):
        g.fetch_user(http, "t")


def test_plain_http_is_refused_in_production():
    with pytest.raises(GitHubAuthError, match="non-https"):
        UrllibClient().request("GET", "http://api.github.com/user", headers={})


def test_unreachable_server_is_an_auth_error(monkeypatch):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens here any more
    monkeypatch.setattr(g, "TOKEN_URL", f"http://127.0.0.1:{port}/token")
    with pytest.raises(GitHubAuthError, match="network error"):
        g.exchange_code(UrllibClient(allow_http=True), CONFIG, "c", "v")


def test_slow_server_times_out(monkeypatch):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)  # accepts the connection and never answers
    monkeypatch.setattr(g, "TIMEOUT_SECONDS", 0.3)
    started = time.monotonic()
    with pytest.raises(GitHubAuthError, match="network error"):
        UrllibClient(allow_http=True).request(
            "GET", f"http://127.0.0.1:{server.getsockname()[1]}/", headers={}
        )
    server.close()
    assert time.monotonic() - started < 5


def test_https_goes_through_the_proxy_with_connect():
    seen = []
    proxy = socket.socket()
    proxy.bind(("127.0.0.1", 0))
    proxy.listen(1)

    def serve():
        conn, _ = proxy.accept()
        seen.append(conn.recv(4096).split(b"\r\n")[0])
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = UrllibClient(proxy=f"http://127.0.0.1:{proxy.getsockname()[1]}")
    with pytest.raises(GitHubAuthError):
        client.request("GET", "https://api.github.com/user", headers={})
    thread.join(5)
    proxy.close()
    assert seen == [b"CONNECT api.github.com:443 HTTP/1.1"]
