"""Sign in with GitHub: OAuth authorization code flow with PKCE.

Only identity is needed, so no scope is requested (GitHub then grants read access to public
profile data only). The access token is used for one request and discarded, never stored.

The network client is passed in, so the flow is tested without GitHub and the production client
can be pointed at an allowlisting proxy (see HttpClient).
"""

import base64
import hashlib
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Protocol

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"  # noqa: S105  # nosec B105 - a URL
USER_URL = "https://api.github.com/user"
MAX_RESPONSE_BYTES = 64 * 1024
TIMEOUT_SECONDS = 10
# GitHub user names: letters, digits and single hyphens, 1-39 characters, no hyphen at either end.
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_MAX_GITHUB_ID = 2**53


class GitHubAuthError(Exception):
    """GitHub did not confirm the sign-in. The message is for logs, never for the user."""


@dataclass(frozen=True)
class GitHubConfig:
    client_id: str
    client_secret: str
    redirect_uri: str


@dataclass(frozen=True)
class GitHubUser:
    id: int
    login: str


class HttpClient(Protocol):
    def request(
        self, method: str, url: str, *, headers: dict[str, str], data: bytes | None = None
    ) -> tuple[int, bytes]: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect on these endpoints is never legitimate: do not follow it with credentials."""

    def redirect_request(self, *_args, **_kwargs):  # noqa: ANN002, ANN003, ANN201
        return None


class UrllibClient:
    """Standard-library HTTPS client: certificates verified, no redirects, bounded size and time.

    With `proxy` set, requests go through that HTTP proxy using CONNECT (the egress proxy).
    """

    def __init__(self, proxy: str | None = None, *, allow_http: bool = False) -> None:
        self._allow_http = allow_http  # tests only: a local fake server has no TLS
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({"https": proxy} if proxy else {}),
            urllib.request.HTTPSHandler(),
            _NoRedirect(),
        ]
        if allow_http:
            handlers.append(urllib.request.HTTPHandler())
        self._opener = urllib.request.build_opener(*handlers)

    def request(
        self, method: str, url: str, *, headers: dict[str, str], data: bytes | None = None
    ) -> tuple[int, bytes]:
        if not (url.startswith("https://") or (self._allow_http and url.startswith("http://"))):
            raise GitHubAuthError("refusing a non-https url")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310  # nosec B310 - scheme checked above
        try:
            with self._opener.open(req, timeout=TIMEOUT_SECONDS) as resp:
                return resp.status, resp.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubAuthError(f"network error: {type(exc).__name__}") from exc


def new_pkce() -> tuple[str, str]:
    """Return (verifier, challenge) for PKCE with S256."""
    verifier = secrets.token_urlsafe(48)  # 64 characters, within the 43-128 allowed
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorize_url(config: GitHubConfig, state: str, challenge: str) -> str:
    query = urllib.parse.urlencode(
        {
            "client_id": config.client_id,
            "redirect_uri": config.redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{AUTHORIZE_URL}?{query}"


def _json_object(status: int, body: bytes, what: str) -> dict:
    if status != 200:
        raise GitHubAuthError(f"{what}: HTTP {status}")
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise GitHubAuthError(f"{what}: not JSON") from exc
    if not isinstance(parsed, dict):
        raise GitHubAuthError(f"{what}: unexpected JSON")
    return parsed


def exchange_code(http: HttpClient, config: GitHubConfig, code: str, verifier: str) -> str:
    body = urllib.parse.urlencode(
        {
            "client_id": config.client_id,
            "client_secret": config.client_secret,
            "code": code,
            "redirect_uri": config.redirect_uri,
            "code_verifier": verifier,
        }
    ).encode("ascii")
    status, raw = http.request(
        "POST",
        TOKEN_URL,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "codecheck",
        },
        data=body,
    )
    parsed = _json_object(status, raw, "token exchange")
    # GitHub answers 200 with an "error" field for a bad or reused code.
    if "error" in parsed:
        raise GitHubAuthError(f"token exchange: {str(parsed.get('error'))[:60]}")
    token = parsed.get("access_token")
    token_type = parsed.get("token_type")
    if not isinstance(token, str) or not token or len(token) > 500:
        raise GitHubAuthError("token exchange: no access token")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise GitHubAuthError("token exchange: unexpected token type")
    return token


def fetch_user(http: HttpClient, token: str) -> GitHubUser:
    status, raw = http.request(
        "GET",
        USER_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "codecheck",
        },
    )
    parsed = _json_object(status, raw, "user lookup")
    user_id, login = parsed.get("id"), parsed.get("login")
    # bool is an int subclass: reject it explicitly.
    valid_id = isinstance(user_id, int) and not isinstance(user_id, bool)
    if not valid_id or not 0 < user_id < _MAX_GITHUB_ID:
        raise GitHubAuthError("user lookup: invalid id")
    if not isinstance(login, str) or not _LOGIN.match(login):
        raise GitHubAuthError("user lookup: invalid login")
    return GitHubUser(id=user_id, login=login)


def authenticate(http: HttpClient, config: GitHubConfig, code: str, verifier: str) -> GitHubUser:
    """Trade the authorization code for the identity of the GitHub user."""
    return fetch_user(http, exchange_code(http, config, code, verifier))
