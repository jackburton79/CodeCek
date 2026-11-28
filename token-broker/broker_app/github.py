"""What the broker asks GitHub: sign as the App, find the installation, create one token."""

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import jwt

API = "https://api.github.com"
API_VERSION = "2022-11-28"
MAX_KEY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
TIMEOUT_SECONDS = 10
TOKEN_PATTERN = re.compile(r"ghs_[A-Za-z0-9_]{20,250}")
APP_ID = re.compile(r"[0-9]{1,12}")
OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")


class ConfigError(Exception):
    """The broker cannot start with this configuration."""


class GitHubError(Exception):
    """GitHub could not be asked, or answered something unexpected. Logged, never sent back."""


class HttpClient(Protocol):
    def request(
        self, method: str, url: str, *, headers: dict[str, str], data: bytes | None = None
    ) -> tuple[int, bytes]: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):  # noqa: ANN002, ANN003, ANN201
        return None


class UrllibClient:
    """Standard-library HTTPS client: certificates verified, no redirects, bounded size and time.

    Requests to GitHub go through the allowlisting egress proxy (CONNECT) when `proxy` is set.
    """

    def __init__(self, proxy: str | None = None) -> None:
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": proxy} if proxy else {}),
            urllib.request.HTTPSHandler(),
            _NoRedirect(),
        )

    def request(
        self, method: str, url: str, *, headers: dict[str, str], data: bytes | None = None
    ) -> tuple[int, bytes]:
        if not url.startswith(API + "/"):
            raise GitHubError("refusing a url that is not the GitHub API")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310  # nosec B310 - host checked above
        try:
            with self._opener.open(req, timeout=TIMEOUT_SECONDS) as resp:
                return resp.status, resp.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubError(f"network error: {type(exc).__name__}") from exc


@dataclass(frozen=True)
class Config:
    app_id: str
    key_file: str
    # Owners (GitHub users or organizations) whose installations may be used. Empty: all of them.
    allowed_owners: frozenset[str] = field(default_factory=frozenset)


def config_from_env() -> Config | None:
    """The App's settings, or None when private repositories are not configured."""
    app_id = os.environ.get("GITHUB_APP_ID", "").strip()
    if not app_id:
        return None
    if not APP_ID.fullmatch(app_id):
        raise ConfigError("GITHUB_APP_ID must be the numeric App ID")
    key_file = os.environ.get("GITHUB_APP_PRIVATE_KEY_FILE", "").strip()
    owners = {
        part.strip().lower() for part in os.environ.get("GITHUB_APP_ALLOWED_OWNERS", "").split(",")
    }
    owners.discard("")
    if not all(OWNER.fullmatch(o) for o in owners):
        raise ConfigError("GITHUB_APP_ALLOWED_OWNERS: comma separated GitHub account names")
    config = Config(app_id, key_file or "/run/codecheck-secrets/github-app.pem", frozenset(owners))
    private_key(config)  # a wrong key must stop the service, not fail on the first scan
    return config


def private_key(config: Config) -> str:
    try:
        path = Path(config.key_file)
        if path.stat().st_size > MAX_KEY_BYTES:
            raise ConfigError("the GitHub App private key file is too large")
        key = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read the GitHub App private key ({config.key_file})") from exc
    if "PRIVATE KEY-----" not in key:
        raise ConfigError("the GitHub App private key file is not a PEM private key")
    return key


def app_jwt(config: Config, now: float | None = None) -> str:
    """Short-lived token that identifies the App itself (RS256, at most 10 minutes)."""
    issued = int(now if now is not None else time.time()) - 60  # GitHub allows for clock drift
    payload = {"iat": issued, "exp": issued + 540, "iss": config.app_id}
    return jwt.encode(payload, private_key(config), algorithm="RS256")


def _call(
    http: HttpClient, method: str, path: str, bearer: str, body: dict | None = None
) -> tuple[int, dict]:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {bearer}",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "codecheck-token-broker",
    }
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    status, raw = http.request(method, f"{API}{path}", headers=headers, data=data)
    try:
        parsed = json.loads(raw) if raw else {}
    except (ValueError, UnicodeDecodeError):
        parsed = {}
    return status, parsed if isinstance(parsed, dict) else {}


def mint(http: HttpClient, config: Config, owner: str, repo: str) -> str | None:
    """A read-only token for this one repository, or None when the App is not installed on it.

    The token is limited to Contents and Metadata (read) on that repository and lives at most an
    hour. Raises GitHubError when GitHub does not answer as documented.
    """
    app_token = app_jwt(config)
    status, found = _call(http, "GET", f"/repos/{owner}/{repo}/installation", app_token)
    if status == 404:
        return None
    installation = found.get("id")
    if status != 200 or not isinstance(installation, int) or isinstance(installation, bool):
        raise GitHubError(f"installation lookup: HTTP {status}")
    status, issued = _call(
        http,
        "POST",
        f"/app/installations/{installation}/access_tokens",
        app_token,
        {"repositories": [repo], "permissions": {"contents": "read", "metadata": "read"}},
    )
    token = issued.get("token")
    if status != 201 or not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise GitHubError(f"token creation: HTTP {status}")
    return token
