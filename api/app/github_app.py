"""Private GitHub repositories, read through a GitHub App.

The owner of a repository installs the Code Check GitHub App on it (or on a whole account or
organization) with two read-only permissions: Contents and Metadata. Nothing else is granted and
nothing per user is stored here.

For each scan of a github.com repository the API, and only the API, does this:

1. asks GitHub whether the App is installed on the repository (signed with the App's key);
   if it is not, the scan goes on exactly as before, anonymously (public repositories);
2. creates an installation token restricted to that one repository and to read access;
3. if the repository is public, revokes the token and goes on anonymously;
4. if it is private, checks that the signed-in user can read it on GitHub. This is the
   authorization step: an installation on an organization must not let every Code Check user
   scan its private repositories, only those who already have access to them on GitHub;
5. hands the token to the fetcher in the job and revokes it once the clone is done
   (start_revoker). A token that is never revoked expires on its own within one hour.

The App's private key is read from a file mounted read-only into the API container. The fetcher,
which handles untrusted code, never sees it, and the worker never sees any token.
"""

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import jwt
import redis

from app.github_oauth import GitHubAuthError, HttpClient, UrllibClient
from app.settings import SettingsError, egress_proxy

log = logging.getLogger("codecheck.github_app")

API = "https://api.github.com"
API_VERSION = "2022-11-28"
DEFAULT_KEY_FILE = "/run/codecheck-secrets/github-app.pem"
MAX_KEY_BYTES = 16 * 1024
# Installation tokens: "ghs_" followed by letters and digits (GitHub documents the prefix).
TOKEN_PATTERN = re.compile(r"ghs_[A-Za-z0-9_]{20,250}")
_APP_ID = re.compile(r"[0-9]{1,12}")
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?")
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
_READ_ACCESS = {"admin", "write", "read"}  # GitHub's "permission" field; "none" means no access

# Redis keys of the tokens handed out, so the API can revoke them after the clone. Only the API
# user can read them: they match neither of the job key patterns the other services may write.
ISSUED_INDEX = "analysis:gh-tokens"
TOKEN_TTL_SECONDS = 3600
REVOKE_INTERVAL_SECONDS = 30
# Statuses in which the fetcher may still need the token.
_CLONING = {"queued", "fetching"}


class GitHubAppError(Exception):
    """GitHub could not be asked (network, configuration, unexpected answer). For logs only."""


class RepoAccessDeniedError(Exception):
    """The user cannot read this private repository on GitHub."""


@dataclass(frozen=True)
class AppConfig:
    app_id: str
    slug: str
    key_file: str


def app_config() -> AppConfig | None:
    """The App's settings, or None when private repositories are not configured."""
    app_id = os.environ.get("GITHUB_APP_ID", "").strip()
    slug = os.environ.get("GITHUB_APP_SLUG", "").strip()
    if not app_id and not slug:
        return None
    key_file = os.environ.get("GITHUB_APP_PRIVATE_KEY_FILE", "").strip() or DEFAULT_KEY_FILE
    return AppConfig(app_id, slug, key_file)


def validate_settings() -> None:
    """At start-up: a half configured App must stop the API, not fail on the first scan."""
    config = app_config()
    if config is None:
        return
    if not _APP_ID.fullmatch(config.app_id) or not _SLUG.fullmatch(config.slug):
        raise SettingsError("GITHUB_APP_ID (digits) and GITHUB_APP_SLUG must both be set")
    _private_key(config)


def install_url() -> str | None:
    """Where a user installs the App on their repositories (shown on the dashboard)."""
    config = app_config()
    return f"https://github.com/apps/{config.slug}/installations/new" if config else None


def _private_key(config: AppConfig) -> str:
    try:
        path = Path(config.key_file)
        if path.stat().st_size > MAX_KEY_BYTES:
            raise SettingsError("the GitHub App private key file is too large")
        key = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise SettingsError(f"cannot read the GitHub App private key ({config.key_file})") from exc
    if "PRIVATE KEY-----" not in key:
        raise SettingsError("the GitHub App private key file is not a PEM private key")
    return key


def app_jwt(config: AppConfig, now: float | None = None) -> str:
    """Short-lived token that identifies the App itself (RS256, at most 10 minutes)."""
    issued = int(now if now is not None else time.time()) - 60  # GitHub allows for clock drift
    payload = {"iat": issued, "exp": issued + 540, "iss": config.app_id}
    return jwt.encode(payload, _private_key(config), algorithm="RS256")


def parse_repo(repo_url: str) -> tuple[str, str] | None:
    """(owner, repository) of a github.com URL, or None for any other host."""
    value = repo_url.strip().rstrip("/").removesuffix(".git")
    prefix = "https://github.com/"
    if not value.lower().startswith(prefix):
        return None
    parts = value[len(prefix) :].split("/")
    if len(parts) != 2 or not _OWNER.fullmatch(parts[0]) or not _REPO.fullmatch(parts[1]):
        return None
    if parts[1] in (".", ".."):
        return None
    return parts[0], parts[1]


def _call(
    http: HttpClient, method: str, path: str, auth: str, body: dict | None = None
) -> tuple[int, dict]:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {auth}",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "codecheck",
    }
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    try:
        status, raw = http.request(method, f"{API}{path}", headers=headers, data=data)
    except GitHubAuthError as exc:
        raise GitHubAppError(str(exc)) from exc
    if not raw:
        return status, {}
    try:
        parsed = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        parsed = {}
    return status, parsed if isinstance(parsed, dict) else {}


def revoke(http: HttpClient, token: str) -> None:
    """Invalidate an installation token now instead of in up to an hour."""
    status, _ = _call(http, "DELETE", "/installation/token", token)
    if status not in (204, 401):  # 401: already expired or revoked
        raise GitHubAppError(f"revoke: HTTP {status}")


def private_repo_token(
    http: HttpClient, config: AppConfig, owner: str, repo: str, login: str
) -> str | None:
    """A read-only token for this one private repository, or None to clone anonymously.

    None when the App is not installed on the repository (it may be public, or not exist: the
    clone will tell) and when the repository is public. RepoAccessDeniedError when it is
    private and `login` cannot read it on GitHub.
    """
    if not _OWNER.fullmatch(login):
        raise RepoAccessDeniedError("not a GitHub account")
    app_token = app_jwt(config)
    status, found = _call(http, "GET", f"/repos/{owner}/{repo}/installation", app_token)
    if status == 404:
        return None
    installation = found.get("id")
    if status != 200 or not isinstance(installation, int) or isinstance(installation, bool):
        raise GitHubAppError(f"installation lookup: HTTP {status}")
    status, issued = _call(
        http,
        "POST",
        f"/app/installations/{installation}/access_tokens",
        app_token,
        {"repositories": [repo], "permissions": {"contents": "read", "metadata": "read"}},
    )
    token = issued.get("token")
    if status != 201 or not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise GitHubAppError(f"token creation: HTTP {status}")
    try:
        status, info = _call(http, "GET", f"/repos/{owner}/{repo}", token)
        if status != 200 or not isinstance(info.get("private"), bool):
            raise GitHubAppError(f"repository lookup: HTTP {status}")
        if not info["private"]:
            revoke(http, token)
            return None
        status, perm = _call(
            http, "GET", f"/repos/{owner}/{repo}/collaborators/{login}/permission", token
        )
        # 404: the account is not a collaborator in any way (directly, by team or by role).
        if status == 404 or (status == 200 and perm.get("permission") not in _READ_ACCESS):
            raise RepoAccessDeniedError(f"{login} cannot read {owner}/{repo}")
        if status != 200:
            raise GitHubAppError(f"permission lookup: HTTP {status}")
    except (GitHubAppError, RepoAccessDeniedError):
        try:
            revoke(http, token)
        except GitHubAppError:
            log.warning("could not revoke a token that was not used; it expires within 1 hour")
        raise
    return token


def client() -> HttpClient:
    """The client for api.github.com: through the API's egress proxy when one is configured."""
    return UrllibClient(proxy=egress_proxy())


def _token_key(job_id: str) -> str:
    return f"analysis:{job_id}:gh"


def remember(r: redis.Redis, job_id: str, token: str) -> None:
    """Keep the token where only the API can read it, to revoke it after the clone."""
    r.hset(_token_key(job_id), mapping={"token": token, "issued": str(int(time.time()))})
    r.expire(_token_key(job_id), TOKEN_TTL_SECONDS)
    r.zadd(ISSUED_INDEX, {job_id: time.time()})


def revoke_used(r: redis.Redis, http: HttpClient) -> int:
    """Revoke the tokens whose clone is over (or that have expired anyway). Returns how many."""
    done = 0
    now = time.time()
    for job_id in r.zrange(ISSUED_INDEX, 0, 199):
        status = r.hget(f"analysis:{job_id}", "status")
        token = r.hget(_token_key(job_id), "token")
        issued = float(r.hget(_token_key(job_id), "issued") or 0)
        if token and status in _CLONING and now - issued < TOKEN_TTL_SECONDS:
            continue  # the fetcher may still be using it
        if token and now - issued < TOKEN_TTL_SECONDS:
            try:
                revoke(http, token)
            except GitHubAppError as exc:
                log.warning("token revoke failed (%s); it expires within 1 hour", exc)
        r.delete(_token_key(job_id))
        r.zrem(ISSUED_INDEX, job_id)
        done += 1
    return done


def start_revoker(
    get_redis: Callable[[], redis.Redis], get_http: Callable[[], HttpClient] = client
) -> threading.Event:
    """Run revoke_used() in a daemon thread until the returned event is set."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(REVOKE_INTERVAL_SECONDS):
            try:
                revoke_used(get_redis(), get_http())
            except Exception as exc:  # noqa: BLE001 - keep going, the next run retries
                log.warning("token revoker failed: %s", type(exc).__name__)

    threading.Thread(target=loop, name="github-token-revoker", daemon=True).start()
    return stop
