"""Private GitHub repositories, read through a GitHub App.

The owner of a repository installs the Code Check GitHub App on it (or on a whole account or
organization) with two read-only permissions: Contents and Metadata. Nothing else is granted and
nothing per user is stored here.

The App's private key is NOT in this process. It belongs to the token broker (token-broker/), a
small service on an internal network that only this API can reach. The API is the component
exposed to the internet, so a compromise of it must not yield the key: at worst the attacker can
ask the broker for short-lived read-only tokens while the compromise lasts, and the broker bounds
how many and for which owners. The fetcher, which handles untrusted code, never talks to the
broker, and the worker never sees any token.

For each scan of a github.com repository the API does this:

1. asks the broker for a token for that one repository; if the App is not installed there, the
   scan goes on exactly as before, anonymously (public repositories);
2. if the repository is public, revokes the token and goes on anonymously;
3. if it is private, checks that the signed-in user can read it on GitHub. This is the
   authorization step: an installation on an organization must not let every Code Check user
   scan its private repositories, only those who already have access to them on GitHub;
4. hands the token to the fetcher in the job and revokes it once the clone is done
   (start_revoker). A token that is never revoked expires on its own within one hour.
"""

import json
import logging
import os
import re
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

import redis

from app.github_oauth import GitHubAuthError, HttpClient, UrllibClient
from app.settings import SettingsError, egress_proxy

log = logging.getLogger("codecheck.github_app")

API = "https://api.github.com"
API_VERSION = "2022-11-28"
DEFAULT_BROKER_URL = "http://token-broker:8080"
# Installation tokens: "ghs_" followed by letters and digits (GitHub documents the prefix).
TOKEN_PATTERN = re.compile(r"ghs_[A-Za-z0-9_]{20,250}")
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
    slug: str
    broker_url: str


def app_config() -> AppConfig | None:
    """The App's settings, or None when private repositories are not configured."""
    slug = os.environ.get("GITHUB_APP_SLUG", "").strip()
    if not slug:
        return None
    broker = os.environ.get("TOKEN_BROKER_URL", "").strip() or DEFAULT_BROKER_URL
    return AppConfig(slug, broker.rstrip("/"))


def validate_settings() -> None:
    """At start-up: a malformed setting must stop the API, not fail on the first scan.

    The key and the App id are checked by the broker, which refuses to start without them.
    """
    config = app_config()
    if config is None:
        return
    if not _SLUG.fullmatch(config.slug):
        raise SettingsError("GITHUB_APP_SLUG must be the App's name as in github.com/apps/<slug>")
    parsed = urllib.parse.urlparse(config.broker_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.path:
        raise SettingsError("TOKEN_BROKER_URL must be an http(s) address without a path")


def install_url() -> str | None:
    """Where a user installs the App on their repositories (shown on the dashboard)."""
    config = app_config()
    return f"https://github.com/apps/{config.slug}/installations/new" if config else None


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


def broker_client() -> HttpClient:
    """The client for the token broker: plain http on the internal network, never a proxy."""
    return UrllibClient(allow_http=True)


def mint_token(broker: HttpClient, config: AppConfig, owner: str, repo: str) -> str | None:
    """Ask the broker for a read-only token for one repository, or None if not installed."""
    body = json.dumps({"owner": owner, "repo": repo}).encode()
    try:
        status, raw = broker.request(
            "POST",
            f"{config.broker_url}/token",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            data=body,
        )
    except GitHubAuthError as exc:
        raise GitHubAppError(f"token broker: {exc}") from exc
    try:
        parsed = json.loads(raw) if raw else {}
    except (ValueError, UnicodeDecodeError):
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}
    error = str(parsed.get("error", ""))[:30]
    # Only the broker's own answer means "not installed": a 404 from a wrong address does not.
    if status == 404 and error == "not_installed":
        return None
    token = parsed.get("token")
    if status != 200 or not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise GitHubAppError(f"token broker: HTTP {status} {error}")
    return token


def private_repo_token(
    http: HttpClient,
    config: AppConfig,
    owner: str,
    repo: str,
    login: str,
    broker: HttpClient | None = None,
) -> str | None:
    """A read-only token for this one private repository, or None to clone anonymously.

    None when the App is not installed on the repository (it may be public, or not exist: the
    clone will tell) and when the repository is public. RepoAccessDeniedError when it is
    private and `login` cannot read it on GitHub.
    """
    if not _OWNER.fullmatch(login):
        raise RepoAccessDeniedError("not a GitHub account")
    token = mint_token(broker or broker_client(), config, owner, repo)
    if token is None:
        return None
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


def can_read(
    http: HttpClient,
    config: AppConfig,
    owner: str,
    repo: str,
    login: str,
    broker: HttpClient | None = None,
) -> bool:
    """Whether `login` can read this repository on GitHub now (for members of private projects).

    False when the App is no longer installed on it: then nobody can be checked, so nobody is
    let in (fail closed). True when the repository has become public. GitHubAppError when
    GitHub or the broker cannot answer; the caller must not treat that as access.
    """
    if not _OWNER.fullmatch(login):
        return False
    token = mint_token(broker or broker_client(), config, owner, repo)
    if token is None:
        return False
    try:
        status, info = _call(http, "GET", f"/repos/{owner}/{repo}", token)
        if status != 200 or not isinstance(info.get("private"), bool):
            raise GitHubAppError(f"repository lookup: HTTP {status}")
        if not info["private"]:
            return True
        status, perm = _call(
            http, "GET", f"/repos/{owner}/{repo}/collaborators/{login}/permission", token
        )
        if status == 404:
            return False
        if status != 200:
            raise GitHubAppError(f"permission lookup: HTTP {status}")
        return perm.get("permission") in _READ_ACCESS
    finally:
        try:
            revoke(http, token)
        except GitHubAppError:
            log.warning("could not revoke a check token; it expires within 1 hour")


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
