"""Authorization on projects: membership and role (membership.py) and, for private GitHub
repositories, the member's current read access on GitHub.

Every route that shows or changes something of a project goes through require(). The GitHub
answer is cached briefly per member and project, so that pages stay fast and the token broker
is not asked on every request; a refusal is cached for less time than an approval.
"""

import logging

import redis
from fastapi import HTTPException

from app import github_app, membership
from app.membership import Project
from app.settings import SettingsError

log = logging.getLogger("codecheck.access")

ALLOW_CACHE_SECONDS = 600
DENY_CACHE_SECONDS = 60
MAX_CHECKS_PER_LIST = 20  # GitHub lookups a single list page may trigger (uncached ones)


class AccessUnavailableError(Exception):
    """GitHub could not be asked whether a member can still read a private repository."""


def _cache_key(project: str, uid: str) -> str:
    # Readable by the API user only: it matches none of the patterns of the other services.
    return f"analysis:acl:{project}:{uid}"


def _cached(r: redis.Redis, project: Project, uid: str) -> bool | None:
    value = r.hget(_cache_key(project.id, uid), "ok")
    return {"1": True, "0": False}.get(value or "")


def github_allows(r: redis.Redis, project: Project, uid: str, login: str) -> bool:
    """True for projects of public repositories; for private ones, whether GitHub says that
    `login` can read the repository now. Fails closed when the App is not configured."""
    if not project.private:
        return True
    config = github_app.app_config()
    target = github_app.parse_repo(project.repo_url)
    if config is None or target is None:
        return False
    cached = _cached(r, project, uid)
    if cached is not None:
        return cached
    try:
        ok = github_app.can_read(github_app.client(), config, *target, login)
    except (github_app.GitHubAppError, SettingsError) as exc:
        log.warning("access check on GitHub failed: %s", exc)
        raise AccessUnavailableError from exc
    key = _cache_key(project.id, uid)
    r.hset(key, mapping={"ok": "1" if ok else "0"})
    r.expire(key, ALLOW_CACHE_SECONDS if ok else DENY_CACHE_SECONDS)
    return ok


def require(r: redis.Redis, sess: dict[str, str], pid: str, need: str = "viewer") -> Project:
    """The project, if this user may do `need` on it; otherwise an HTTP error.

    404 for "no such project", "not a member" and "no longer allowed on GitHub" alike, so that
    nobody learns which projects exist; 403 only for a member whose role is too low.
    """
    from app import history  # history -> membership -> store -> history: imported late

    history.import_legacy(r, sess["uid"])  # projects of scans made before projects existed
    project = membership.get(sess["uid"], pid)
    if project is None:
        raise HTTPException(status_code=404, detail="not found")
    try:
        allowed = github_allows(r, project, sess["uid"], sess["login"])
    except AccessUnavailableError as exc:
        raise HTTPException(status_code=503, detail="GitHub could not be reached") from exc
    if not allowed:
        raise HTTPException(status_code=404, detail="not found")
    if not membership.at_least(project.role, need):
        raise HTTPException(status_code=403, detail="your role does not allow this")
    return project


def visible(r: redis.Redis, sess: dict[str, str]) -> dict[str, Project]:
    """The projects this user may see now, by id. For lists: an unanswered check hides the
    project instead of failing the page."""
    from app import history  # history -> membership -> store -> history: imported late

    history.import_legacy(r, sess["uid"])  # projects of scans made before projects existed
    out: dict[str, Project] = {}
    budget = MAX_CHECKS_PER_LIST
    for project in membership.of_user(sess["uid"]):
        if project.private and _cached(r, project, sess["uid"]) is None:
            if budget == 0:
                continue
            budget -= 1
        try:
            if github_allows(r, project, sess["uid"], sess["login"]):
                out[project.id] = project
        except AccessUnavailableError:
            continue
    return out
