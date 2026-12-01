"""Server-rendered web UI and authenticated JSON endpoints."""

import hmac
import json
import logging
import math
import time
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NamedTuple
from urllib.parse import urlencode

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from app import (
    access,
    catalog,
    db,
    events,
    exclusions,
    export,
    findings_view,
    github_app,
    history,
    membership,
    project_tools,
    store,
    suppressions,
)
from app.auth_routes import clear_cookie
from app.ratelimit import allow
from app.redis_client import get_redis
from app.schemas import AnalysisRequest
from app.sessions import destroy_session, load_session
from app.settings import (
    SettingsError,
    auth_mode,
    cookie_name,
    int_limit,
    open_signup,
    privacy_notice_enabled,
)
from app.version import app_version

log = logging.getLogger("codecek.web")
QUEUE = "analysis:jobs"
SCAN_QUEUE = "analysis:scan"
FETCHED_QUEUE = "analysis:fetched"  # checked out, waiting for dispatch.py
RESULT_TTL_SECONDS = 24 * 3600
ACTIVE_STATUSES = {"queued", "fetching", "fetched", "running"}
FINISHED_STATUSES = {"completed", "failed"}
SEVERITIES = ("high", "medium", "low")
PAGE_SIZES = (10, 25, 50, 100)
DEFAULT_PAGE_SIZE = 25
MAX_LISTED = 50
# Capacity limits (SEC-010): one worker processes jobs in sequence, so a few accepted jobs
# per owner and a short global queue keep one user from starving the others.
# Quotas: LIMIT_* in .env (see settings.int_limit); the ceilings are fixed here.
SCANS_PER_HOUR = int_limit("LIMIT_SCANS_PER_HOUR", 10, 100)  # per user
MAX_ACTIVE_PER_USER = int_limit("LIMIT_ACTIVE_SCANS_PER_USER", 2, 10)  # queued or running
# Jobs waiting for the fetcher or the worker, all users together.
MAX_QUEUED_TOTAL = int_limit("LIMIT_QUEUED_SCANS", 20, 200)
# A job still "active" after this long is stuck (a service died mid-job), not working.
ACTIVE_MAX_AGE_SECONDS = 3600

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["app_version"] = app_version
templates.env.globals["privacy_notice_enabled"] = privacy_notice_enabled
templates.env.globals["open_signup"] = open_signup
templates.env.globals["tool_groups"] = catalog.groups
templates.env.globals["tool_labels"] = catalog.labels
templates.env.globals["tools_skipped"] = catalog.skipped
templates.env.globals["source_url"] = store.source_url
templates.env.globals["github_app_install_url"] = github_app.install_url
router = APIRouter()


class NotAuthenticatedError(Exception):
    pass


def current_session(request: Request, r: redis.Redis = Depends(get_redis)) -> dict[str, str]:
    token = request.cookies.get(cookie_name())
    sess = load_session(r, token) if token else None
    if sess is None:
        raise NotAuthenticatedError
    # Blocked, revoked or removed from ADMIN_LOGINS after signing in: the session ends here.
    if not db.access_allowed(int(sess["gid"]), sess["login"]):
        destroy_session(r, token)
        raise NotAuthenticatedError
    sess["token"] = token
    # The fake development login is for local work only (see settings.validate_auth_settings).
    admin = auth_mode() == "dev" or db.is_admin(int(sess["gid"]), sess["login"])
    sess["is_admin"] = "1" if admin else ""
    return sess


def _check_csrf(sess: dict[str, str], token: str) -> None:
    if not hmac.compare_digest(sess["csrf"], token):
        events.record("warning", "csrf_rejected", actor=sess["login"])
        raise HTTPException(status_code=403, detail="invalid CSRF token")


def confirmation(
    request: Request,
    sess: dict[str, str],
    *,
    action: str,
    fields: dict[str, str],
    title: str,
    message: str,
    details: list[str],
    button: str,
    back: str,
) -> Response:
    """The page that asks "are you sure?" before something that cannot be undone.

    Every destructive route answers its first POST with this page and does its work only on a
    POST that carries confirm=yes (see CONFIRMED), so a stray click, a replayed request or a
    script cannot skip the question. The form is built from `fields`, never from the request.
    """
    return templates.TemplateResponse(
        request,
        "confirm.html",
        {
            "sess": sess,
            "action": action,
            "fields": fields,
            "title": title,
            "message": message,
            "details": details,
            "button": button,
            "back": back,
        },
    )


CONFIRMED = "yes"


def _load_scan(
    r: redis.Redis, job_id: uuid.UUID, sess: dict[str, str], need: str = "viewer"
) -> dict[str, str]:
    """A scan of a project the user may `need` on. Scans of other projects are not even looked
    up, so "missing" and "someone else's" are the same 404: no id is revealed."""
    data = history.get_scan(r, sess["uid"], str(job_id))
    if data is None:
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, data["project"], need)
    return {**data, "role": project.role}


def _pairs(raw: str | None) -> list[tuple[str, str]]:
    """Parse "Python:3,C++:40" into [("Python", "3"), ("C++", "40")]."""
    out = []
    for part in (raw or "").split(","):
        name, sep, count = part.rpartition(":")
        if sep and name:
            out.append((name, count))
    return out


def _active_jobs(r: redis.Redis, uid: str) -> int:
    """Analyses of this owner that are really still in progress."""
    now = time.time()
    active = 0
    for data in history.active_scans(r, uid):
        created = float(data.get("created") or 0)
        if now - created < ACTIVE_MAX_AGE_SECONDS:
            active += 1
    return active


class Refusal(NamedTuple):
    message: str
    status_code: int
    retry_after: int | None = None


def submit_analysis(
    r: redis.Redis,
    uid: str,
    repo_url: str,
    actor: str = "",
    tools: list[str] | None = None,
    project: str | None = None,
    exclude: list[str] | None = None,
    force: bool = False,
) -> tuple[str | None, Refusal | None]:
    """Queue a new analysis of an already validated URL: (job id, None) or (None, why not).

    `actor` is the signed-in GitHub login: for a private GitHub repository it is the account
    whose access on GitHub is checked. `project` is a project the caller has already checked
    the user may scan; without it the scan goes to membership.for_new_scan(). `force` scans
    again even a commit already scanned with the same settings (see dispatch.py).
    """
    tools = tools or catalog.default_ids()
    job_id, refusal = _enqueue(r, uid, repo_url, tools, actor, project, exclude or [], force)
    if refusal:
        events.record("warning", "scan.refused", refusal.message, actor=actor)
    else:
        events.record("info", "scan.created", repo_url, actor=actor)
    return job_id, refusal


_NO_ACCESS = Refusal(
    "Repository not found, or your GitHub account cannot read it. For a private repository, "
    "install the CodeCek GitHub App on it.",
    404,
)
_GITHUB_DOWN = Refusal("GitHub could not be reached: try again in a few minutes.", 503, 60)


def _private_token(repo_url: str, login: str) -> tuple[str | None, Refusal | None]:
    """A read-only token when the URL is a private GitHub repository the user can read."""
    config = github_app.app_config()
    target = github_app.parse_repo(repo_url)
    if config is None or target is None:
        return None, None
    try:
        return github_app.private_repo_token(github_app.client(), config, *target, login), None
    except github_app.RepoAccessDeniedError as exc:
        log.info("private repository refused: %s", exc)
        return None, _NO_ACCESS
    except (github_app.GitHubAppError, SettingsError) as exc:
        log.warning("GitHub App lookup failed: %s", exc)
        return None, _GITHUB_DOWN


def _enqueue(
    r: redis.Redis,
    uid: str,
    repo_url: str,
    tools: list[str],
    login: str = "",
    project: str | None = None,
    exclude: list[str] | None = None,
    force: bool = False,
) -> tuple[str | None, Refusal | None]:
    # Capacity checks come before the hourly budget so a refused request does not use it up.
    # They are checked, then acted on, without a lock: under a burst the limits can be
    # exceeded by a few jobs, which is harmless for a limit meant to bound the queue.
    if _active_jobs(r, uid) >= MAX_ACTIVE_PER_USER:
        return None, Refusal(
            f"You already have {MAX_ACTIVE_PER_USER} scans running: please wait.", 429, 60
        )
    if r.llen(QUEUE) + r.llen(FETCHED_QUEUE) + r.llen(SCAN_QUEUE) >= MAX_QUEUED_TOTAL:
        return None, Refusal("The service is busy: try again in a few minutes.", 503, 120)
    if not allow(r, f"rl:submit:{uid}", SCANS_PER_HOUR, 3600):
        return None, Refusal(f"Limit of {SCANS_PER_HOUR} scans per hour reached.", 429)
    # After the hourly budget, so it also bounds how often GitHub is asked.
    token, refusal = _private_token(repo_url, login)
    if refusal:
        return None, refusal
    # Only now, so that a refused scan does not leave an empty project behind.
    project = project or membership.for_new_scan(uid, repo_url)
    if token:
        membership.mark_private(project)
    job_id = str(uuid.uuid4())
    key = f"analysis:{job_id}"
    # The project's list (set by its owner) and the scan's own; kept on the scan so the history
    # says what was left out.
    patterns = exclusions.for_scan(project, exclude)
    data = {
        "status": "queued",
        "repo_url": repo_url,
        "tools": ",".join(tools),
        "owner": uid,
        "by": login,  # shown to the other members of the project
        "created": str(int(time.time())),
        # With the commit, the tools and the exclusions, what decides whether an earlier
        # scan's results can be reused (dispatch.py); "force" asks for a new scan anyway.
        "scanner_version": app_version(),
        **({"force": "1"} if force else {}),
        **({"private": "1"} if token else {}),
        **({"exclude": "\n".join(patterns)} if patterns else {}),
    }
    r.hset(key, mapping=data)
    r.expire(key, RESULT_TTL_SECONDS)
    # The row exists before the job is queued, so a scan can never finish unrecorded.
    history.record_queued(job_id, uid, repo_url, project, data)
    job: dict[str, object] = {"id": job_id, "repo_url": repo_url, "tools": tools}
    if patterns:
        job["exclude"] = patterns
    if token:
        github_app.remember(r, job_id, token)
        job["token"] = token  # read once by the fetcher (BLPOP removes it from the queue)
    r.rpush(QUEUE, json.dumps(job))
    return job_id, None


# What the home page may say after a redirect. The address carries only the key.
HOME_NOTICES = {"deleted": "Project deleted, with all its scans."}


def _home(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    *,
    error: str | None = None,
    notice: str | None = None,
    status_code: int = 200,
    retry_after: int | None = None,
    repo_url: str = "",
) -> Response:
    """The home page: the user's projects, and the form that starts from a repository URL."""
    response = templates.TemplateResponse(
        request,
        "projects.html",
        {
            "sess": sess,
            "projects": store.list_projects(r, sess["uid"], access.visible(r, sess)),
            "error": error,
            "notice": HOME_NOTICES.get(notice or ""),
            "repo_url": repo_url,
        },
        status_code=status_code,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


def _activity(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    """The latest scans of all the user's projects."""
    visible = access.visible(r, sess)
    items = [
        {**it, "role": visible[it["project"]].role}
        for it in store.with_ignored(r, store.user_analyses(r, sess["uid"], MAX_LISTED))
        if it.get("project") in visible
    ]
    return templates.TemplateResponse(
        request,
        "activity.html",
        {"sess": sess, "items": items, "error": error},
        status_code=status_code,
    )


def project_header(
    project: membership.Project, analyses: list[dict[str, str]], tab: str
) -> dict[str, object]:
    """What the header shared by the pages of a project shows (templates/_project.html)."""
    latest = analyses[0] if analyses else None
    running = latest is not None and latest.get("status") in ACTIVE_STATUSES
    completed = next((a for a in analyses if a.get("status") == "completed"), None)
    return {
        "pid": project.id,
        "name": store.repo_name(project.repo_url),
        "repo_url": project.repo_url,
        "role": project.role,
        "private": project.private,
        "scans": len(analyses),
        "last_completed": completed,
        "running_id": latest["id"] if running and latest else None,
        "can_scan": membership.at_least(project.role, "scanner"),
        "tools_from": project_tools.for_new_scan(project.id, analyses)[1],
        "tab": tab,
    }


@router.post("/logout")
def logout(
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    destroy_session(r, sess["token"])
    response = RedirectResponse("/login", status_code=303)
    clear_cookie(response, cookie_name())
    return response


def previous_completed(analyses: list[dict[str, str]], job_id: str) -> dict[str, str] | None:
    """The completed scan of the project that came before this one (analyses: newest first)."""
    ids = [a["id"] for a in analyses]
    if job_id not in ids:
        return None
    return next((a for a in analyses[ids.index(job_id) + 1 :] if a["status"] == "completed"), None)


def scan_changes(
    r: redis.Redis,
    newer: dict[str, str],
    older: dict[str, str],
    current: list[dict],
    ignored: list,
) -> dict:
    """What is new and resolved in `newer` since `older`. `current` is what counts in `newer`
    (its findings without the ignored ones), `ignored` the rules in force for `newer`."""
    before = store.load_findings(r, older["id"])
    # Scans that used different tools can only be compared on the tools they share,
    # otherwise a tool that was switched off would show up as "resolved" findings.
    common = store.common_tools(older, newer)
    if common is not None:
        before, current = store.restrict(before, common), store.restrict(current, common)
    # What is ignored in the newer scan is left out on both sides, otherwise an issue
    # ignored since the older scan would show up as "resolved".
    diff = store.compare(suppressions.hide(before, ignored), current)
    old_tools, new_tools = store.tools_of(older) or set(), store.tools_of(newer) or set()
    diff.update(
        newer=newer,
        older=older,
        not_compared=sorted(old_tools ^ new_tools) if common is not None else [],
        # Files left out in one scan and not in the other show up as new or resolved.
        exclusions_differ=older.get("exclude", "") != newer.get("exclude", ""),
    )
    return diff


@router.get("/")
def home(
    request: Request,
    notice: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return _home(request, r, sess, notice=notice)


@router.get("/activity")
def activity(
    request: Request,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return _activity(request, r, sess)


@router.post("/analyses")
def create_analysis(
    request: Request,
    repo_url: str = Form(max_length=500),
    csrf_token: str = Form(max_length=200),
    tools: Annotated[list[str] | None, Form()] = None,
    tools_form: str = Form(default="", max_length=5),
    exclude: str = Form(default="", max_length=exclusions.MAX_PATTERNS * 210),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    try:
        extra = exclusions.parse(exclude)
    except exclusions.ExclusionError as exc:
        return _home(request, r, sess, error=str(exc), status_code=422, repo_url=repo_url)
    try:
        req = AnalysisRequest(repo_url=repo_url)
    except ValidationError as exc:
        message = str(exc.errors()[0]["msg"]).removeprefix("Value error, ")
        return _home(request, r, sess, error=message, status_code=422, repo_url=repo_url)
    # Without the marker field (scripts, old pages) the default tools are used; with it, an
    # empty selection is a mistake the user should hear about.
    try:
        selection = catalog.parse(tools or []) if tools_form else catalog.default_ids()
    except ValueError as exc:
        return _home(request, r, sess, error=str(exc), status_code=422, repo_url=repo_url)
    job_id, refusal = submit_analysis(
        r, sess["uid"], req.repo_url, sess["login"], selection, exclude=extra
    )
    if refusal:
        return _home(
            request,
            r,
            sess,
            error=refusal.message,
            status_code=refusal.status_code,
            retry_after=refusal.retry_after,
            repo_url=repo_url,
        )
    return RedirectResponse(f"/analyses/{job_id}", status_code=303)


NOTICES = {
    "ignored": "Saved. It applies to this scan and the ones after it; earlier scans are unchanged.",
    "reactivated": "Reactivated. It counts again in this scan and in the ones after it.",
}


def _float(value: str | None) -> float:
    try:
        return float(value) if value else 0.0
    except ValueError:
        return 0.0


def _flag(value: str | None) -> bool:
    return value == "1"


def _started_text(data: dict[str, str]) -> str:
    return datetime.fromtimestamp(_float(data.get("created")), UTC).strftime("%Y-%m-%d %H:%M UTC")


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _results_url(job_id: str, query: dict[str, str], per_page: int, page: int) -> str:
    params: dict[str, str | int] = dict(query)
    if per_page != DEFAULT_PAGE_SIZE:
        params["per_page"] = per_page
    if page > 1:
        params["page"] = page
    suffix = f"?{urlencode(params)}" if params else ""
    return f"/analyses/{job_id}{suffix}"


def _page_links(url: Callable[[int], str], page: int, pages: int) -> list:
    """Page numbers around the current one, as (label, url) pairs; url is None for gaps."""
    wanted = sorted({1, pages, *range(max(1, page - 2), min(pages, page + 2) + 1)})
    links: list[tuple[str, str | None]] = []
    previous = 0
    for n in wanted:
        if n - previous > 1:
            links.append(("…", None))
        links.append((str(n), url(n)))
        previous = n
    return links


@router.get("/analyses/{job_id}")
def analysis_detail(
    request: Request,
    job_id: uuid.UUID,
    severity: str | None = None,
    file: str | None = None,
    path: str | None = None,
    tool: str | None = None,
    rule: str | None = None,
    group: str | None = None,
    ignored: str | None = None,
    changes: str | None = None,
    notice: str | None = None,
    page: str | None = None,
    per_page: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    data = _load_scan(r, job_id, sess)
    size = _int(per_page, DEFAULT_PAGE_SIZE)
    if size not in PAGE_SIZES:
        size = DEFAULT_PAGE_SIZE
    stored = history.load_findings(r, str(job_id))
    # What the owner chose to ignore applies from the scan it was made from onwards
    # (suppressions.py); the stored findings are never changed.
    started = int(_float(data.get("created")))
    rules = suppressions.for_scan(data["project"], started) if stored else []
    live, pairs = suppressions.split([{**f, "idx": i} for i, f in enumerate(stored)], rules)
    muted = [{**f, "ign": s} for f, s in pairs]
    jid = str(job_id)
    project = access.require(r, sess, data["project"])
    analyses = store.project_analyses(r, data["project"])
    older = previous_completed(analyses, jid) if data.get("status") == "completed" else None
    diff = scan_changes(r, data, older, live, rules) if older and stored else None
    wanted = changes if diff and changes in findings_view.CHANGES else None
    if wanted:  # resolved findings are the older scan's: never listed with the ignored ones
        findings = diff[wanted]
    else:
        findings = live + muted if _flag(ignored) else live
    offered = findings_view.options(findings)
    flt = findings_view.Filters.parse(
        severity=severity,
        file=file,
        path=path,
        tool=tool,
        rule=rule,
        group=group,
        ignored=None if wanted else ignored,
        changes=wanted,
        known_tools=set(offered["tools"]),
    )
    filtered = findings_view.apply(findings, flt)

    def url(change: dict[str, str | None] | None = None, number: int = 1) -> str:
        return _results_url(jid, flt.replace(**(change or {})).query(), size, number)

    can_manage = (
        data.get("role") == "owner" and data.get("status") == "completed" and wanted != "resolved"
    )
    groups = findings_view.group(filtered, flt.group) if flt.group else []
    for g in groups:
        target = {"path": g.key} if flt.group == "file" else {"rule": g.key}
        g.url = url({**target, "group": None})
        if can_manage:
            g.ignore_url = f"/analyses/{job_id}/ignore?{urlencode(target)}"
    findings_view.open_groups(groups)
    items = groups if flt.group else filtered
    total = len(items)
    pages = max(1, math.ceil(total / size))
    current = min(max(_int(page, 1), 1), pages)
    first = (current - 1) * size
    shown = items[first : first + size]
    counted = Counter(f["severity"] for f in live)
    if muted:  # the totals count what is not ignored
        data = {**data, **{f"findings_{s}": counted.get(s, 0) for s in SEVERITIES}}
    return templates.TemplateResponse(
        request,
        "analysis.html",
        {
            "sess": sess,
            "hdr": project_header(project, analyses, "findings"),
            "scan_options": analyses,
            "diff": diff,
            "link_scan": older if wanted == "resolved" else data,
            "change_urls": {key: url({"changes": key}) for key in (None, *findings_view.CHANGES)},
            "job_id": jid,
            "data": data,
            "findings": shown if not flt.group else [],
            "groups": shown if flt.group else [],
            "group": flt.group,
            "severity": flt.severity,
            "flt": flt,
            "hidden_query": {
                k: v
                for k, v in flt.query().items()
                if k in ("severity", "group", "path", "changes")
            },
            "tool_options": [(t, catalog.label(t)) for t in offered["tools"]],
            "rule_options": offered["rules"],
            "issue_total": sum(1 for f in filtered if not f.get("ign")),
            "file_total": len({f["file"] for f in filtered if not f.get("ign")}),
            "ignored_total": len(muted),
            "ignored_rules": [(s, suppressions.describe(s)) for s in rules],
            "manage": {"job": jid, "csrf": sess["csrf"]} if can_manage else None,
            "notice": NOTICES.get(notice or ""),
            "unit": "Groups" if flt.group else "Rows",
            "languages": _pairs(data.get("languages")),
            "unsupported": _pairs(data.get("unsupported")),
            "refresh": data.get("status") in ACTIVE_STATUSES,
            "progress": store.progress(data),
            "total": total,
            "first_shown": first + 1 if total else 0,
            "last_shown": min(first + size, total),
            "page": current,
            "pages": pages,
            "per_page": size,
            "page_sizes": PAGE_SIZES,
            "default_per_page": DEFAULT_PAGE_SIZE,
            "page_links": _page_links(lambda n: url(None, n), current, pages),
            "prev_url": url(None, current - 1) if current > 1 else None,
            "next_url": url(None, current + 1) if current < pages else None,
            "filter_urls": {key: url({"severity": key}) for key in (None, *SEVERITIES)},
            "group_urls": {key: url({"group": key}) for key in (None, *findings_view.GROUP_BY)},
            "clear_path_url": url({"path": ""}),
            "clear_url": f"/analyses/{jid}",
        },
    )


@router.get("/api/analyses/{job_id}")
def api_analysis(
    job_id: uuid.UUID,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> dict:
    data = _load_scan(r, job_id, sess)
    data.pop("owner", None)
    # Counts leave out what the owner ignored; findings_ignored says how many that was.
    [counted] = store.with_ignored(r, [{**data, "id": str(job_id)}])
    return {"findings_ignored": "0", **counted}


@router.get("/api/analyses/{job_id}/findings")
def api_findings(
    job_id: uuid.UUID,
    ignored: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> list[dict]:
    """The findings that count. With ?ignored=1 the ignored ones follow, each with an
    `ignored` object (status, reason, by, created, review_by)."""
    data = _load_scan(r, job_id, sess)
    if not history.has_findings(r, str(job_id)):
        raise HTTPException(status_code=404, detail="findings not available")
    rules = suppressions.for_scan(data["project"], store.started(data))
    live, muted = suppressions.split(history.load_findings(r, str(job_id)), rules)
    if not _flag(ignored):
        return live
    return live + [
        {
            **f,
            "ignored": {
                "status": s.status,
                "reason": s.reason,
                "by": s.created_by,
                "created": s.created,
                "review_by": suppressions.review_day(s.expires) or None,
            },
        }
        for f, s in muted
    ]


@router.get("/analyses/{job_id}/export.md")
def export_findings(
    job_id: uuid.UUID,
    severity: str | None = None,
    file: str | None = None,
    path: str | None = None,
    tool: str | None = None,
    rule: str | None = None,
    changes: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """The findings that count, with the filters of the page, as a Markdown download."""
    data = _load_scan(r, job_id, sess)
    if not history.has_findings(r, str(job_id)):
        raise HTTPException(status_code=404, detail="findings not available")
    rules = suppressions.for_scan(data["project"], store.started(data))
    live, muted = suppressions.split(history.load_findings(r, str(job_id)), rules)
    rows, wanted = live, None
    if changes in findings_view.CHANGES and data.get("status") == "completed":
        analyses = store.project_analyses(r, data["project"])
        older = previous_completed(analyses, str(job_id))
        if older:
            rows, wanted = scan_changes(r, data, older, live, rules)[changes], changes
    flt = findings_view.Filters.parse(
        severity=severity,
        file=file,
        path=path,
        tool=tool,
        rule=rule,
        group=None,
        changes=wanted,
        known_tools=set(findings_view.options(rows)["tools"]),
    )
    body = export.markdown(data, findings_view.apply(rows, flt), flt, len(muted))
    name = export.file_name(data.get("repo_url", ""), data.get("commit", ""), store.started(data))
    return Response(
        body,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.post("/analyses/{job_id}/delete")
def delete_analysis(
    request: Request,
    job_id: uuid.UUID,
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    data = _load_scan(r, job_id, sess, "owner")
    # An analysis still in the pipeline would be re-created by the services that update it.
    if data.get("status") not in FINISHED_STATUSES:
        return _activity(
            request,
            r,
            sess,
            error="You cannot delete a scan that is still running.",
            status_code=409,
        )
    if confirm != CONFIRMED:
        return confirmation(
            request,
            sess,
            action=f"/analyses/{job_id}/delete",
            fields={},
            title="Delete this scan?",
            message="The scan and all its findings are deleted for good. This cannot be undone.",
            details=[
                data["repo_url"].replace("https://", ""),
                f"started {_started_text(data)}"
                + (f", commit {data['commit'][:12]}" if data.get("commit") else ""),
            ],
            button="Delete the scan",
            back=f"/analyses/{job_id}",
        )
    history.delete_scan(r, str(job_id))
    return RedirectResponse(f"/projects/{data['project']}", status_code=303)


@router.post("/clear-finished")
def clear_finished(
    request: Request,
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    # Only in the projects the user owns, and can still see.
    allowed = set(access.visible(r, sess))
    if confirm != CONFIRMED:
        scans = history.finished_scans(r, sess["uid"], allowed)
        if not scans:
            return RedirectResponse("/activity", status_code=303)
        repos = sorted({s["repo_url"].replace("https://", "") for s in scans})
        shown = repos[:8] + ([f"and {len(repos) - 8} more"] if len(repos) > 8 else [])
        return confirmation(
            request,
            sess,
            action="/clear-finished",
            fields={},
            title=f"Delete {len(scans)} finished scan{'s' if len(scans) != 1 else ''}?",
            message=(
                "Every finished scan, with its findings, of the projects you own is deleted for "
                "good. This cannot be undone."
            ),
            details=shown,
            button=f"Delete {len(scans)} scan{'s' if len(scans) != 1 else ''}",
            back="/activity",
        )
    history.delete_finished(r, sess["uid"], allowed)
    return RedirectResponse("/activity", status_code=303)
