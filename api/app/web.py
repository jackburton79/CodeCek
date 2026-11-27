"""Server-rendered web UI and authenticated JSON endpoints."""

import hmac
import json
import math
import time
import uuid
from pathlib import Path
from typing import Annotated, NamedTuple
from urllib.parse import urlencode

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from app import catalog, db, events, store
from app.auth_routes import clear_cookie
from app.ratelimit import allow
from app.redis_client import get_redis
from app.schemas import AnalysisRequest
from app.sessions import destroy_session, load_session
from app.settings import auth_mode, cookie_name
from app.version import app_version

QUEUE = "analysis:jobs"
SCAN_QUEUE = "analysis:scan"
RESULT_TTL_SECONDS = 24 * 3600
ACTIVE_STATUSES = {"queued", "fetching", "fetched", "running"}
FINISHED_STATUSES = {"completed", "failed"}
SEVERITIES = ("high", "medium", "low")
PAGE_SIZES = (10, 25, 50, 100)
DEFAULT_PAGE_SIZE = 25
MAX_LISTED = 50
# Capacity limits (SEC-010): one worker processes jobs in sequence, so a few accepted jobs
# per owner and a short global queue keep one user from starving the others.
MAX_ACTIVE_PER_USER = 2  # analyses queued or running at the same time
MAX_QUEUED_TOTAL = 20  # jobs waiting for the fetcher or the worker, all users together
# A job still "active" after this long is stuck (a service died mid-job), not working.
ACTIVE_MAX_AGE_SECONDS = 3600

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["app_version"] = app_version
templates.env.globals["tool_groups"] = catalog.groups
templates.env.globals["tool_labels"] = catalog.labels
templates.env.globals["tools_skipped"] = catalog.skipped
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


def _load_owned(r: redis.Redis, job_id: uuid.UUID, sess: dict[str, str]) -> dict[str, str]:
    data = r.hgetall(f"analysis:{job_id}")
    # Same 404 for "missing" and "someone else's": do not reveal which ids exist.
    if not data or data.get("owner") != sess["uid"]:
        raise HTTPException(status_code=404, detail="not found")
    return data


def _delete_analysis(r: redis.Redis, uid: str, job_id: str) -> None:
    r.delete(f"analysis:{job_id}", f"analysis:{job_id}:findings")
    r.zrem(f"user:{uid}:analyses", job_id)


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
    for job_id in r.zrevrange(f"user:{uid}:analyses", 0, MAX_LISTED - 1):
        data = r.hgetall(f"analysis:{job_id}")
        created = float(data.get("created") or 0)
        if data.get("status") in ACTIVE_STATUSES and now - created < ACTIVE_MAX_AGE_SECONDS:
            active += 1
    return active


class Refusal(NamedTuple):
    message: str
    status_code: int
    retry_after: int | None = None


def submit_analysis(
    r: redis.Redis, uid: str, repo_url: str, actor: str = "", tools: list[str] | None = None
) -> tuple[str | None, Refusal | None]:
    """Queue a new analysis of an already validated URL: (job id, None) or (None, why not)."""
    tools = tools or catalog.default_ids()
    job_id, refusal = _enqueue(r, uid, repo_url, tools)
    if refusal:
        events.record("warning", "scan.refused", refusal.message, actor=actor)
    else:
        events.record("info", "scan.created", repo_url, actor=actor)
    return job_id, refusal


def _enqueue(
    r: redis.Redis, uid: str, repo_url: str, tools: list[str]
) -> tuple[str | None, Refusal | None]:
    # Capacity checks come before the hourly budget so a refused request does not use it up.
    # They are checked, then acted on, without a lock: under a burst the limits can be
    # exceeded by a few jobs, which is harmless for a limit meant to bound the queue.
    if _active_jobs(r, uid) >= MAX_ACTIVE_PER_USER:
        return None, Refusal(
            f"You already have {MAX_ACTIVE_PER_USER} scans running: please wait.", 429, 60
        )
    if r.llen(QUEUE) + r.llen(SCAN_QUEUE) >= MAX_QUEUED_TOTAL:
        return None, Refusal("The service is busy: try again in a few minutes.", 503, 120)
    if not allow(r, f"rl:submit:{uid}", 10, 3600):
        return None, Refusal("Limit of 10 scans per hour reached.", 429)
    job_id = str(uuid.uuid4())
    key = f"analysis:{job_id}"
    r.hset(
        key,
        mapping={
            "status": "queued",
            "repo_url": repo_url,
            "tools": ",".join(tools),
            "owner": uid,
            "created": str(int(time.time())),
        },
    )
    r.expire(key, RESULT_TTL_SECONDS)
    list_key = f"user:{uid}:analyses"
    r.zadd(list_key, {job_id: time.time()})
    r.zremrangebyrank(list_key, 0, -(MAX_LISTED + 1))
    r.expire(list_key, 7 * 24 * 3600)
    r.rpush(QUEUE, json.dumps({"id": job_id, "repo_url": repo_url, "tools": tools}))
    return job_id, None


def _dashboard(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    *,
    error: str | None = None,
    status_code: int = 200,
    retry_after: int | None = None,
    selected: list[str] | None = None,
) -> Response:
    list_key = f"user:{sess['uid']}:analyses"
    items = []
    for job_id in r.zrevrange(list_key, 0, MAX_LISTED - 1):
        data = r.hgetall(f"analysis:{job_id}")
        if not data:
            r.zrem(list_key, job_id)  # result expired
            continue
        items.append({"id": job_id, **data})
    response = templates.TemplateResponse(
        request,
        "dashboard.html",
        {"sess": sess, "items": items, "error": error, "selected": selected},
        status_code=status_code,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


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


@router.get("/")
def dashboard(
    request: Request,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return _dashboard(request, r, sess)


@router.post("/analyses")
def create_analysis(
    request: Request,
    repo_url: str = Form(max_length=500),
    csrf_token: str = Form(max_length=200),
    tools: Annotated[list[str] | None, Form()] = None,
    tools_form: str = Form(default="", max_length=5),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    try:
        req = AnalysisRequest(repo_url=repo_url)
    except ValidationError as exc:
        message = str(exc.errors()[0]["msg"]).removeprefix("Value error, ")
        return _dashboard(request, r, sess, error=message, status_code=422)
    # Without the marker field (scripts, old pages) the default tools are used; with it, an
    # empty selection is a mistake the user should hear about.
    try:
        selection = catalog.parse(tools or []) if tools_form else catalog.default_ids()
    except ValueError as exc:
        return _dashboard(request, r, sess, error=str(exc), status_code=422, selected=tools or [])
    job_id, refusal = submit_analysis(r, sess["uid"], req.repo_url, sess["login"], selection)
    if refusal:
        return _dashboard(
            request,
            r,
            sess,
            error=refusal.message,
            status_code=refusal.status_code,
            retry_after=refusal.retry_after,
        )
    return RedirectResponse(f"/analyses/{job_id}", status_code=303)


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _results_url(job_id: str, severity: str | None, per_page: int, page: int) -> str:
    params: dict[str, str | int] = {}
    if severity:
        params["severity"] = severity
    if per_page != DEFAULT_PAGE_SIZE:
        params["per_page"] = per_page
    if page > 1:
        params["page"] = page
    query = f"?{urlencode(params)}" if params else ""
    return f"/analyses/{job_id}{query}"


def _page_links(job_id: str, severity: str | None, per_page: int, page: int, pages: int) -> list:
    """Page numbers around the current one, as (label, url) pairs; url is None for gaps."""
    wanted = sorted({1, pages, *range(max(1, page - 2), min(pages, page + 2) + 1)})
    links: list[tuple[str, str | None]] = []
    previous = 0
    for n in wanted:
        if n - previous > 1:
            links.append(("…", None))
        links.append((str(n), _results_url(job_id, severity, per_page, n)))
        previous = n
    return links


@router.get("/analyses/{job_id}")
def analysis_detail(
    request: Request,
    job_id: uuid.UUID,
    severity: str | None = None,
    page: str | None = None,
    per_page: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    data = _load_owned(r, job_id, sess)
    if severity not in (None, *SEVERITIES):
        severity = None
    size = _int(per_page, DEFAULT_PAGE_SIZE)
    if size not in PAGE_SIZES:
        size = DEFAULT_PAGE_SIZE
    findings: list[dict] = []
    raw = r.get(f"analysis:{job_id}:findings")
    if raw:
        findings = json.loads(raw)
    filtered = [f for f in findings if severity is None or f["severity"] == severity]
    total = len(filtered)
    pages = max(1, math.ceil(total / size))
    current = min(max(_int(page, 1), 1), pages)
    first = (current - 1) * size
    jid = str(job_id)
    return templates.TemplateResponse(
        request,
        "analysis.html",
        {
            "sess": sess,
            "job_id": jid,
            "data": data,
            "findings": filtered[first : first + size],
            "severity": severity,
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
            "page_links": _page_links(jid, severity, size, current, pages),
            "prev_url": _results_url(jid, severity, size, current - 1) if current > 1 else None,
            "next_url": _results_url(jid, severity, size, current + 1) if current < pages else None,
            "filter_urls": {key: _results_url(jid, key, size, 1) for key in (None, *SEVERITIES)},
        },
    )


@router.get("/api/analyses/{job_id}")
def api_analysis(
    job_id: uuid.UUID,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> dict:
    data = _load_owned(r, job_id, sess)
    data.pop("owner", None)
    return {"id": str(job_id), **data}


@router.get("/api/analyses/{job_id}/findings")
def api_findings(
    job_id: uuid.UUID,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> list[dict]:
    _load_owned(r, job_id, sess)
    raw = r.get(f"analysis:{job_id}:findings")
    if raw is None:
        raise HTTPException(status_code=404, detail="findings not available")
    return json.loads(raw)


@router.post("/analyses/{job_id}/delete")
def delete_analysis(
    request: Request,
    job_id: uuid.UUID,
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    data = _load_owned(r, job_id, sess)
    # An analysis still in the pipeline would be re-created by the services that update it.
    if data.get("status") not in FINISHED_STATUSES:
        return _dashboard(
            request,
            r,
            sess,
            error="You cannot delete a scan that is still running.",
            status_code=409,
        )
    _delete_analysis(r, sess["uid"], str(job_id))
    return RedirectResponse("/", status_code=303)


@router.post("/clear-finished")
def clear_finished(
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    for job_id in r.zrange(f"user:{sess['uid']}:analyses", 0, -1):
        status = r.hget(f"analysis:{job_id}", "status")
        if status is None or status in FINISHED_STATUSES:
            _delete_analysis(r, sess["uid"], job_id)
    return RedirectResponse("/", status_code=303)
