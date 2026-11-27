"""Server-rendered web UI and authenticated JSON endpoints."""

import hmac
import json
import math
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from app import db
from app.redis_client import get_redis
from app.schemas import AnalysisRequest
from app.security import dummy_hash, sha256_hex, verify_password
from app.sessions import create_session, destroy_session, load_session
from app.settings import SESSION_TTL_SECONDS, cookie_name, cookie_secure

QUEUE = "analysis:jobs"
SCAN_QUEUE = "analysis:scan"
RESULT_TTL_SECONDS = 24 * 3600
ACTIVE_STATUSES = {"queued", "fetching", "fetched", "running"}
FINISHED_STATUSES = {"completed", "failed"}
SEVERITIES = ("high", "medium", "low")
PAGE_SIZES = (10, 25, 50, 100)
DEFAULT_PAGE_SIZE = 25
MAX_LISTED = 50
LOGIN_IP_LIMIT = 20  # failed logins per client address in the window
LOGIN_EMAIL_LIMIT = 5  # failed logins per account in the window
LOGIN_WINDOW_SECONDS = 900
# Capacity limits (SEC-010): one worker processes jobs in sequence, so a few accepted jobs
# per owner and a short global queue keep one user from starving the others.
MAX_ACTIVE_PER_USER = 2  # analyses queued or running at the same time
MAX_QUEUED_TOTAL = 20  # jobs waiting for the fetcher or the worker, all users together
# A job still "active" after this long is stuck (a service died mid-job), not working.
ACTIVE_MAX_AGE_SECONDS = 3600

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter()


class NotAuthenticatedError(Exception):
    pass


def current_session(request: Request, r: redis.Redis = Depends(get_redis)) -> dict[str, str]:
    token = request.cookies.get(cookie_name())
    sess = load_session(r, token) if token else None
    if sess is None:
        raise NotAuthenticatedError
    sess["token"] = token
    return sess


def _check_csrf(sess: dict[str, str], token: str) -> None:
    if not hmac.compare_digest(sess["csrf"], token):
        raise HTTPException(status_code=403, detail="invalid CSRF token")


def _hit(r: redis.Redis, key: str, window_seconds: int, delta: int = 1) -> int:
    """Count one event. INCR and EXPIRE run in one transaction and the expiry is set only on
    the first hit, so a counter can never be left without a TTL (a permanent lockout)."""
    pipe = r.pipeline()
    pipe.incrby(key, delta)
    pipe.expire(key, window_seconds, nx=True)
    return int(pipe.execute()[0])


def _allow(r: redis.Redis, key: str, limit: int, window_seconds: int) -> bool:
    return _hit(r, key, window_seconds) <= limit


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


def _dashboard(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    *,
    error: str | None = None,
    status_code: int = 200,
    retry_after: int | None = None,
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
        {"sess": sess, "items": items, "error": error},
        status_code=status_code,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


@router.get("/login")
def login_form(request: Request) -> Response:
    return templates.TemplateResponse(request, "login.html", {"error": None})


@router.post("/login")
def login(
    request: Request,
    email: str = Form(max_length=254),
    password: str = Form(max_length=1024),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    email = email.strip().lower()
    ip = request.client.host if request.client else "unknown"
    ip_key = f"rl:login:ip:{ip}"
    email_key = f"rl:login:email:{sha256_hex(email)}"
    if not (
        _allow(r, ip_key, LOGIN_IP_LIMIT, LOGIN_WINDOW_SECONDS)
        and _allow(r, email_key, LOGIN_EMAIL_LIMIT, LOGIN_WINDOW_SECONDS)
    ):
        return templates.TemplateResponse(
            request, "login.html", {"error": "Troppi tentativi. Riprova tra qualche minuto."}, 429
        )
    user = db.get_user_by_email(email)
    # Always run one scrypt verification so timing does not reveal valid emails.
    valid = verify_password(password, user["password_hash"] if user else dummy_hash())
    if user is None or not valid:
        return templates.TemplateResponse(
            request, "login.html", {"error": "Credenziali non valide."}, 401
        )
    # Only failed attempts use up the budget: give back this one so that many legitimate users
    # behind the same address do not lock each other out.
    _hit(r, ip_key, LOGIN_WINDOW_SECONDS, delta=-1)
    r.delete(email_key)
    token = create_session(r, user["id"], user["email"])
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(
        cookie_name(),
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=cookie_secure(),
        samesite="lax",
        path="/",
    )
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
    response.delete_cookie(cookie_name(), path="/")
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
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    try:
        req = AnalysisRequest(repo_url=repo_url)
    except ValidationError as exc:
        message = str(exc.errors()[0]["msg"]).removeprefix("Value error, ")
        return _dashboard(request, r, sess, error=message, status_code=422)
    # Capacity checks come before the hourly budget so a refused request does not use it up.
    # They are checked, then acted on, without a lock: under a burst the limits can be
    # exceeded by a few jobs, which is harmless for a limit meant to bound the queue.
    if _active_jobs(r, sess["uid"]) >= MAX_ACTIVE_PER_USER:
        return _dashboard(
            request,
            r,
            sess,
            error=f"Hai già {MAX_ACTIVE_PER_USER} analisi in corso: attendi che finiscano.",
            status_code=429,
            retry_after=60,
        )
    if r.llen(QUEUE) + r.llen(SCAN_QUEUE) >= MAX_QUEUED_TOTAL:
        return _dashboard(
            request,
            r,
            sess,
            error="Il servizio è occupato: riprova tra qualche minuto.",
            status_code=503,
            retry_after=120,
        )
    if not _allow(r, f"rl:submit:{sess['uid']}", 10, 3600):
        return _dashboard(
            request, r, sess, error="Limite di 10 analisi all'ora raggiunto.", status_code=429
        )
    job_id = str(uuid.uuid4())
    key = f"analysis:{job_id}"
    r.hset(
        key,
        mapping={
            "status": "queued",
            "repo_url": req.repo_url,
            "owner": sess["uid"],
            "created": str(int(time.time())),
        },
    )
    r.expire(key, RESULT_TTL_SECONDS)
    list_key = f"user:{sess['uid']}:analyses"
    r.zadd(list_key, {job_id: time.time()})
    r.zremrangebyrank(list_key, 0, -(MAX_LISTED + 1))
    r.expire(list_key, 7 * 24 * 3600)
    r.rpush(QUEUE, json.dumps({"id": job_id, "repo_url": req.repo_url}))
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
            error="Non puoi eliminare un'analisi ancora in corso.",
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
