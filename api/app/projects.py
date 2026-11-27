"""Project view: all the scans of one repository, and what changed between the last two."""

import re
from datetime import UTC, datetime

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app import catalog, store
from app.redis_client import get_redis
from app.web import (
    ACTIVE_STATUSES,
    _check_csrf,
    current_session,
    submit_analysis,
    templates,
)

router = APIRouter()
LIST_LIMIT = 50  # findings listed per section of the comparison
PID = re.compile(r"[0-9a-f]{16}")


def _utc(value: str | None) -> str:
    try:
        return datetime.fromtimestamp(float(value or 0), UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, OSError):
        return ""


templates.env.filters["utc"] = _utc
templates.env.globals["project_id"] = store.project_id


@router.get("/projects")
def project_list(
    request: Request,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return templates.TemplateResponse(
        request,
        "projects.html",
        {"sess": sess, "projects": store.list_projects(r, sess["uid"])},
    )


def _project_page(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    pid: str,
    *,
    error: str | None = None,
    status_code: int = 200,
    retry_after: int | None = None,
) -> Response:
    # Same 404 for "no such project" and "someone else's": only the user's own scans are looked at.
    analyses = store.project_analyses(r, sess["uid"], pid) if PID.fullmatch(pid) else []
    if not analyses:
        raise HTTPException(status_code=404, detail="not found")
    summary = store.summarize(analyses)
    finished = [a for a in analyses if a.get("status") == "completed"]
    diff = None
    if len(finished) > 1:
        newer, older = finished[0], finished[1]
        before, after = store.load_findings(r, older["id"]), store.load_findings(r, newer["id"])
        # Scans that used different tools can only be compared on the tools they share,
        # otherwise a tool that was switched off would show up as "resolved" findings.
        common = store.common_tools(older, newer)
        if common is not None:
            before, after = store.restrict(before, common), store.restrict(after, common)
        diff = store.compare(before, after)
        diff.update(
            newer=newer,
            older=older,
            limit=LIST_LIMIT,
            not_compared=sorted(store.tools_of(older) ^ store.tools_of(newer))
            if common is not None
            else [],
        )
    response = templates.TemplateResponse(
        request,
        "project.html",
        {
            "sess": sess,
            "project": summary,
            "analyses": analyses,
            "diff": diff,
            "error": error,
            "running": analyses[0].get("status") in ACTIVE_STATUSES,
        },
        status_code=status_code,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


@router.get("/projects/{pid}")
def project_detail(
    request: Request,
    pid: str,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return _project_page(request, r, sess, pid)


@router.post("/projects/{pid}/rescan")
def rescan(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """Scan the project's repository again. The URL comes from the user's own earlier scan,
    never from the request, so this cannot be used to point the fetcher somewhere else."""
    _check_csrf(sess, csrf_token)
    analyses = store.project_analyses(r, sess["uid"], pid) if PID.fullmatch(pid) else []
    if not analyses:
        raise HTTPException(status_code=404, detail="not found")
    job_id, refusal = submit_analysis(
        r,
        sess["uid"],
        analyses[0]["repo_url"],
        sess["login"],
        catalog.from_stored(analyses[0].get("tools")),
    )
    if refusal:
        return _project_page(
            request,
            r,
            sess,
            pid,
            error=refusal.message,
            status_code=refusal.status_code,
            retry_after=refusal.retry_after,
        )
    return RedirectResponse(f"/analyses/{job_id}", status_code=303)
