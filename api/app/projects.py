"""Project view: all the scans of one repository, and what changed between the last two."""

import re
from datetime import UTC, datetime

import redis
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from app import store
from app.redis_client import get_redis
from app.web import current_session, templates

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


@router.get("/projects/{pid}")
def project_detail(
    request: Request,
    pid: str,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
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
        diff = store.compare(
            store.load_findings(r, older["id"]), store.load_findings(r, newer["id"])
        )
        diff.update(newer=newer, older=older, limit=LIST_LIMIT)
    return templates.TemplateResponse(
        request,
        "project.html",
        {"sess": sess, "project": summary, "analyses": analyses, "diff": diff},
    )
