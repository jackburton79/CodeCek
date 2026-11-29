"""The endpoint CI pipelines send archives to: POST /api/projects/<id>/uploads.

Authentication is the project's upload token in `Authorization: Bearer`, and nothing else:
this route never looks at the session cookie, so it cannot be used through a browser and needs
no CSRF token (the Origin check in main.py lets exactly this path through for that reason).

Order of the checks: token, headers, rate and capacity limits (all before the body is read, so
a refused request costs nothing), then the body is streamed to a temporary file with a hard
size limit and renamed into place only once complete, and only then is the job queued.
"""

import asyncio
import json
import os
import re
import time
import uuid

import redis
from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app import catalog, events, exclusions, history, membership, store, uploads
from app.ratelimit import allow
from app.redis_client import get_redis
from app.settings import public_url
from app.web import (
    MAX_ACTIVE_PER_USER,
    MAX_QUEUED_TOTAL,
    QUEUE,
    RESULT_TTL_SECONDS,
    SCAN_QUEUE,
    _active_jobs,
)

router = APIRouter()
PID = re.compile(r"[0-9a-f]{16}")
UPLOAD_PATH = re.compile(r"/api/projects/[0-9a-f]{16}/uploads")  # used by main.py
_GZIP = b"\x1f\x8b"


def _error(status: int, detail: str, retry_after: int | None = None) -> JSONResponse:
    headers = {"Retry-After": str(retry_after)} if retry_after else None
    return JSONResponse({"detail": detail}, status_code=status, headers=headers)


def _check(r: redis.Redis, pid: str, authorization: str, commit: str, branch: str) -> tuple:
    """Everything that can be decided before reading the body: (token, None) or (None, error)."""
    token = uploads.authenticate(authorization, pid) if PID.fullmatch(pid) else None
    if token is None:
        return None, _error(401, "invalid or revoked upload token for this project")
    if commit and not uploads.COMMIT.fullmatch(commit):
        return None, _error(400, "X-Commit must be a full commit SHA (40 or 64 hex characters)")
    if branch and (not uploads.BRANCH.fullmatch(branch) or ".." in branch):
        return None, _error(400, "X-Branch is not a valid branch name")
    owner = uploads.owner_key(token)
    if _active_jobs(r, owner) >= MAX_ACTIVE_PER_USER:
        return None, _error(
            429, "you already have scans running (from the web or from CI tokens): please wait", 60
        )
    if r.llen(QUEUE) + r.llen(SCAN_QUEUE) >= MAX_QUEUED_TOTAL or not uploads.has_room():
        return None, _error(503, "the service is busy, try again in a few minutes", 120)
    if not allow(r, f"rl:upload:{token.id}", uploads.UPLOADS_PER_HOUR, 3600):
        return None, _error(429, f"limit of {uploads.UPLOADS_PER_HOUR} uploads per hour", 600)
    if not allow(r, f"rl:upload-user:{owner}", uploads.UPLOADS_PER_USER_PER_HOUR, 3600):
        limit = uploads.UPLOADS_PER_USER_PER_HOUR
        return None, _error(429, f"limit of {limit} uploads per hour for all your tokens", 600)
    return token, None


def _queue(r: redis.Redis, token: uploads.Token, job_id: str, commit: str, branch: str) -> None:
    project = membership.get_by_id(token.project)
    # Revoked, or the project deleted, while the archive was arriving.
    if project is None or not uploads.is_active(token.id):
        raise LookupError("project gone")
    previous = store.project_analyses(r, project.id)
    tools = catalog.from_stored(previous[0].get("tools")) if previous else None
    tools = tools or catalog.default_ids()
    owner = uploads.owner_key(token)
    patterns = exclusions.of_project(project.id)
    data = {
        "status": "queued",
        "repo_url": project.repo_url,
        "tools": ",".join(tools),
        "owner": owner,
        "by": f"CI ({token.name})",
        "source": "ci",
        "created": str(int(time.time())),
        **({"commit": commit} if commit else {}),
        **({"branch": branch} if branch else {}),
        **({"private": "1"} if project.private else {}),
        **({"exclude": "\n".join(patterns)} if patterns else {}),
    }
    key = f"analysis:{job_id}"
    r.hset(key, mapping=data)
    r.expire(key, RESULT_TTL_SECONDS)
    history.record_queued(job_id, owner, project.repo_url, project.id, data)
    r.rpush(
        QUEUE,
        json.dumps({"id": job_id, "repo_url": project.repo_url, "tools": tools,
                    "source": "upload", **({"exclude": patterns} if patterns else {})}),
    )  # fmt: skip


async def _store(request: Request, temp, final) -> int:
    """Stream the body into `temp` and move it to `final` once complete. Returns its size.

    Whatever goes wrong (too big, not gzip, too slow, the sender gone, the task cancelled), the
    temporary file does not stay behind (SEC-023).
    """
    size = 0
    done = False
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as out:
            async with asyncio.timeout(uploads.UPLOAD_SECONDS):
                async for chunk in request.stream():
                    if size == 0 and chunk and not chunk.startswith(_GZIP[: len(chunk)]):
                        raise ValueError("not gzip")
                    size += len(chunk)
                    if size > uploads.MAX_UPLOAD_BYTES:
                        raise OverflowError
                    out.write(chunk)
        if size < len(_GZIP):
            raise ValueError("empty")
        os.replace(temp, final)
        done = True
        return size
    finally:
        if not done:
            temp.unlink(missing_ok=True)


@router.post("/api/projects/{pid}/uploads")
async def upload(pid: str, request: Request, r: redis.Redis = Depends(get_redis)) -> JSONResponse:
    commit = request.headers.get("x-commit", "").strip().lower()
    branch = request.headers.get("x-branch", "").strip()
    token, error = await run_in_threadpool(
        _check, r, pid, request.headers.get("authorization", ""), commit, branch
    )
    if error is not None:
        return error
    job_id = str(uuid.uuid4())
    final = uploads.archive_path(job_id)
    temp = final.with_name(f".tmp-{job_id}")
    try:
        await _store(request, temp, final)
    except OverflowError:
        return _error(413, f"archive larger than {uploads.MAX_UPLOAD_BYTES // 2**20} MiB")
    except ValueError:
        return _error(400, "expected a .tar.gz archive (git archive --format=tar.gz HEAD)")
    except TimeoutError:
        return _error(408, f"the archive did not arrive within {uploads.UPLOAD_SECONDS} seconds")
    try:
        await run_in_threadpool(_queue, r, token, job_id, commit, branch)
    except LookupError:
        final.unlink(missing_ok=True)
        return _error(401, "invalid or revoked upload token for this project")
    actor = f"ci:{token.name}"
    events.record("info", "scan.created", f"upload for project {token.project}", actor=actor)
    url = f"{public_url()}/analyses/{job_id}" if public_url() else f"/analyses/{job_id}"
    return JSONResponse({"id": job_id, "url": url}, status_code=202)
