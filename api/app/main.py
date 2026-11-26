"""CodeCheck API: accepts analysis requests and enqueues them for the worker.

The API never clones or analyzes code itself. That happens in the isolated worker.
"""

import json
import os
import re
import uuid
from functools import lru_cache
from urllib.parse import urlparse

import redis
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, field_validator

QUEUE = "analysis:jobs"
STATUS_TTL_SECONDS = 24 * 3600
ALLOWED_HOSTS = {"github.com", "gitlab.com"}
_REPO_PATH = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\.git)?$")

app = FastAPI(title="CodeCheck API", docs_url=None, redoc_url=None)


@lru_cache
def get_redis() -> redis.Redis:
    return redis.Redis(
        host=os.environ.get("REDIS_HOST", "redis"),
        port=6379,
        password=os.environ.get("REDIS_PASSWORD") or None,
        decode_responses=True,
        socket_timeout=5,
    )


class AnalysisRequest(BaseModel):
    repo_url: str

    @field_validator("repo_url")
    @classmethod
    def _validate_repo_url(cls, value: str) -> str:
        # Strict allowlist: the worker will clone this URL, so reject anything
        # that could point to internal hosts (SSRF) or carry credentials.
        if len(value) > 200:
            raise ValueError("repo_url too long")
        parsed = urlparse(value)
        if parsed.scheme != "https":
            raise ValueError("only https URLs are allowed")
        if parsed.hostname not in ALLOWED_HOSTS:
            raise ValueError("host not allowed")
        if parsed.username or parsed.password or parsed.port:
            raise ValueError("credentials and ports are not allowed")
        if parsed.query or parsed.fragment or not _REPO_PATH.match(parsed.path):
            raise ValueError("expected https://<host>/<owner>/<repo>")
        return value


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyses", status_code=202)
def create_analysis(req: AnalysisRequest, r: redis.Redis = Depends(get_redis)) -> dict[str, str]:
    job_id = str(uuid.uuid4())
    r.hset(f"analysis:{job_id}", mapping={"status": "queued", "repo_url": req.repo_url})
    r.expire(f"analysis:{job_id}", STATUS_TTL_SECONDS)
    r.rpush(QUEUE, json.dumps({"id": job_id, "repo_url": req.repo_url}))
    return {"id": job_id, "status": "queued"}


@app.get("/analyses/{job_id}")
def get_analysis(job_id: uuid.UUID, r: redis.Redis = Depends(get_redis)) -> dict:
    data = r.hgetall(f"analysis:{job_id}")
    if not data:
        raise HTTPException(status_code=404, detail="not found")
    return {"id": str(job_id), **data}


@app.get("/analyses/{job_id}/findings")
def get_findings(job_id: uuid.UUID, r: redis.Redis = Depends(get_redis)) -> list[dict]:
    raw = r.get(f"analysis:{job_id}:findings")
    if raw is None:
        raise HTTPException(status_code=404, detail="findings not available")
    return json.loads(raw)
