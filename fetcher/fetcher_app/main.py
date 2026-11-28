"""CodeCheck fetcher: clones repositories into the shared workspace volume.

The only service with internet access. Also owns deletion of workspaces.
It never executes code from the repositories.
"""

import json
import logging
import os
import re
import shutil
import signal
import time
import uuid
from pathlib import Path

import redis

from fetcher_app.archive import extract
from fetcher_app.git_ops import MAX_TOTAL_BYTES, FetchError, clone, sanitize_tree
from fetcher_app.progress import Heartbeat
from fetcher_app.workspaces import has_capacity, sweep_orphans, tree_usage

JOBS_QUEUE = "analysis:jobs"
SCAN_QUEUE = "analysis:scan"
CLEANUP_QUEUE = "analysis:cleanup"
WORKSPACES = Path(os.environ.get("WORKSPACES_DIR", "/workspaces"))
# Archives sent by CI pipelines, written by the API (read-only here; the API deletes them).
UPLOADS = Path(os.environ.get("UPLOADS_DIR", "/uploads"))
# A job directory older than this has outlived any legitimate job (queue wait + clone + scan):
# it belongs to a service that died mid-job. See sweep_orphans().
ORPHAN_MAX_AGE_SECONDS = int(os.environ.get("ORPHAN_MAX_AGE_SECONDS", "7200"))
SWEEP_INTERVAL_SECONDS = 60

log = logging.getLogger("fetcher")
_running = True


def _stop(*_):
    global _running
    _running = False


_TOOL_ID = re.compile(r"[a-z0-9-]{1,30}:[a-z0-9-]{1,30}")
MAX_TOOLS = 50


def _tools(job: dict) -> list[str] | None:
    """The tool selection to hand on to the worker: only well-formed ids, nothing else.

    The fetcher does not know the catalog; the worker checks the ids against it.
    """
    tools = job.get("tools")
    if tools is None:
        return None
    if (
        not isinstance(tools, list)
        or len(tools) > MAX_TOOLS
        or not all(isinstance(t, str) and _TOOL_ID.fullmatch(t) for t in tools)
    ):
        raise FetchError("invalid tool selection")
    return tools


def fetch(r: redis.Redis, job: dict) -> None:
    job_id = str(uuid.UUID(job["id"]))
    key = f"analysis:{job_id}"
    workdir = WORKSPACES / job_id
    r.hset(key, mapping={"status": "fetching"})
    try:
        tools = _tools(job)
        if not has_capacity(WORKSPACES):
            raise FetchError("service busy, try again later")
        workdir.mkdir(mode=0o755)
        src = workdir / "src"

        def downloaded() -> dict[str, object]:
            size, files = tree_usage(src, max_bytes=MAX_TOTAL_BYTES)
            return {"bytes": size, "files": files}

        upload = job.get("source") == "upload"
        stage = "unpack" if upload else "clone"
        with Heartbeat(
            r, key, {"stage": stage, "stage_started": int(time.time())}, detail=downloaded
        ):
            if upload:
                # The name comes from the validated job id, never from the job's content.
                extract(UPLOADS / f"{job_id}.tar.gz", src)
                sanitize_tree(src)
                checkout: dict[str, str] = {}  # commit and branch were reported by the CI
            else:
                token = job.get("token")
                if token is not None and not isinstance(token, str):
                    raise FetchError("invalid credentials for this repository")
                checkout = clone(str(job["repo_url"]), src, token)
    except (FetchError, OSError) as exc:
        shutil.rmtree(workdir, ignore_errors=True)
        r.hset(key, mapping={"status": "failed", "error": str(exc)[:200]})
        log.warning("job %s fetch failed: %s", job_id, exc)
        return
    # Commit and branch let the history tell which version of the code each scan saw.
    r.hset(key, mapping={"status": "fetched", **checkout})
    r.rpush(SCAN_QUEUE, json.dumps({"id": job_id, **({"tools": tools} if tools else {})}))


def cleanup(job: dict) -> None:
    job_id = str(uuid.UUID(job["id"]))  # never build a path from unvalidated input
    shutil.rmtree(WORKSPACES / job_id, ignore_errors=True)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    os.umask(0o022)
    r = redis.Redis(
        host=os.environ.get("REDIS_HOST", "redis"),
        port=6379,
        username=os.environ.get("REDIS_USERNAME") or None,
        password=os.environ.get("REDIS_PASSWORD") or None,
        decode_responses=True,
        socket_timeout=10,
    )
    log.info("fetcher started")
    next_sweep = 0.0  # sweep at startup too: a restart is when orphans are most likely
    while _running:
        if time.monotonic() >= next_sweep:
            next_sweep = time.monotonic() + SWEEP_INTERVAL_SECONDS
            try:
                removed = sweep_orphans(WORKSPACES, ORPHAN_MAX_AGE_SECONDS)
            except OSError:
                log.exception("workspace sweep failed")
            else:
                if removed:
                    log.warning("removed %d orphaned workspace(s)", removed)
        item = r.blpop([CLEANUP_QUEUE, JOBS_QUEUE], timeout=5)
        if item is None:
            continue
        queue, payload = item
        try:
            job = json.loads(payload)
            if queue == CLEANUP_QUEUE:
                cleanup(job)
            else:
                fetch(r, job)
        except Exception:  # noqa: BLE001 - one bad job must not kill the fetcher
            log.exception("job crashed")


if __name__ == "__main__":
    main()
