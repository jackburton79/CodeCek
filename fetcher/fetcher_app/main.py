"""CodeCek fetcher: clones repositories into the shared workspace volume.

The only service with internet access. Also owns deletion of workspaces.
It never executes code from the repositories.
"""

import contextlib
import json
import logging
import os
import re
import shutil
import signal
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path

import redis
from redis.backoff import NoBackoff
from redis.retry import Retry


from fetcher_app.archive import extract
from fetcher_app.git_ops import MAX_TOTAL_BYTES, FetchError, clone, sanitize_tree
from fetcher_app.progress import Heartbeat
from fetcher_app.reliable import Consumer, HandedBack
from fetcher_app.workspaces import has_capacity, sweep_orphans, tree_usage

JOBS_QUEUE = "analysis:jobs"
# Checked-out jobs go to the API first, which passes them to the worker unless the commit was
# already scanned with the same settings (api/app/dispatch.py).
FETCHED_QUEUE = "analysis:fetched"
CLEANUP_QUEUE = "analysis:cleanup"
WORKSPACES = Path(os.environ.get("WORKSPACES_DIR", "/workspaces"))
# Archives sent by CI pipelines, written by the API (read-only here; the API deletes them).
UPLOADS = Path(os.environ.get("UPLOADS_DIR", "/uploads"))
# A job directory older than this has outlived any legitimate job (queue wait + clone + scan):
# it belongs to a service that died mid-job. See sweep_orphans().
ORPHAN_MAX_AGE_SECONDS = int(os.environ.get("ORPHAN_MAX_AGE_SECONDS", "7200"))
SWEEP_INTERVAL_SECONDS = 60
# How long a clone may go on after SIGTERM before the job is handed back to the queue. Keep it
# below stop_grace_period in docker-compose.yml (see worker_app.main).
STOP_GRACE_SECONDS = float(os.environ.get("STOP_GRACE_SECONDS", "50"))
# While waiting for a job, how often cleanup requests are looked at.
TAKE_TIMEOUT_SECONDS = 2

log = logging.getLogger("fetcher")
_running = True
_consumer: Consumer | None = None


def _stop(*_):
    global _running
    _running = False
    if _consumer is not None:
        _consumer.shutdown(STOP_GRACE_SECONDS)


def _handback(r: redis.Redis) -> Callable[[str], None]:
    def back(payload: str) -> None:
        job_id = str(uuid.UUID(json.loads(payload)["id"]))
        r.hset(f"analysis:{job_id}", mapping={"status": "queued", "stage": ""})

    return back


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


def fetch(
    r: redis.Redis,
    job: dict,
    finishing: Callable[[], contextlib.AbstractContextManager[None]] = contextlib.nullcontext,
) -> None:
    job_id = str(uuid.UUID(job["id"]))
    key = f"analysis:{job_id}"
    workdir = WORKSPACES / job_id
    r.hset(key, mapping={"status": "fetching"})
    try:
        tools = _tools(job)
        # A job put back in the queue after a crash may have left a partial checkout behind.
        shutil.rmtree(workdir, ignore_errors=True)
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
                excluded = sanitize_tree(src, job.get("exclude"))
                # Commit and branch were reported by the CI.
                checkout: dict[str, str] = {"excluded": str(excluded)} if job.get("exclude") else {}
            else:
                token = job.get("token")
                if token is not None and not isinstance(token, str):
                    raise FetchError("invalid credentials for this repository")
                checkout = clone(str(job["repo_url"]), src, token, job.get("exclude"))
    except (FetchError, OSError) as exc:
        with finishing():
            shutil.rmtree(workdir, ignore_errors=True)
            r.hset(key, mapping={"status": "failed", "error": str(exc)[:200]})
        log.warning("job %s fetch failed: %s", job_id, exc)
        return
    # The final state is written only if the job was not handed back meanwhile (shutdown).
    with finishing():
        # Commit and branch let the history tell which version of the code each scan saw.
        r.hset(key, mapping={"status": "fetched", **checkout})
        r.rpush(FETCHED_QUEUE, json.dumps({"id": job_id, **({"tools": tools} if tools else {})}))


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
        # Never repeat a command by itself:
        # BLMOVE and RPUSH are not safe to run twice.
        # redis-py >= 6 retries by default.
        retry=Retry(NoBackoff(), 0),
    )
    global _consumer
    consumer = Consumer(r, "fetcher", JOBS_QUEUE, on_handback=_handback(r))
    consumer.start()
    _consumer = consumer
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
        # Cleanup requests first. They need no delivery guarantee: a lost one is caught by
        # sweep_orphans.
        request = r.lpop(CLEANUP_QUEUE)
        if request is not None:
            try:
                cleanup(json.loads(request))
            except Exception:  # noqa: BLE001 - one bad request must not kill the fetcher
                log.exception("cleanup crashed")
            continue
        payload = consumer.take(timeout=TAKE_TIMEOUT_SECONDS)
        if payload is None:
            continue
        if not _running:  # taken just as the stop arrived: leave it for the next fetcher
            consumer.give_back()
            break
        try:
            fetch(r, json.loads(payload), consumer.finishing)
        except HandedBack:
            pass  # unreachable in practice: the process exits right after handing back
        except redis.RedisError:
            # The job's state is unknown: leave it in the processing list and stop. The container
            # restarts and the API's reaper puts the job back once this fetcher is gone.
            log.exception("lost the connection to Redis during a job, stopping")
            sys.exit(1)
        except Exception:  # noqa: BLE001 - one bad job must not kill the fetcher
            log.exception("job crashed")
        consumer.done()  # a malformed job is dropped from the processing list too
    consumer.close()
    log.info("fetcher stopped")


if __name__ == "__main__":
    main()
