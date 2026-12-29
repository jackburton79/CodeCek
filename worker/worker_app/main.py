"""CodeCek worker: scans fetched source trees (Opengrep, cppcheck).

Runs with NO internet access, a read-only root filesystem and no capabilities.
The source tree is mounted read-only. The worker never fetches code itself.
"""

import contextlib
import json
import logging
import os
import signal
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path

import redis
from redis.backoff import NoBackoff
from redis.retry import Retry

from worker_app.progress import Heartbeat
from worker_app.reliable import Consumer, HandedBack
from worker_app.scanner import ScanError, ScanResult, scan, summarize
from worker_app.scratch import ScratchError, reset_in_container

SCAN_QUEUE = "analysis:scan"
CLEANUP_QUEUE = "analysis:cleanup"
WORKSPACES = Path(os.environ.get("WORKSPACES_DIR", "/workspaces"))
RESULT_TTL_SECONDS = 24 * 3600
# How long a scan may go on after SIGTERM before it is handed back to the queue. Keep it below
# stop_grace_period in docker-compose.yml, or Docker kills the worker first (the job is then
# recovered by the API's reaper, only later).
STOP_GRACE_SECONDS = float(os.environ.get("STOP_GRACE_SECONDS", "50"))

log = logging.getLogger("worker")
_running = True
_consumer: Consumer | None = None


def lower_priority() -> int | None:
    """Run (and so let Opengrep and cppcheck run) at a lower CPU priority than the host's services.

    Children inherit the niceness. Lowering priority needs no capability. Returns the new
    niceness, or None when it could not be changed. WORKER_NICE=0 disables it.
    """
    try:
        wanted = max(0, min(19, int(os.environ.get("WORKER_NICE", "10"))))
    except ValueError:
        wanted = 10
    if wanted == 0:
        return None
    try:
        return os.nice(wanted)
    except OSError as exc:  # pragma: no cover - platform dependent
        log.warning("could not lower priority: %s", exc)
        return None


def _stop(*_):
    global _running
    _running = False
    if _consumer is not None:
        _consumer.shutdown(STOP_GRACE_SECONDS)


def _handback(r: redis.Redis) -> Callable[[str], None]:
    def back(payload: str) -> None:
        job_id = str(uuid.UUID(json.loads(payload)["id"]))
        r.hset(f"analysis:{job_id}", mapping={"status": "fetched", "stage": ""})

    return back


def process(
    r: redis.Redis,
    job: dict,
    finishing: Callable[[], contextlib.AbstractContextManager[None]] = contextlib.nullcontext,
) -> None:
    job_id = str(uuid.UUID(job["id"]))  # raises on malformed id
    key = f"analysis:{job_id}"
    src = WORKSPACES / job_id / "src"
    # A fresh heartbeat at once: the one left by the fetcher is as old as the wait in the queue.
    r.hset(key, mapping={"status": "running", "heartbeat": str(int(time.time()))})
    log.info("job %s started", job_id)
    result: ScanResult | None = None
    error = ""
    try:
        if not src.is_dir():
            raise ScanError("source not found")
        with Heartbeat(r, key, {"stage": "prepare", "stage_started": int(time.time())}) as beat:

            def on_stage(name: str, number: int, total: int, cov: dict[str, str]) -> None:
                # Only the tool name and counts are logged: nothing read from the repository.
                log.info(
                    "job %s: %s started (step %d of %d, %s of %s files covered)",
                    job_id,
                    name,
                    number,
                    total,
                    cov["files_supported"],
                    cov["files_total"],
                )
                beat.update(
                    stage=name,
                    stage_index=number,
                    stage_total=total,
                    stage_started=int(time.time()),
                    files_supported=cov["files_supported"],
                    files_total=cov["files_total"],
                )

            result = scan(src, on_stage, job.get("tools"))
    except ScanError as exc:
        error = str(exc)
    except Exception:  # noqa: BLE001 - a bug in one scan must still end the job
        log.exception("job %s crashed", job_id)
        error = "internal error of the scanner"
    # The final state is written only if the job was not handed back meanwhile (shutdown).
    with finishing():
        _finish(r, job_id, result, error)


def _finish(r: redis.Redis, job_id: str, result: ScanResult | None, error: str) -> None:
    key = f"analysis:{job_id}"
    try:
        if result is None:
            r.hset(key, mapping={"status": "failed", "error": error[:200]})
            log.warning("job %s failed: %s", job_id, error)
            return
        counts = summarize(result.findings)
        r.set(f"{key}:findings", json.dumps(result.findings), ex=RESULT_TTL_SECONDS)
        r.hset(
            key,
            mapping={
                "status": "completed",
                **result.coverage,
                "warnings": "; ".join(result.warnings)[:300],
                "tools_run": ",".join(result.tools_run),
                "tools_skipped": ",".join(f"{k}={v}" for k, v in result.tools_skipped.items()),
                "findings_total": len(result.findings),
                **{f"findings_{k}": v for k, v in counts.items()},
            },
        )
        log.info("job %s completed: %s warnings=%s", job_id, counts, result.warnings)
    finally:
        # The fetcher owns the workspace volume: ask it to delete the tree.
        r.rpush(CLEANUP_QUEUE, json.dumps({"id": job_id}))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    niceness = lower_priority()
    if niceness is not None:
        log.info("running with niceness %s", niceness)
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
    try:
        reset_in_container()  # a restarted container already starts clean; this is cheap insurance
    except ScratchError:
        log.exception("cannot start with a clean scratch directory")
        sys.exit(1)
    global _consumer
    consumer = Consumer(r, "worker", SCAN_QUEUE, on_handback=_handback(r))
    consumer.start()
    _consumer = consumer
    log.info("worker started")
    while _running:
        payload = consumer.take(timeout=5)
        if payload is None:
            continue
        if not _running:  # taken just as the stop arrived: let another worker have it
            consumer.give_back()
            break
        try:
            process(r, json.loads(payload), consumer.finishing)
        except HandedBack:
            pass  # unreachable in practice: the process exits right after handing back
        except redis.RedisError:
            # The job's state is unknown: leave it in the processing list and stop. The container
            # restarts and the API's reaper puts the job back once this consumer is gone.
            log.exception("lost the connection to Redis during a job, stopping")
            sys.exit(1)
        except Exception:  # noqa: BLE001 - one bad job must not kill the worker
            log.exception("job crashed")
        consumer.done()  # a malformed job is dropped from the processing list too
        # Nothing of this job may reach the next one, whatever happened: if the cleanup fails the
        # worker stops (the container restarts with an empty tmpfs) instead of scanning on.
        try:
            reset_in_container()
        except ScratchError:
            log.exception("cleanup after the job failed, stopping")
            sys.exit(1)
    consumer.close()
    log.info("worker stopped")


if __name__ == "__main__":
    main()
