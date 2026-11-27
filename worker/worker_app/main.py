"""CodeCheck worker: scans fetched source trees (Semgrep, cppcheck).

Runs with NO internet access, a read-only root filesystem and no capabilities.
The source tree is mounted read-only. The worker never fetches code itself.
"""

import json
import logging
import os
import signal
import sys
import time
import uuid
from pathlib import Path

import redis

from worker_app.progress import Heartbeat
from worker_app.scanner import ScanError, scan, summarize
from worker_app.scratch import ScratchError, reset_in_container

SCAN_QUEUE = "analysis:scan"
CLEANUP_QUEUE = "analysis:cleanup"
WORKSPACES = Path(os.environ.get("WORKSPACES_DIR", "/workspaces"))
RESULT_TTL_SECONDS = 24 * 3600

log = logging.getLogger("worker")
_running = True


def lower_priority() -> int | None:
    """Run (and so let Semgrep and cppcheck run) at a lower CPU priority than the host's services.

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


def process(r: redis.Redis, job: dict) -> None:
    job_id = str(uuid.UUID(job["id"]))  # raises on malformed id
    key = f"analysis:{job_id}"
    src = WORKSPACES / job_id / "src"
    r.hset(key, mapping={"status": "running"})
    try:
        if not src.is_dir():
            raise ScanError("source not found")
        with Heartbeat(r, key, {"stage": "prepare", "stage_started": int(time.time())}) as beat:

            def on_stage(name: str, number: int, total: int, cov: dict[str, str]) -> None:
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
        r.hset(key, mapping={"status": "failed", "error": str(exc)[:200]})
        log.warning("job %s failed: %s", job_id, exc)
    else:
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
    )
    try:
        reset_in_container()  # a restarted container already starts clean; this is cheap insurance
    except ScratchError:
        log.exception("cannot start with a clean scratch directory")
        sys.exit(1)
    log.info("worker started")
    while _running:
        item = r.blpop([SCAN_QUEUE], timeout=5)
        if item is None:
            continue
        try:
            process(r, json.loads(item[1]))
        except Exception:  # noqa: BLE001 - one bad job must not kill the worker
            log.exception("job crashed")
        # Nothing of this job may reach the next one, whatever happened: if the cleanup fails the
        # worker stops (the container restarts with an empty tmpfs) instead of scanning on.
        try:
            reset_in_container()
        except ScratchError:
            log.exception("cleanup after the job failed, stopping")
            sys.exit(1)


if __name__ == "__main__":
    main()
