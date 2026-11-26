"""CodeCheck worker: consumes analysis jobs from the queue.

Runs in a container with NO internet access, read-only filesystem and no
capabilities. Analyzers (Semgrep, Bandit, ...) will be executed here, on code
that must be treated as untrusted.
"""

import json
import logging
import os
import signal
import uuid

import redis

QUEUE = "analysis:jobs"
log = logging.getLogger("worker")
_running = True


def _stop(*_):
    global _running
    _running = False


def process(r: redis.Redis, job: dict) -> None:
    job_id = str(uuid.UUID(job["id"]))  # raises on malformed id
    key = f"analysis:{job_id}"
    r.hset(key, mapping={"status": "running"})
    # TODO: fetch the source via a dedicated, restricted step, then run analyzers.
    r.hset(key, mapping={"status": "failed", "error": "analyzers not implemented yet"})
    log.info("job %s processed (placeholder)", job_id)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    r = redis.Redis(
        host=os.environ.get("REDIS_HOST", "redis"),
        port=6379,
        password=os.environ.get("REDIS_PASSWORD") or None,
        decode_responses=True,
        socket_timeout=10,
    )
    log.info("worker started")
    while _running:
        item = r.blpop(QUEUE, timeout=5)
        if item is None:
            continue
        try:
            process(r, json.loads(item[1]))
        except Exception:  # noqa: BLE001 - one bad job must not kill the worker
            log.exception("job failed")


if __name__ == "__main__":
    main()
