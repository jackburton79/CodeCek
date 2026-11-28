"""Puts back in the queue the jobs of a fetcher or worker that died mid-job.

Fetcher and worker take each job with BLMOVE into a processing list of their own and keep an
"alive" key that expires 30 seconds after they stop refreshing it (see reliable.py in either
service). When a consumer's alive key is gone, its processing list holds exactly the jobs it was
working on: they go back to the front of their queue. A job that has already been in a consumer
that died MAX_CRASHES times is failed instead, so a repository that crashes the scanner (out of
memory, for example) cannot restart the worker forever.

Jobs that a consumer handed back itself on a normal stop (deploy) never reach this module.
The reaper runs in the API because only the API may read job state; worker and fetcher keep their
write-only Redis permissions.
"""

import json
import logging
import threading
import uuid
from collections.abc import Callable

import redis

log = logging.getLogger("codecheck.requeue")

CONSUMERS = "analysis:consumers"
CLEANUP_QUEUE = "analysis:cleanup"
# service -> (its queue, the status of a job waiting in that queue, what the user is told)
SERVICES = {
    "fetcher": ("analysis:jobs", "queued", "download"),
    "worker": ("analysis:scan", "fetched", "scan"),
}
MAX_CRASHES = 2
REAP_SECONDS = 15


def _uuid(value: str) -> str | None:
    try:
        parsed = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None
    return parsed if parsed == value else None


def reap(r: redis.Redis) -> int:
    """Recover the jobs of every dead consumer. Returns how many jobs were requeued or failed."""
    handled = 0
    for member in r.smembers(CONSUMERS):
        service, _, cid = member.partition(":")
        if service not in SERVICES or _uuid(cid) is None:
            r.srem(CONSUMERS, member)  # not written by our services: ignore it from now on
            continue
        if r.exists(f"analysis:{service}:alive:{cid}"):
            continue
        processing = f"analysis:{service}:processing:{cid}"
        # LPOP, one at a time: if several API processes reap at once, each job is handled once.
        while (payload := r.lpop(processing)) is not None:
            _recover(r, service, payload)
            handled += 1
        r.srem(CONSUMERS, member)
    return handled


def _recover(r: redis.Redis, service: str, payload: str) -> None:
    queue, waiting, what = SERVICES[service]
    try:
        job_id = _uuid(json.loads(payload)["id"])
    except (ValueError, TypeError, KeyError):
        job_id = None
    if job_id is None:
        log.warning("dropped a malformed job left by a dead %s", service)
        return
    key = f"analysis:{job_id}"
    if not r.exists(key):
        return  # expired or deleted: the history sweep reports it as lost
    crashes = r.hincrby(key, "crashes", 1)
    if crashes >= MAX_CRASHES:
        r.hset(
            key,
            mapping={
                "status": "failed",
                "stage": "",
                "error": f"the {what} stopped the {service} {crashes} times"
                " (the repository may be too large); not retried",
            },
        )
        r.rpush(CLEANUP_QUEUE, json.dumps({"id": job_id}))
        log.warning("job %s failed after %d crashes of the %s", job_id, crashes, service)
        return
    # Status first: once the job is in the queue a consumer may start it at once.
    r.hset(key, mapping={"status": waiting, "stage": ""})
    r.lpush(queue, payload)  # the front: it has already waited its turn
    log.warning("job %s put back in the queue after a crash of the %s", job_id, service)


def start_reaper(get_redis: Callable[[], redis.Redis]) -> threading.Event:
    """Run reap() in a daemon thread until the returned event is set."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(REAP_SECONDS):
            try:
                reap(get_redis())
            except Exception as exc:  # noqa: BLE001 - keep going, the next run retries
                log.warning("queue reaper failed: %s", type(exc).__name__)

    threading.Thread(target=loop, name="queue-reaper", daemon=True).start()
    return stop
