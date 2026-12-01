"""Between fetcher and worker: a commit already scanned with the same settings is not scanned again.

The fetcher puts every checked-out job in analysis:fetched. This thread takes each one and
either passes it on to the worker (analysis:scan) or, when the same project has a completed scan
of the same commit with the same tools, exclusions and scanner version, gives the new scan that
scan's results: findings and counts are written to Redis exactly as the worker would write them,
with `reused_from` naming the earlier scan, and the normal history sync stores them.

Only the API can decide this, because only the API reads the scan history; the fetcher keeps its
write-only Redis permissions. Not reused, so always scanned:
- scans asked with "scan again anyway" (`force`);
- code sent by CI (`source`): the commit it reports is a claim and the archive may hold changes;
- scans without a commit or a release version (`scanner_version` "dev": local builds change
  without changing the version), and earlier scans with warnings (partial results).

A job is moved into analysis:api:dispatching while it is decided and removed afterwards; at
startup, and again after any failure of the dispatcher (Redis refusing the hand-over, say),
whatever is left there goes back to analysis:fetched, so no job stays stuck. A job whose scan is
no longer waiting for dispatch (status other than "fetched": it was already decided before a
restart, or has expired) is dropped, not scanned a second time.
If deciding fails the job is scanned: a missed reuse only costs time.
"""

import json
import logging
import re
import threading
import uuid
from collections.abc import Callable
from contextlib import closing
from typing import Any

import redis

from app import db, events, history

log = logging.getLogger("codecheck.dispatch")

FETCHED_QUEUE = "analysis:fetched"
DISPATCHING = "analysis:api:dispatching"
SCAN_QUEUE = "analysis:scan"
CLEANUP_QUEUE = "analysis:cleanup"
TAKE_TIMEOUT_SECONDS = 2  # below the Redis client's socket_timeout (5 s)
FINDINGS_TTL_SECONDS = 24 * 3600  # as the worker's
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# What the worker writes when a scan completes (worker_app.main._finish); copied on reuse.
RESULT_FIELDS = (
    "files_total", "files_supported", "languages", "warnings", "tools_run", "tools_skipped",
)  # fmt: skip
CANDIDATES = 20  # most recent completed scans of the same commit that are looked at


def _tools(value: str | None) -> frozenset[str]:
    return frozenset(t for t in (value or "").split(",") if t)


def same_settings(live: dict[str, str], earlier: dict[str, Any]) -> bool:
    """Would the scan in `live` give the same results as the completed scan `earlier`?"""
    return (
        _tools(live.get("tools")) == _tools(str(earlier.get("tools", "")))
        and live.get("exclude", "") == str(earlier.get("exclude", ""))
        and live.get("scanner_version") == str(earlier.get("scanner_version", ""))
        and live.get("private", "") == str(earlier.get("private", ""))
        and not str(earlier.get("warnings", ""))
        and not earlier.get("source")  # code from CI: not necessarily that commit
    )


def reusable(live: dict[str, str]) -> bool:
    """Whether a scan may take the results of an earlier one at all."""
    version = live.get("scanner_version", "")
    return (
        live.get("force") != "1"
        and not live.get("source")
        and bool(COMMIT.fullmatch(live.get("commit", "")))
        and bool(version)
        and version != "dev"
    )


def find_earlier(job_id: str, live: dict[str, str]) -> tuple[str, dict[str, Any]] | None:
    """The most recent completed scan this one can take its results from: (id, meta)."""
    if not reusable(live):
        return None
    with closing(db.connect()) as conn:
        row = conn.execute("SELECT project FROM scans WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            return None
        rows = conn.execute(
            "SELECT id, meta FROM scans WHERE project = ? AND status = 'completed' AND id != ?"
            " AND json_extract(meta, '$.commit') = ? ORDER BY finished DESC LIMIT ?",
            (row["project"], job_id, live["commit"], CANDIDATES),
        ).fetchall()
    for candidate in rows:
        meta = json.loads(candidate["meta"] or "{}")
        if same_settings(live, meta):
            return candidate["id"], meta
    return None


def _stored_findings(scan_id: str) -> list[dict[str, Any]]:
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT data FROM findings WHERE scan_id = ? ORDER BY seq", (scan_id,)
        ).fetchall()
    return [json.loads(row["data"]) for row in rows]


def _reuse(r: redis.Redis, job_id: str, earlier_id: str, earlier: dict[str, Any]) -> None:
    key = history.job_key(job_id)
    findings = _stored_findings(earlier_id)
    # Findings first: the history sync copies them as soon as it sees "completed".
    r.set(history.findings_key(job_id), json.dumps(findings), ex=FINDINGS_TTL_SECONDS)
    result = {k: str(earlier[k]) for k in RESULT_FIELDS if k in earlier}
    counts = {k: str(v) for k, v in earlier.items() if k.startswith("findings_")}
    r.hset(
        key,
        mapping={
            **result,
            **counts,
            "status": "completed",
            "stage": "",
            "reused_from": earlier_id,
        },
    )
    # The checkout is not needed: the fetcher deletes it.
    r.rpush(CLEANUP_QUEUE, json.dumps({"id": job_id}))
    events.record("info", "scan.reused", f"{job_id} took the results of {earlier_id}")
    log.info("scan %s: same commit and settings as %s, results reused", job_id, earlier_id)


def route(r: redis.Redis, payload: str) -> str:
    """Decide one fetched job. Returns "scan", "reused", "skipped" (no longer waiting for
    dispatch) or "dropped" (malformed). Raises if the job could not be handed over."""
    try:
        job_id = str(uuid.UUID(json.loads(payload)["id"]))
    except (ValueError, TypeError, KeyError):
        log.warning("dropped a malformed fetched job")
        return "dropped"
    try:
        live = r.hgetall(history.job_key(job_id))
        if live.get("status") != "fetched":
            # Decided before a restart (reused, finished) or gone: a second decision would scan
            # code whose checkout is already deleted and overwrite the finished result.
            log.info("scan %s: not waiting for dispatch, skipped", job_id)
            r.rpush(CLEANUP_QUEUE, json.dumps({"id": job_id}))
            return "skipped"
        earlier = find_earlier(job_id, live)
        if earlier is not None:
            _reuse(r, job_id, *earlier)
            return "reused"
    except Exception:  # noqa: BLE001 - scanning again is always a correct answer
        log.exception("scan %s: could not check for an earlier scan, scanning it", job_id)
    r.rpush(SCAN_QUEUE, payload)
    return "scan"


def recover(r: redis.Redis) -> None:
    """Put back the jobs left mid-decision by a previous run of the API."""
    while r.lmove(DISPATCHING, FETCHED_QUEUE, "RIGHT", "LEFT") is not None:
        pass


def dispatch_one(r: redis.Redis, timeout: float = TAKE_TIMEOUT_SECONDS) -> str | None:
    payload = r.blmove(FETCHED_QUEUE, DISPATCHING, timeout, "LEFT", "RIGHT")
    if payload is None:
        return None
    outcome = route(r, payload)
    r.lrem(DISPATCHING, 1, payload)
    return outcome


def tick(get_redis: Callable[[], redis.Redis], state: dict[str, bool]) -> bool:
    """One round of the dispatcher: False if it failed (the caller waits before the next).

    After a failure the next round first puts back what the failed one left in
    analysis:api:dispatching. There is a single dispatcher, so nothing there is in use.
    """
    try:
        r = get_redis()
        if not state["recovered"]:
            recover(r)
            state["recovered"] = True
        dispatch_one(r)
        return True
    except Exception as exc:  # noqa: BLE001 - Redis down: wait and retry
        log.warning("dispatcher failed: %s", type(exc).__name__)
        state["recovered"] = False
        return False


def start_dispatcher(get_redis: Callable[[], redis.Redis]) -> threading.Event:
    """Run tick() in a daemon thread until the returned event is set."""
    stop = threading.Event()

    def loop() -> None:
        state = {"recovered": False}
        while not stop.is_set():
            if not tick(get_redis, state):
                stop.wait(5)

    threading.Thread(target=loop, name="dispatcher", daemon=True).start()
    return stop
