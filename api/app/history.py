"""Persistent scan history in SQLite.

Redis stays the place where services exchange work: the job queues and the state of a scan
while it runs (status, progress, heartbeat), with a 24 hour expiry. Every scan also has a row
here from the moment it is queued, and once it has finished its result and findings are copied
here, so the history of a project survives Redis expiries and restarts.

Only the API reads and writes this database. Worker and fetcher process untrusted code and keep
their minimal Redis permissions: nothing changes for them. The copy is made by the API itself,
both when a page shows a scan and by a background sweep (see start_sweeper), so a result is kept
even if nobody looks at it within the 24 hours.
"""

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import closing
from typing import Any

import redis

from app import db

log = logging.getLogger("codecheck.history")

ACTIVE = ("queued", "fetching", "fetched", "running")
FINISHED = ("completed", "failed")
MAX_SCANS_PER_PROJECT = 100  # older scans of the same repository are deleted
MAX_FINDINGS_STORED = 5000  # the worker already caps its output; this is a second bound
SWEEP_SECONDS = 15
SWEEP_BATCH = 200
LOST_ERROR = "the scan was lost (a service restarted before it finished)"
# Fields of the Redis hash that are not copied: the owner has its own column.
_NOT_COPIED = {"owner", "heartbeat"}

# The active statuses (ACTIVE) are written out so that no SQL text is assembled at run time.
_SQL_FINISH = (
    "UPDATE scans SET status = ?, finished = ?, meta = ?"
    " WHERE id = ? AND status IN ('queued', 'fetching', 'fetched', 'running')"
)
_SQL_PRUNE = (
    "DELETE FROM scans WHERE id IN (SELECT id FROM scans WHERE project = ?"
    " AND status NOT IN ('queued', 'fetching', 'fetched', 'running')"
    " ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?)"
)
_SQL_OWNER_ACTIVE = (
    "SELECT * FROM scans WHERE owner = ?"
    " AND status IN ('queued', 'fetching', 'fetched', 'running')"
)
_SQL_ALL_ACTIVE = (
    "SELECT * FROM scans WHERE status IN ('queued', 'fetching', 'fetched', 'running')"
    " ORDER BY created LIMIT ?"
)


def job_key(job_id: str) -> str:
    return f"analysis:{job_id}"


def findings_key(job_id: str) -> str:
    return f"analysis:{job_id}:findings"


def legacy_list_key(owner: str) -> str:
    """Per-user index of scans kept in Redis by earlier versions (read once, then deleted)."""
    return f"user:{owner}:analyses"


def init_schema(conn: sqlite3.Connection) -> None:
    """Tables of the scan history. Called by db.init_db on every start (idempotent)."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scans ("
        " id TEXT PRIMARY KEY,"  # job id (UUID)
        " owner TEXT NOT NULL,"  # sessions.user_key(): gh<GitHub id>
        " project TEXT NOT NULL,"  # store.project_id(repo_url)
        " repo_url TEXT NOT NULL,"
        " status TEXT NOT NULL,"
        " created INTEGER NOT NULL,"
        " finished INTEGER,"
        " meta TEXT NOT NULL DEFAULT '{}')"  # the scan's Redis hash at the end (JSON)
    )
    conn.execute("CREATE INDEX IF NOT EXISTS scans_owner ON scans (owner, created)")
    conn.execute("CREATE INDEX IF NOT EXISTS scans_project ON scans (owner, project, created)")
    conn.execute("CREATE INDEX IF NOT EXISTS scans_by_project ON scans (project, created)")
    conn.execute("CREATE INDEX IF NOT EXISTS scans_status ON scans (status)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS findings ("
        " scan_id TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,"
        " seq INTEGER NOT NULL,"  # order in which the worker reported them
        " tool TEXT,"
        " rule TEXT NOT NULL,"
        " severity TEXT NOT NULL,"
        " file TEXT NOT NULL,"
        " line INTEGER NOT NULL,"
        " data TEXT NOT NULL,"  # the whole finding (JSON); never contains source code
        " PRIMARY KEY (scan_id, seq))"
    )


def _row(row: sqlite3.Row) -> dict[str, str]:
    """A stored scan in the same shape as its Redis hash (string values), plus its id."""
    meta = json.loads(row["meta"] or "{}")
    return {
        **{k: str(v) for k, v in meta.items()},
        "id": row["id"],
        "owner": row["owner"],  # who started the scan
        "project": row["project"],
        "repo_url": row["repo_url"],
        "status": row["status"],
        "created": str(row["created"]),
    }


def _created(value: str | None) -> int:
    try:
        return int(float(value or 0))
    except ValueError:
        return 0


def record_queued(
    job_id: str, owner: str, repo_url: str, project: str, data: dict[str, str]
) -> None:
    """The row of a scan that has just been queued."""
    meta = {k: v for k, v in data.items() if k not in _NOT_COPIED}
    with closing(db.connect()) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO scans (id, owner, project, repo_url, status, created, meta)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (job_id, owner, project, repo_url, data.get("status", "queued"),
             _created(data.get("created")), json.dumps(meta)),
        )  # fmt: skip
        conn.commit()


def _findings(r: redis.Redis, job_id: str) -> list[dict[str, Any]]:
    raw = r.get(findings_key(job_id))
    try:
        items = json.loads(raw) if raw else []
    except ValueError:
        log.warning("scan %s: unreadable findings, none stored", job_id)
        return []
    if not isinstance(items, list):
        return []
    return [f for f in items if isinstance(f, dict)][:MAX_FINDINGS_STORED]


def _finish(conn: sqlite3.Connection, job_id: str, live: dict[str, str], findings: list) -> bool:
    """Copy a finished scan. False if another sweep already did (the update is conditional)."""
    meta = {k: v for k, v in live.items() if k not in _NOT_COPIED}
    cur = conn.execute(
        _SQL_FINISH,
        (live["status"], int(time.time()), json.dumps(meta), job_id),
    )
    if cur.rowcount == 0:
        return False
    conn.executemany(
        "INSERT INTO findings (scan_id, seq, tool, rule, severity, file, line, data)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (job_id, seq, f.get("tool"), str(f.get("rule", "")), str(f.get("severity", "")),
             str(f.get("file", "")), int(f.get("line") or 0), json.dumps(f))
            for seq, f in enumerate(findings)
        ],
    )  # fmt: skip
    return True


def _prune(conn: sqlite3.Connection, project: str) -> None:
    """Keep the newest MAX_SCANS_PER_PROJECT finished scans of a project."""
    conn.execute(_SQL_PRUNE, (project, MAX_SCANS_PER_PROJECT))


def sync(r: redis.Redis, rows: Iterable[sqlite3.Row]) -> dict[str, dict[str, str]]:
    """Bring active scans up to date with Redis. Returns the current view of each scan.

    A scan that finished is copied here (result and findings); one whose Redis state has
    disappeared while it was still active (Redis restarted, or 24 hours passed) is marked
    failed; one still running is shown with its live Redis state, which is not stored.
    """
    out: dict[str, dict[str, str]] = {}
    with closing(db.connect()) as conn:
        for row in rows:
            job_id = row["id"]
            stored = _row(row)
            if row["status"] not in ACTIVE:
                out[job_id] = stored
                continue
            live = r.hgetall(job_key(job_id))
            if not live:
                live = {**stored, "status": "failed", "error": LOST_ERROR}
                live.pop("id", None)
            status = live.get("status", "")
            if status in FINISHED:
                findings = _findings(r, job_id) if status == "completed" else []
                if _finish(conn, job_id, live, findings):
                    _prune(conn, row["project"])
                conn.commit()
                fresh = conn.execute("SELECT * FROM scans WHERE id = ?", (job_id,)).fetchone()
                if fresh is not None:
                    out[job_id] = _row(fresh)
                continue
            out[job_id] = {
                **stored, **live, "id": job_id, "owner": row["owner"], "project": row["project"]
            }
    return out


def import_legacy(r: redis.Redis, owner: str) -> None:
    """Scans made before this database existed are listed only in Redis: copy them once.

    The old per-user index is deleted afterwards, so this costs one Redis call from then on.
    """
    list_key = legacy_list_key(owner)
    job_ids = r.zrevrange(list_key, 0, -1)
    if not job_ids:
        return
    from app import membership  # membership imports store, which imports this module

    with closing(db.connect()) as conn:
        known = {
            job_id
            for job_id in job_ids
            if conn.execute("SELECT 1 FROM scans WHERE id = ?", (job_id,)).fetchone()
        }
    for job_id in job_ids:
        if job_id in known:
            continue
        data = r.hgetall(job_key(job_id))
        # Only the owner's own scans, never a hash that names someone else.
        if not data or data.get("owner") != owner or not data.get("repo_url"):
            continue
        repo_url = data["repo_url"]
        project = membership.for_new_scan(owner, repo_url)
        record_queued(job_id, owner, repo_url, project, {**data, "status": "queued"})
    r.delete(list_key)
    # The imported rows are finished by the normal path (they are "queued" until synced).
    with closing(db.connect()) as conn:
        rows = conn.execute(_SQL_OWNER_ACTIVE, (owner,)).fetchall()
    sync(r, rows)


# Scans of the projects a user is a member of (any role): authorization by membership.
_SQL_MEMBER_SCANS = (
    "SELECT s.* FROM scans s JOIN project_members m ON m.project = s.project AND m.uid = ?"
    " ORDER BY s.created DESC, s.rowid DESC LIMIT ?"
)
_SQL_MEMBER_SCAN = (
    "SELECT s.* FROM scans s JOIN project_members m ON m.project = s.project AND m.uid = ?"
    " WHERE s.id = ?"
)


def user_scans(r: redis.Redis, uid: str, limit: int | None = None) -> list[dict[str, str]]:
    """Scans of every project the user is a member of, newest first, running ones live."""
    import_legacy(r, uid)
    with closing(db.connect()) as conn:
        rows = conn.execute(
            _SQL_MEMBER_SCANS,
            (uid, -1 if limit is None else limit),
        ).fetchall()
    view = sync(r, rows)
    return [view[row["id"]] for row in rows if row["id"] in view]


def project_scans(r: redis.Redis, project: str) -> list[dict[str, str]]:
    """All scans of a project, newest first. The caller has checked membership."""
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM scans WHERE project = ? ORDER BY created DESC, rowid DESC", (project,)
        ).fetchall()
    view = sync(r, rows)
    return [view[row["id"]] for row in rows if row["id"] in view]


def get_scan(r: redis.Redis, uid: str, job_id: str) -> dict[str, str] | None:
    """One scan of a project the user is a member of, or None (also when they are not)."""
    import_legacy(r, uid)
    with closing(db.connect()) as conn:
        row = conn.execute(_SQL_MEMBER_SCAN, (uid, job_id)).fetchone()
    if row is None:
        return None
    return sync(r, [row]).get(job_id)


def active_scans(r: redis.Redis, owner: str) -> list[dict[str, str]]:
    """The owner's scans still in the pipeline, as Redis shows them now."""
    import_legacy(r, owner)
    with closing(db.connect()) as conn:
        rows = conn.execute(_SQL_OWNER_ACTIVE, (owner,)).fetchall()
    return [v for v in sync(r, rows).values() if v.get("status") in ACTIVE]


def load_findings(r: redis.Redis, job_id: str) -> list[dict[str, Any]]:
    """Findings of a scan: from the database once copied, from Redis before."""
    with closing(db.connect()) as conn:
        row = conn.execute("SELECT status FROM scans WHERE id = ?", (job_id,)).fetchone()
        if row is not None and row["status"] in FINISHED:
            return [
                json.loads(item["data"])
                for item in conn.execute(
                    "SELECT data FROM findings WHERE scan_id = ? ORDER BY seq", (job_id,)
                )
            ]
    return _findings(r, job_id)


def has_findings(r: redis.Redis, job_id: str) -> bool:
    """Whether the findings of a scan can be shown (stored, or still in Redis)."""
    with closing(db.connect()) as conn:
        row = conn.execute("SELECT status FROM scans WHERE id = ?", (job_id,)).fetchone()
    if row is not None and row["status"] == "completed":
        return True
    return r.get(findings_key(job_id)) is not None


def delete_scan(r: redis.Redis, job_id: str) -> None:
    """Delete one scan. The caller has checked that the user owns its project."""
    with closing(db.connect()) as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (job_id,))
        conn.commit()
    r.delete(job_key(job_id), findings_key(job_id))


def finished_scans(
    r: redis.Redis, uid: str, allowed: set[str] | None = None
) -> list[dict[str, str]]:
    """The finished scans of the projects the user owns (only those in `allowed`, when given):
    what delete_finished() would delete."""
    with closing(db.connect()) as conn:
        owned = {
            row["project"]
            for row in conn.execute(
                "SELECT project FROM project_members WHERE uid = ? AND role = 'owner'", (uid,)
            )
        }
    if allowed is not None:
        owned &= allowed
    return [
        s for s in user_scans(r, uid) if s.get("status") in FINISHED and s.get("project") in owned
    ]


def delete_finished(r: redis.Redis, uid: str, allowed: set[str] | None = None) -> int:
    """Delete the scans finished_scans() lists. Returns how many."""
    finished = finished_scans(r, uid, allowed)
    for scan in finished:
        delete_scan(r, scan["id"])
    return len(finished)


def sweep(r: redis.Redis) -> int:
    """Copy the scans that finished since the last sweep, for every user. Returns how many
    rows were looked at."""
    with closing(db.connect()) as conn:
        rows = conn.execute(_SQL_ALL_ACTIVE, (SWEEP_BATCH,)).fetchall()
    if rows:
        sync(r, rows)
    return len(rows)


def start_sweeper(get_redis: Callable[[], redis.Redis]) -> threading.Event:
    """Run sweep() in a daemon thread until the returned event is set."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(SWEEP_SECONDS):
            try:
                sweep(get_redis())
            except Exception as exc:  # noqa: BLE001 - keep sweeping, the next run retries
                log.warning("history sweep failed: %s", type(exc).__name__)

    threading.Thread(target=loop, name="history-sweeper", daemon=True).start()
    return stop
