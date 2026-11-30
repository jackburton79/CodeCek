"""Event log shown on the admin page: what happened in the application, newest first.

Events live in the same SQLite database as the accounts (volume `appdata`), so they survive
restarts. The table is bounded by age and by number of rows. Each event has a `source` column
('api' today) so that other services can report here later without changing the schema.

Rules for what goes in: a short, fixed kind; the GitHub login of whoever acted; a brief
reason. Never tokens, passwords, cookies, IP addresses or the content of scanned code. Writing
an event never fails the request that caused it, and only events that an authenticated person
or a completed GitHub sign-in can cause are recorded, so anonymous traffic cannot fill the log.
"""

import logging
import re
import time
from contextlib import closing
from typing import Any

from app import db

log = logging.getLogger("events")

LEVELS = ("info", "warning", "error")
MAX_ROWS = 10_000
MAX_AGE_SECONDS = 30 * 24 * 3600
PRUNE_EVERY = 100  # rows written between two clean-ups
MESSAGE_MAX = 300
ACTOR_MAX = 39  # longest GitHub login
KIND = re.compile(r"[a-z0-9_.]{1,40}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")


def _clean(text: str, limit: int) -> str:
    text = _CONTROL.sub(" ", str(text)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def record(
    level: str, kind: str, message: str = "", *, actor: str = "", source: str = "api"
) -> None:
    """Append one event. Swallows every error: logging must never break the caller."""
    try:
        if level not in LEVELS or not KIND.fullmatch(kind) or not KIND.fullmatch(source):
            raise ValueError(f"bad event: {level!r} {kind!r} {source!r}")
        now = int(time.time())
        with closing(db.connect()) as conn:
            cur = conn.execute(
                "INSERT INTO events (ts, source, level, kind, actor, message)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (now, source, level, kind, _clean(actor, ACTOR_MAX), _clean(message, MESSAGE_MAX)),
            )
            if cur.lastrowid % PRUNE_EVERY == 0:
                _prune(conn, now)
            conn.commit()
    except Exception:  # noqa: BLE001 - see docstring
        log.exception("could not record event %s", kind)


def _prune(conn: Any, now: int) -> None:
    conn.execute("DELETE FROM events WHERE ts < ?", (now - MAX_AGE_SECONDS,))
    conn.execute(
        "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?",
        (MAX_ROWS,),
    )


def recent(
    *,
    min_level: str | None = None,
    kind: str | None = None,
    source: str | None = None,
    before: int | None = None,
    limit: int = 100,
) -> tuple[list[dict[str, Any]], int | None]:
    """Newest events first. Returns (rows, id to pass as `before` for the next page or None)."""
    where, args = [], []
    if min_level in LEVELS:
        wanted = LEVELS[LEVELS.index(min_level) :]
        where.append(f"level IN ({','.join('?' * len(wanted))})")
        args += wanted
    if kind and KIND.fullmatch(kind):
        where.append("kind = ?")
        args.append(kind)
    if source and KIND.fullmatch(source):
        where.append("source = ?")
        args.append(source)
    if before is not None:
        where.append("id < ?")
        args.append(before)
    sql = "SELECT id, ts, source, level, kind, actor, message FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    with closing(db.connect()) as conn:
        rows = [dict(r) for r in conn.execute(sql, (*args, limit + 1))]
    if len(rows) > limit:
        rows = rows[:limit]
        return rows, rows[-1]["id"]
    return rows, None


def kinds() -> list[str]:
    """The kinds seen so far, for the filter."""
    with closing(db.connect()) as conn:
        return [r[0] for r in conn.execute("SELECT DISTINCT kind FROM events ORDER BY kind")]


BACKUP_MAX_AGE = 36 * 3600  # the backup runs every night: a day and a half without one is a problem


def backup_status(now: float | None = None) -> dict[str, Any]:
    """What the backup script reported (kind "backup" in the event log).

    state: "ok" (last copy recent), "stale" (last copy older than BACKUP_MAX_AGE), "failed" (the
    last run failed), "never" (nothing recorded: the timer is off, or has not run since the
    reports were introduced). Events older than the log's retention are gone, which also reads
    as "never": a month without a report is a warning in itself.
    """
    rows, _ = recent(kind="backup", limit=50)
    if not rows:
        return {"state": "never"}
    last = rows[0]
    good = next((e for e in rows if e["level"] == "info"), None)
    age = (now if now is not None else time.time()) - good["ts"] if good else None
    if last["level"] == "error":
        state = "failed"
    elif age is None or age > BACKUP_MAX_AGE:
        state = "stale"
    else:
        state = "ok"
    return {
        "state": state,
        "last": last,
        "good": good,
        "age_hours": None if age is None else int(age // 3600),
    }
