"""Issues that the owner of a project chose to ignore: false positives and accepted risks.

An entry says which findings it covers (see SCOPES), why, who decided and when. It is applied
when a scan is shown, never when it is stored, so the stored results are what the analyzers
reported.

Past scans stay as they were. An entry carries the time of the scan it was made from (`since`)
and applies to that scan and the ones after it, not to earlier ones. Reactivating it from a scan
sets `ended_from` to that scan's time, so the scans in between keep what they showed. An optional
review date (`expires`) switches it off for scans started after that day. Nothing here reads
anything from the scanned repository: an ignore comment in the code has no effect.
"""

import json
import re
import sqlite3
import time
import uuid
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from typing import Any, NamedTuple

from app import db

SCOPES = ("finding", "rule_file", "file", "rule")
STATUSES = ("false_positive", "accepted_risk")
STATUS_LABELS = {"false_positive": "False positive", "accepted_risk": "Accepted risk"}
MAX_PER_PROJECT = 1000  # entries in force at the same time
MAX_REASON = 500
MAX_YEARS = 5  # furthest review date
_FIELD_MAX = {"rule": 200, "file": 1000, "message": 2000}
_SECRET_TOOLS = {"gitleaks:secrets", "semgrep:secrets"}
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class SuppressionError(ValueError):
    """A refused request. The message is shown to the owner."""


class Suppression(NamedTuple):
    id: str
    project: str
    scope: str
    rule: str
    file: str
    message: str
    status: str
    reason: str
    created_by: str
    created: int
    since: int
    expires: int | None
    ended_from: int | None


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS suppressions ("
        " id TEXT PRIMARY KEY,"
        " project TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,"
        " scope TEXT NOT NULL CHECK (scope IN ('finding', 'rule_file', 'file', 'rule')),"
        " rule TEXT NOT NULL DEFAULT '',"
        " file TEXT NOT NULL DEFAULT '',"
        " message TEXT NOT NULL DEFAULT '',"  # only for scope "finding"
        " status TEXT NOT NULL CHECK (status IN ('false_positive', 'accepted_risk')),"
        " reason TEXT NOT NULL,"
        " created_by TEXT NOT NULL,"  # GitHub login of the owner, for display
        " created_by_uid TEXT,"  # sessions.user_key(): gh<GitHub id>; NULL on older entries
        " created INTEGER NOT NULL,"
        " since INTEGER NOT NULL,"  # start time of the scan it was made from
        " expires INTEGER,"  # scans started at or after this time are not covered
        " ended_from INTEGER)"  # reactivated: scans started at or after this are not covered
    )
    columns = {row[1] for row in conn.execute("PRAGMA table_info(suppressions)")}
    if "created_by_uid" not in columns:
        conn.execute("ALTER TABLE suppressions ADD COLUMN created_by_uid TEXT")
    # Entries made before the id was stored: take it from the account whose login they carry,
    # but only when exactly one account has that login (a login can be given to someone else).
    conn.execute(
        "UPDATE suppressions SET created_by_uid = ("
        " SELECT 'gh' || a.github_id FROM accounts a WHERE a.login = suppressions.created_by"
        " COLLATE NOCASE) WHERE created_by_uid IS NULL AND ("
        " SELECT COUNT(*) FROM accounts a WHERE a.login = suppressions.created_by COLLATE NOCASE"
        ") = 1"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS suppressions_project ON suppressions (project)")


def is_secret(finding: dict[str, Any]) -> bool:
    """Findings about committed secrets: a real one has to be revoked, not accepted."""
    return finding.get("tool") in _SECRET_TOOLS or str(finding.get("rule", "")).startswith(
        "gitleaks."
    )


def clean_reason(text: str | None) -> str:
    reason = _CONTROL.sub(" ", text or "").strip()
    if not reason:
        raise SuppressionError("Give a reason.")
    if len(reason) > MAX_REASON:
        raise SuppressionError(f"The reason is too long (at most {MAX_REASON} characters).")
    return reason


def parse_review_date(value: str | None, today: date | None = None) -> int | None:
    """The optional "review by" day as the time from which the entry stops applying."""
    value = (value or "").strip()
    if not value:
        return None
    today = today or datetime.now(UTC).date()
    try:
        day = date.fromisoformat(value) if _DATE.fullmatch(value) else None
    except ValueError:
        day = None
    if day is None:
        raise SuppressionError("The review date is not valid.")
    if day <= today:
        raise SuppressionError("The review date must be in the future.")
    if day > today.replace(year=today.year + MAX_YEARS):
        raise SuppressionError(f"The review date is too far away (at most {MAX_YEARS} years).")
    end = datetime.combine(day + timedelta(days=1), datetime.min.time(), tzinfo=UTC)
    return int(end.timestamp())


def review_day(expires: int | None) -> str:
    """The last day an entry applies, for display."""
    if expires is None:
        return ""
    return datetime.fromtimestamp(expires - 1, UTC).strftime("%Y-%m-%d")


def create(
    project: str,
    *,
    scope: str,
    rule: str = "",
    file: str = "",
    message: str = "",
    status: str,
    reason: str,
    by: str,
    by_uid: str = "",
    since: int,
    expires: int | None = None,
) -> str:
    """Add an entry; returns its id. Raises SuppressionError for anything not acceptable."""
    if scope not in SCOPES or status not in STATUSES:
        raise SuppressionError("Choose what to ignore and why.")
    needs = {
        "finding": ("rule", "file", "message"),
        "rule_file": ("rule", "file"),
        "file": ("file",),
        "rule": ("rule",),
    }[scope]
    values = {"rule": rule, "file": file, "message": message}
    if any(not values[name] for name in needs) or any(
        len(values[name]) > limit for name, limit in _FIELD_MAX.items()
    ):
        raise SuppressionError("This issue cannot be ignored.")
    reason = clean_reason(reason)
    entry = (
        str(uuid.uuid4()),
        project,
        scope,
        values["rule"] if "rule" in needs else "",
        values["file"] if "file" in needs else "",
        values["message"] if "message" in needs else "",
        status,
        reason,
        _CONTROL.sub(" ", by).strip()[:39],
        int(time.time()),
        int(since),
        expires,
        by_uid or None,
    )
    with closing(db.connect()) as conn:
        active = conn.execute(
            "SELECT COUNT(*) FROM suppressions WHERE project = ? AND ended_from IS NULL"
            " AND (expires IS NULL OR expires > ?)",
            (project, int(time.time())),
        ).fetchone()[0]
        if active >= MAX_PER_PROJECT:
            raise SuppressionError(
                f"This project already ignores {MAX_PER_PROJECT} things. Reactivate some first."
            )
        conn.execute(
            "INSERT INTO suppressions (id, project, scope, rule, file, message, status, reason,"
            " created_by, created, since, expires, created_by_uid)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            entry,
        )
        conn.commit()
    return entry[0]


def for_scan(project: str, scan_started: int) -> list[Suppression]:
    """The entries in force for a scan that started at this time, newest first."""
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT id, project, scope, rule, file, message, status, reason, created_by, created,"
            " since, expires, ended_from FROM suppressions WHERE project = ? AND since <= ?"
            " AND (ended_from IS NULL OR ? < ended_from) AND (expires IS NULL OR ? < expires)"
            " ORDER BY created DESC",
            (project, scan_started, scan_started, scan_started),
        ).fetchall()
    return [Suppression(*row) for row in rows]


def for_projects(projects: set[str]) -> dict[str, list[Suppression]]:
    """Every entry of these projects, whatever its dates: for in_force(), scan by scan."""
    if not projects:
        return {}
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT id, project, scope, rule, file, message, status, reason, created_by, created,"
            " since, expires, ended_from FROM suppressions"
            " WHERE project IN (SELECT value FROM json_each(?)) ORDER BY created DESC",
            (json.dumps(sorted(projects)),),
        ).fetchall()
    found: dict[str, list[Suppression]] = {}
    for row in rows:
        entry = Suppression(*row)
        found.setdefault(entry.project, []).append(entry)
    return found


def in_force(rules: list[Suppression], scan_started: int) -> list[Suppression]:
    """The entries that apply to a scan that started at this time (same rule as for_scan)."""
    return [
        s
        for s in rules
        if s.since <= scan_started
        and (s.ended_from is None or scan_started < s.ended_from)
        and (s.expires is None or scan_started < s.expires)
    ]


def end(project: str, entry_id: str, scan_started: int) -> bool:
    """Reactivate an entry from this scan on. False if it does not apply to this scan."""
    with closing(db.connect()) as conn:
        done = conn.execute(
            "UPDATE suppressions SET ended_from = ? WHERE id = ? AND project = ?"
            " AND since <= ? AND ended_from IS NULL AND (expires IS NULL OR ? < expires)",
            (scan_started, entry_id, project, scan_started, scan_started),
        ).rowcount
        conn.commit()
    return done > 0


def split(
    findings: list[dict[str, Any]], rules: list[Suppression]
) -> tuple[list[dict[str, Any]], list[tuple[dict[str, Any], Suppression]]]:
    """(findings that count, (finding, entry that ignores it) pairs), each in the original order.
    When several entries cover a finding the most specific one is reported."""
    by_finding: dict[tuple[str, str, str], Suppression] = {}
    by_rule_file: dict[tuple[str, str], Suppression] = {}
    by_file: dict[str, Suppression] = {}
    by_rule: dict[str, Suppression] = {}
    for s in reversed(rules):  # newest last, so that the newest entry wins
        if s.scope == "finding":
            by_finding[(s.rule, s.file, s.message)] = s
        elif s.scope == "rule_file":
            by_rule_file[(s.rule, s.file)] = s
        elif s.scope == "file":
            by_file[s.file] = s
        else:
            by_rule[s.rule] = s
    live: list[dict[str, Any]] = []
    ignored: list[tuple[dict[str, Any], Suppression]] = []
    for f in findings:
        rule, file = f.get("rule", ""), f.get("file", "")
        found = (
            by_finding.get((rule, file, f.get("message", "")))
            or by_rule_file.get((rule, file))
            or by_file.get(file)
            or by_rule.get(rule)
        )
        if found is None:
            live.append(f)
        else:
            ignored.append((f, found))
    return live, ignored


def hide(findings: list[dict[str, Any]], rules: list[Suppression]) -> list[dict[str, Any]]:
    return split(findings, rules)[0] if rules else findings


def describe(s: Suppression) -> str:
    if s.scope == "finding":
        return f"{s.rule} in {s.file} (this issue)"
    if s.scope == "rule_file":
        return f"{s.rule} in {s.file}"
    if s.scope == "file":
        return f"Everything in {s.file}"
    return f"{s.rule} in the whole project"
