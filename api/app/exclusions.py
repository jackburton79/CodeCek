"""Paths left out of the analysis: a list per project, plus an optional one for a single scan.

The owner of a project sets its list; whoever starts a scan from the form may add paths for that
scan only. The patterns travel with the job and the fetcher removes the matching files from the
checkout (fetcher/fetcher_app/exclude.py has the syntax and does the matching), so no analyzer
sees them, secrets included. They are checked here to give a clear message and again by the
fetcher. A file inside the scanned repository (.semgrepignore and the like) never has an effect.
"""

import re
import sqlite3
import time
from contextlib import closing

from app import db

MAX_PATTERNS = 50  # per list; the fetcher accepts 100 (project list plus the scan's own)
MAX_LENGTH = 200
MAX_WILDCARDS = 6
_ALLOWED = re.compile(r"[A-Za-z0-9._/*?+@~ -]+")

HELP = (
    "One pattern per line. A name matches at any depth (*.cpp, build); a trailing slash means "
    "directories only (docs/); a leading slash or a slash inside anchors it at the root of the "
    "repository (/lib, lib/*, src/gen); ** crosses directories (**/generated/). Lines starting "
    "with # are comments."
)


class ExclusionError(ValueError):
    """A refused pattern list. The message is shown to the user."""


def parse(text: str) -> list[str]:
    """The patterns of a textarea, validated: no duplicates, blank lines and comments dropped."""
    patterns: list[str] = []
    for number, raw in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        _check(line, number)
        if line not in patterns:
            patterns.append(line)
    if len(patterns) > MAX_PATTERNS:
        raise ExclusionError(f"At most {MAX_PATTERNS} patterns.")
    return patterns


def _check(pattern: str, number: int) -> None:
    where = f"Line {number}"
    if len(pattern) > MAX_LENGTH:
        raise ExclusionError(f"{where}: longer than {MAX_LENGTH} characters.")
    if not _ALLOWED.fullmatch(pattern):
        raise ExclusionError(
            f"{where}: only letters, digits and . _ - + @ ~ space / * ? are allowed."
        )
    if "//" in pattern or ".." in pattern.split("/") or pattern.strip("/ ") in ("", "."):
        raise ExclusionError(f"{where}: not a path inside the repository.")
    if len(re.findall(r"\*+", pattern)) > MAX_WILDCARDS:
        raise ExclusionError(f"{where}: too many * (at most {MAX_WILDCARDS}).")


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS project_exclusions ("
        " project TEXT PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,"
        " patterns TEXT NOT NULL,"  # one per line
        " updated INTEGER NOT NULL,"
        " updated_by TEXT NOT NULL,"  # GitHub login, for display
        " updated_by_uid TEXT)"  # sessions.user_key(): gh<GitHub id>; NULL on older entries
    )
    columns = {row[1] for row in conn.execute("PRAGMA table_info(project_exclusions)")}
    if "updated_by_uid" not in columns:
        conn.execute("ALTER TABLE project_exclusions ADD COLUMN updated_by_uid TEXT")
    # Same rule as for suppressions: only when exactly one account has that login.
    conn.execute(
        "UPDATE project_exclusions SET updated_by_uid = ("
        " SELECT 'gh' || a.github_id FROM accounts a"
        " WHERE a.login = project_exclusions.updated_by COLLATE NOCASE)"
        " WHERE updated_by_uid IS NULL AND ("
        " SELECT COUNT(*) FROM accounts a WHERE a.login = project_exclusions.updated_by"
        " COLLATE NOCASE) = 1"
    )


def of_project(project: str) -> list[str]:
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT patterns FROM project_exclusions WHERE project = ?", (project,)
        ).fetchone()
    return [p for p in (row["patterns"] if row else "").split("\n") if p]


def set_project(project: str, patterns: list[str], by: str, by_uid: str = "") -> None:
    with closing(db.connect()) as conn:
        if patterns:
            conn.execute(
                "INSERT INTO project_exclusions (project, patterns, updated, updated_by,"
                " updated_by_uid) VALUES (?, ?, ?, ?, ?) ON CONFLICT(project) DO UPDATE SET"
                " patterns = excluded.patterns, updated = excluded.updated,"
                " updated_by = excluded.updated_by, updated_by_uid = excluded.updated_by_uid",
                (project, "\n".join(patterns), int(time.time()), by[:100], by_uid or None),
            )
        else:
            conn.execute("DELETE FROM project_exclusions WHERE project = ?", (project,))
        conn.commit()


def for_scan(project: str, extra: list[str] | None = None) -> list[str]:
    """The project's patterns and the scan's own, without repeats."""
    merged = of_project(project)
    merged += [p for p in (extra or []) if p not in merged]
    return merged
