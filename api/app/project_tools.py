"""The default tools of a project: what its "New scan" form pre-selects, and what Rescan and
scans from CI run. Without a default, each scan repeats the tools of the project's last scan
(and a project's first scan gets the catalog's defaults).

Only owners change it (projects.py). No personal data is kept: just the selection and when it
was saved.
"""

import sqlite3
import time
from contextlib import closing

from app import catalog, db


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS project_tools ("
        " project TEXT PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,"
        " tools TEXT NOT NULL,"  # catalog item ids, comma separated
        " updated INTEGER NOT NULL)"
    )


def get(project: str) -> list[str] | None:
    """The saved default, without items the catalog no longer has; None when there is none."""
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT tools FROM project_tools WHERE project = ?", (project,)
        ).fetchone()
    if row is None:
        return None
    known = catalog.known_ids()
    return [t for t in row["tools"].split(",") if t in known] or None


def set_default(project: str, tools: list[str] | None) -> None:
    """Save an already validated selection (catalog.parse), or clear it with None."""
    with closing(db.connect()) as conn:
        if tools:
            conn.execute(
                "INSERT INTO project_tools (project, tools, updated) VALUES (?, ?, ?)"
                " ON CONFLICT(project) DO UPDATE SET tools = excluded.tools,"
                " updated = excluded.updated",
                (project, ",".join(tools), int(time.time())),
            )
        else:
            conn.execute("DELETE FROM project_tools WHERE project = ?", (project,))
        conn.commit()


def for_new_scan(project: str, analyses: list[dict[str, str]]) -> tuple[list[str] | None, str]:
    """The tools of the project's next scan and where they come from: "project" (its default),
    "last" (its last scan) or "catalog" (None: submit_analysis uses the catalog's defaults)."""
    saved = get(project)
    if saved:
        return saved, "project"
    if analyses:
        return catalog.from_stored(analyses[0].get("tools")), "last"
    return None, "catalog"
