"""Deleting an account and the personal data attached to it (GDPR art. 17, review point G-01).

What happens to each thing the account left behind:

- the `accounts` row and any waiting invitation: deleted. A blocked account keeps only its
  numeric id, with the block and no login, so that it cannot simply sign in again;
- projects where the account is the only member: deleted, with their scans, findings,
  suppressions, exclusions and upload tokens;
- projects shared with others: the membership is removed. The scans it started stay, because
  they belong to the project, but who started them becomes DELETED_LABEL. Its upload tokens are
  revoked. Suppressions and exclusions it wrote keep their effect under DELETED_LABEL;
- the event log: its login, user key and numeric id (as "account N" / "id:N") are replaced by
  DELETED_LABEL in `actor` and `message` (the log also drops everything older than 30 days).

Two cases are refused instead, with the reason:

- an account listed in ADMIN_LOGINS: it could sign in again at once. Remove it from the list first;
- the only owner of a project that has other members: the project would be left without
  anyone able to manage it. Make another member owner first, or remove the other members.

Open sessions end on the next request (web.current_session finds no account), or after
SESSION_TTL_SECONDS at the latest. Database backups still hold the data until they rotate out.
"""

import json
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field

import redis

from app import db, history
from app.sessions import user_key

DELETED_LABEL = "deleted-user"


@dataclass
class Plan:
    """What deleting an account would do, or why it cannot be deleted."""

    github_id: int
    login: str  # "" when the account never signed in (only an invitation by id)
    exists: bool  # there is something to delete: an account row or an invitation
    problem: str = ""  # non-empty: the deletion is refused, for this reason
    delete_projects: list[str] = field(default_factory=list)  # repo URLs, for the summary
    leave_projects: list[str] = field(default_factory=list)
    blocked: bool = False

    def event_message(self) -> str:
        """Text for the event log, without the person: they have just been removed from it."""
        return (
            f"an account was deleted ({len(self.delete_projects)} projects deleted,"
            f" {len(self.leave_projects)} shared projects left)"
        )

    def summary(self) -> list[str]:
        """Lines for a confirmation page or the command line."""
        lines = [f"GitHub id {self.github_id}" + (f" ({self.login})" if self.login else "")]
        if self.delete_projects:
            lines.append(f"Projects deleted with all their scans: {len(self.delete_projects)}")
            lines += [f"  {url}" for url in self.delete_projects]
        if self.leave_projects:
            lines.append(
                f"Shared projects it leaves (its scans stay, as {DELETED_LABEL}):"
                f" {len(self.leave_projects)}"
            )
            lines += [f"  {url}" for url in self.leave_projects]
        if self.blocked:
            lines.append("The block stays: only the numeric id is kept.")
        return lines


def _account(conn: sqlite3.Connection, who: str) -> tuple[int | None, str, bool]:
    """(github_id, login, blocked) of a login or numeric id; github_id None if unknown."""
    key = db.invite_key(who)  # validates: raises ValueError for anything else
    if key.startswith("id:"):
        github_id = int(key[3:])
        row = conn.execute(
            "SELECT github_id, login, blocked FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
        if row is None:
            return github_id, "", False
    else:
        row = conn.execute(
            "SELECT github_id, login, blocked FROM accounts WHERE login = ? COLLATE NOCASE", (key,)
        ).fetchone()
        if row is None:
            return None, key, False
    login = "" if row["login"].startswith("(") else row["login"]  # "(never signed in)" etc.
    return row["github_id"], login, bool(row["blocked"])


def _projects(conn: sqlite3.Connection, uid: str) -> list[sqlite3.Row]:
    """The account's projects with its role and the number of members and owners."""
    return conn.execute(
        "SELECT p.id, p.repo_url, m.role,"
        " (SELECT COUNT(*) FROM project_members x WHERE x.project = p.id) AS members,"
        " (SELECT COUNT(*) FROM project_members x WHERE x.project = p.id"
        "  AND x.role = 'owner') AS owners"
        " FROM project_members m JOIN projects p ON p.id = m.project WHERE m.uid = ?"
        " ORDER BY p.repo_url",
        (uid,),
    ).fetchall()


def plan(who: str) -> Plan:
    """Look at what deleting this login or numeric id would do, without changing anything.

    Raises ValueError if `who` is not a GitHub login or numeric id.
    """
    with closing(db.connect()) as conn:
        github_id, login, blocked = _account(conn, who)
        if github_id is None:
            # A login nobody signed in with: only a waiting invitation can exist.
            invited = conn.execute("SELECT 1 FROM invites WHERE key = ?", (login,)).fetchone()
            return Plan(0, login, exists=bool(invited))
        uid = user_key(github_id)
        rows = _projects(conn, uid)
        has_row = conn.execute(
            "SELECT 1 FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
        invited = conn.execute(
            "SELECT 1 FROM invites WHERE key IN (?, ?)", (login.lower(), f"id:{github_id}")
        ).fetchone()
    result = Plan(github_id, login, exists=bool(has_row or invited or rows), blocked=blocked)
    if db.is_admin(github_id, login):
        result.problem = "it is listed in ADMIN_LOGINS: remove it from there first"
        return result
    orphaned = [r["repo_url"] for r in rows if r["members"] > 1 and r["role"] == "owner"
                and r["owners"] == 1]  # fmt: skip
    if orphaned:
        result.problem = (
            "it is the only owner of projects shared with others; make another member owner"
            " first: " + ", ".join(orphaned)
        )
        return result
    result.delete_projects = [r["repo_url"] for r in rows if r["members"] == 1]
    result.leave_projects = [r["repo_url"] for r in rows if r["members"] > 1]
    return result


def _scrub_events(conn: sqlite3.Connection, names: list[str], github_id: int) -> None:
    """Replace the login, the user key and the numeric id in the event log.

    Names are replaced as whole words only, so that a login contained in another word (or in
    another login) is left alone. The numeric id only where the app writes ids, "account N" and
    "id:N", so that other numbers in messages do not change.
    """
    words = "|".join(re.escape(n) for n in names if n)
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_-])(?:{words})(?![A-Za-z0-9_-])"
        rf"|(?<=account ){github_id}(?![0-9])|(?<=id:){github_id}(?![0-9])",
        re.IGNORECASE,
    )
    rows = conn.execute("SELECT id, actor, message FROM events").fetchall()  # at most MAX_ROWS
    for row in rows:
        actor = pattern.sub(DELETED_LABEL, row["actor"])
        message = pattern.sub(DELETED_LABEL, row["message"])
        if (actor, message) != (row["actor"], row["message"]):
            conn.execute(
                "UPDATE events SET actor = ?, message = ? WHERE id = ?", (actor, message, row["id"])
            )


def _relabel_scans(conn: sqlite3.Connection, uid: str) -> None:
    """Scans the account started in projects that stay: the starter becomes DELETED_LABEL."""
    rows = conn.execute("SELECT id, meta FROM scans WHERE owner = ?", (uid,)).fetchall()
    for row in rows:
        meta = json.loads(row["meta"] or "{}")
        if "by" in meta and not str(meta["by"]).startswith("CI ("):
            meta["by"] = DELETED_LABEL
        conn.execute(
            "UPDATE scans SET owner = ?, meta = ? WHERE id = ?",
            (DELETED_LABEL, json.dumps(meta), row["id"]),
        )


def delete_account(r: redis.Redis, who: str) -> Plan:
    """Delete the account and its personal data as described in the module docstring.

    Returns the plan that was carried out; if `plan.problem` is set, nothing was changed.
    Raises ValueError if `who` is not a GitHub login or numeric id.
    """
    todo = plan(who)
    if todo.problem or not todo.exists:
        return todo
    login, github_id = todo.login, todo.github_id
    if github_id == 0:  # only an invitation by login
        with closing(db.connect()) as conn:
            conn.execute("DELETE FROM invites WHERE key = ?", (login.lower(),))
            conn.commit()
        return todo
    uid = user_key(github_id)
    gone_scans: list[str] = []
    with closing(db.connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")  # the plan is checked again under the write lock
        rows = _projects(conn, uid)
        if any(r_["members"] > 1 and r_["role"] == "owner" and r_["owners"] == 1 for r_ in rows):
            conn.rollback()
            return plan(who)  # someone changed the members meanwhile: report the new state
        solo = [r_["id"] for r_ in rows if r_["members"] == 1]
        for project in solo:
            gone_scans += _delete_project_rows(conn, project)
        conn.execute("DELETE FROM project_members WHERE uid = ?", (uid,))
        _relabel_scans(conn, uid)
        # Tokens it created in projects that stay: revoked (their scans counted against it).
        conn.execute(
            "UPDATE upload_tokens SET revoked = 1, created_by = ? WHERE created_by = ?",
            (DELETED_LABEL, uid),
        )
        # What the account wrote is found by its id. Entries from before the id was stored
        # (uid NULL) are found by login, as before: a login can be given to someone else, so an
        # entry that has an id is never matched by login.
        conn.execute(
            "UPDATE suppressions SET created_by = ?, created_by_uid = NULL"
            " WHERE created_by_uid = ?",
            (DELETED_LABEL, uid),
        )
        conn.execute(
            "UPDATE project_exclusions SET updated_by = ?, updated_by_uid = NULL"
            " WHERE updated_by_uid = ?",
            (DELETED_LABEL, uid),
        )
        if login:
            conn.execute(
                "UPDATE suppressions SET created_by = ? WHERE created_by_uid IS NULL"
                " AND created_by = ? COLLATE NOCASE",
                (DELETED_LABEL, login),
            )
            conn.execute(
                "UPDATE project_exclusions SET updated_by = ? WHERE updated_by_uid IS NULL"
                " AND updated_by = ? COLLATE NOCASE",
                (DELETED_LABEL, login),
            )
        _scrub_events(conn, [login, uid], github_id)
        conn.execute("DELETE FROM invites WHERE key IN (?, ?)", (login.lower(), f"id:{github_id}"))
        if todo.blocked:
            conn.execute(
                "UPDATE accounts SET login = '(deleted)', allowed = 0,"
                " created_at = CURRENT_TIMESTAMP, last_login_at = CURRENT_TIMESTAMP"
                " WHERE github_id = ?",
                (github_id,),
            )
        else:
            conn.execute("DELETE FROM accounts WHERE github_id = ?", (github_id,))
        conn.commit()
    # Redis: the deleted scans, and the index of scans kept by earlier versions.
    _delete_scan_keys(r, gone_scans, (history.legacy_list_key(uid),))
    return todo


def _delete_project_rows(conn: sqlite3.Connection, project: str) -> list[str]:
    """Delete a project with everything in it; returns the ids of its scans. The findings go
    with the scans, and members, suppressions, exclusions and upload tokens with the project
    (ON DELETE CASCADE)."""
    scans = [s["id"] for s in conn.execute("SELECT id FROM scans WHERE project = ?", (project,))]
    conn.execute("DELETE FROM scans WHERE project = ?", (project,))
    conn.execute("DELETE FROM projects WHERE id = ?", (project,))
    return scans


def _delete_scan_keys(r: redis.Redis, scans: list[str], extra: tuple[str, ...] = ()) -> None:
    keys = [k for job in scans for k in (history.job_key(job), history.findings_key(job))]
    keys += list(extra)
    for start in range(0, len(keys), 500):
        r.delete(*keys[start : start + 500])


# history.ACTIVE written out, as in history.py, so that no SQL text is assembled at run time
# (test_project_deletion checks that the two agree).
_SQL_PROJECT_BUSY = (
    "SELECT 1 FROM scans WHERE project = ?"
    " AND status IN ('queued', 'fetching', 'fetched', 'running') LIMIT 1"
)


class ProjectBusyError(Exception):
    """The project has a scan that is still running."""


def delete_project(r: redis.Redis, project: str) -> int:
    """Delete a project, its scans and everything attached to it (GDPR review point G-04).
    The caller has checked that the user owns it. Returns how many scans were deleted.

    Raises ProjectBusyError while one of its scans is still running: the services that update
    it would otherwise write it back.
    """
    with closing(db.connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        busy = conn.execute(_SQL_PROJECT_BUSY, (project,)).fetchone()
        if busy:
            conn.rollback()
            raise ProjectBusyError
        scans = _delete_project_rows(conn, project)
        conn.commit()
    _delete_scan_keys(r, scans)
    return len(scans)
