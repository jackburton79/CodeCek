"""Projects shared between users, with roles.

A project is one repository and the history of its scans. Its members see that history; what
else they may do depends on their role:

    viewer   sees the scans and their findings
    scanner  also starts scans and rescans
    owner    also manages members and deletes scans

Owners add members by GitHub login, and only accounts that have already signed in to Code Check
can be added (access to Code Check itself stays by invitation, see db.py). Nothing is shared
implicitly: two users who scan the same repository on their own get two separate projects, and
only an invitation lets someone see a project's history. Scan results are a list of weaknesses,
so this holds for public repositories too.

For private GitHub repositories, membership is not enough: every member must also be able to
read the repository on GitHub (see access.py), so leaving the organization there also ends the
access here.
"""

import secrets
import sqlite3
import time
from contextlib import closing
from typing import NamedTuple

from app import db

ROLES = ("viewer", "scanner", "owner")
_RANK = {role: n for n, role in enumerate(ROLES)}
MAX_MEMBERS = 50


class MembershipError(ValueError):
    """A change to the members that is refused. The message is shown to the owner."""


class Project(NamedTuple):
    id: str
    repo_url: str
    private: bool
    role: str  # the role of the user the project was looked up for


def at_least(role: str | None, needed: str) -> bool:
    return role is not None and _RANK.get(role, -1) >= _RANK[needed]


def init_schema(conn: sqlite3.Connection) -> None:
    """Tables of projects and members; moves scans of earlier versions into projects once."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS projects ("
        " id TEXT PRIMARY KEY,"  # 16 hex characters, used in URLs
        " repo_key TEXT NOT NULL,"  # store.normalize_repo_url(repo_url)
        " repo_url TEXT NOT NULL,"
        " private INTEGER NOT NULL DEFAULT 0,"  # a private GitHub repository was scanned
        " created INTEGER NOT NULL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS projects_repo ON projects (repo_key)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS project_members ("
        " project TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,"
        " uid TEXT NOT NULL,"  # sessions.user_key(): gh<GitHub id>
        " role TEXT NOT NULL CHECK (role IN ('viewer', 'scanner', 'owner')),"
        " added INTEGER NOT NULL,"
        " PRIMARY KEY (project, uid))"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS members_uid ON project_members (uid)")
    if conn.execute("PRAGMA user_version").fetchone()[0] < 1:
        _migrate_personal_projects(conn)
        conn.execute("PRAGMA user_version = 1")


def _migrate_personal_projects(conn: sqlite3.Connection) -> None:
    """Earlier versions grouped scans by (user, repository): each group becomes a project of
    which that user is the only owner. The first owner of a repository keeps its old project
    id, so existing links keep working; others get a new one."""
    from app.store import normalize_repo_url  # store imports history, which imports this module

    groups = conn.execute(
        "SELECT owner, project, MIN(created) AS first, MAX(repo_url) AS repo_url FROM scans"
        " GROUP BY owner, project ORDER BY first"
    ).fetchall()
    for group in groups:
        taken = conn.execute("SELECT 1 FROM projects WHERE id = ?", (group["project"],))
        new_id = _new_id(conn) if taken.fetchone() else group["project"]
        private = conn.execute(
            "SELECT 1 FROM scans WHERE owner = ? AND project = ? AND meta LIKE ?",
            (group["owner"], group["project"], '%"private": "1"%'),
        ).fetchone()
        conn.execute(
            "INSERT INTO projects (id, repo_key, repo_url, private, created)"
            " VALUES (?, ?, ?, ?, ?)",
            (new_id, normalize_repo_url(group["repo_url"]), group["repo_url"], int(bool(private)),
             group["first"]),
        )  # fmt: skip
        conn.execute(
            "INSERT INTO project_members (project, uid, role, added) VALUES (?, ?, 'owner', ?)",
            (new_id, group["owner"], group["first"]),
        )
        # Every scan of the group moves together; scans already moved have the new id.
        conn.execute(
            "UPDATE scans SET project = ? WHERE owner = ? AND project = ?",
            (new_id, group["owner"], group["project"]),
        )


def _new_id(conn: sqlite3.Connection) -> str:
    while True:
        candidate = secrets.token_hex(8)
        if not conn.execute("SELECT 1 FROM projects WHERE id = ?", (candidate,)).fetchone():
            return candidate


def _project(row: sqlite3.Row) -> Project:
    return Project(row["id"], row["repo_url"], bool(row["private"]), row["role"])


def get(uid: str, project: str) -> Project | None:
    """The project as this user sees it, or None if they are not a member."""
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT p.*, m.role FROM projects p JOIN project_members m ON m.project = p.id"
            " WHERE p.id = ? AND m.uid = ?",
            (project, uid),
        ).fetchone()
    return _project(row) if row else None


def get_by_id(project: str) -> Project | None:
    """The project itself, for callers that are not a user (CI uploads). The role is empty."""
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT p.*, '' AS role FROM projects p WHERE p.id = ?", (project,)
        ).fetchone()
    return _project(row) if row else None


def of_user(uid: str) -> list[Project]:
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT p.*, m.role FROM projects p JOIN project_members m ON m.project = p.id"
            " WHERE m.uid = ? ORDER BY p.created",
            (uid,),
        ).fetchall()
    return [_project(row) for row in rows]


def for_new_scan(uid: str, repo_url: str) -> str:
    """The project a scan of this repository started from the dashboard goes to.

    The user's own project for it if there is one, else a shared one where they may scan, else a
    new project of which they are the owner. Viewer-only membership does not count: the user
    gets a project of their own, and the shared history stays as its owners decided.
    """
    from app.store import normalize_repo_url, project_id

    key = normalize_repo_url(repo_url)
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT p.id FROM projects p JOIN project_members m ON m.project = p.id"
            " WHERE p.repo_key = ? AND m.uid = ? AND m.role IN ('owner', 'scanner')"
            " ORDER BY m.role = 'owner' DESC, p.created LIMIT 1",
            (key, uid),
        ).fetchone()
        if row:
            return row["id"]
        # The first project of a repository gets the id earlier versions used for it (a hash of
        # the URL), so that links keep working; ids carry no authority, membership does.
        project = project_id(repo_url)
        if conn.execute("SELECT 1 FROM projects WHERE id = ?", (project,)).fetchone():
            project = _new_id(conn)
        now = int(time.time())
        conn.execute(
            "INSERT INTO projects (id, repo_key, repo_url, created) VALUES (?, ?, ?, ?)",
            (project, key, repo_url, now),
        )
        conn.execute(
            "INSERT INTO project_members (project, uid, role, added) VALUES (?, ?, 'owner', ?)",
            (project, uid, now),
        )
        conn.commit()
    return project


def mark_private(project: str) -> None:
    """From now on every member must also be able to read the repository on GitHub."""
    with closing(db.connect()) as conn:
        conn.execute("UPDATE projects SET private = 1 WHERE id = ?", (project,))
        conn.commit()


class Member(NamedTuple):
    uid: str
    login: str
    role: str


def members(project: str) -> list[Member]:
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT m.uid, m.role, a.login FROM project_members m"
            " LEFT JOIN accounts a ON 'gh' || a.github_id = m.uid"
            " WHERE m.project = ? ORDER BY m.added",
            (project,),
        ).fetchall()
    return [Member(row["uid"], row["login"] or row["uid"], row["role"]) for row in rows]


def _owners(conn: sqlite3.Connection, project: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM project_members WHERE project = ? AND role = 'owner'", (project,)
    ).fetchone()[0]


def add(project: str, login: str, role: str) -> str:
    """Add an account by GitHub login. Returns its uid."""
    if role not in ROLES:
        raise MembershipError("Unknown role.")
    try:
        db.invite_key(login)  # same validation as invitations: a login, not anything else
    except ValueError as exc:
        raise MembershipError("That is not a GitHub login.") from exc
    with closing(db.connect()) as conn:
        account = conn.execute(
            "SELECT github_id FROM accounts WHERE lower(login) = lower(?) AND blocked = 0",
            (login.strip(),),
        ).fetchone()
        if account is None:
            raise MembershipError(
                "No Code Check account with that login: they must sign in once first."
            )
        uid = f"gh{account['github_id']}"
        if conn.execute(
            "SELECT 1 FROM project_members WHERE project = ? AND uid = ?", (project, uid)
        ).fetchone():
            raise MembershipError("Already a member: change the role instead.")
        count = conn.execute(
            "SELECT COUNT(*) FROM project_members WHERE project = ?", (project,)
        ).fetchone()[0]
        if count >= MAX_MEMBERS:
            raise MembershipError(f"A project can have at most {MAX_MEMBERS} members.")
        conn.execute(
            "INSERT INTO project_members (project, uid, role, added) VALUES (?, ?, ?, ?)",
            (project, uid, role, int(time.time())),
        )
        conn.commit()
    return uid


def set_role(project: str, uid: str, role: str) -> None:
    if role not in ROLES:
        raise MembershipError("Unknown role.")
    with closing(db.connect()) as conn:
        current = conn.execute(
            "SELECT role FROM project_members WHERE project = ? AND uid = ?", (project, uid)
        ).fetchone()
        if current is None:
            raise MembershipError("Not a member of this project.")
        if current["role"] == "owner" and role != "owner" and _owners(conn, project) == 1:
            raise MembershipError("A project needs at least one owner.")
        conn.execute(
            "UPDATE project_members SET role = ? WHERE project = ? AND uid = ?",
            (role, project, uid),
        )
        conn.commit()


def remove(project: str, uid: str) -> None:
    with closing(db.connect()) as conn:
        current = conn.execute(
            "SELECT role FROM project_members WHERE project = ? AND uid = ?", (project, uid)
        ).fetchone()
        if current is None:
            raise MembershipError("Not a member of this project.")
        if current["role"] == "owner" and _owners(conn, project) == 1:
            raise MembershipError("A project needs at least one owner.")
        conn.execute("DELETE FROM project_members WHERE project = ? AND uid = ?", (project, uid))
        conn.commit()
