"""Minimal SQLite store: one row per GitHub account that has signed in.

The numeric GitHub id is the identity. The login name is only for display and can change.

By default access is by invitation. An account may sign in if it is marked `allowed`, if its
login is in ADMIN_LOGINS, or if an invitation for its login or id is waiting (consumed on first
sign-in). Accounts that were never invited leave no trace in the database.

With SIGNUP_MODE=open anyone with a GitHub account may sign in, unless blocked; `allowed` and
invitations then have no effect.
"""

import os
import re
import sqlite3
from contextlib import closing

from app.settings import open_signup


def _path() -> str:
    return os.environ.get("DB_PATH", "/data/codecheck.db")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_path(), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")  # per connection in SQLite: findings follow scans
    return conn


_LOGIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38})")


def admin_logins() -> set[str]:
    """Entries of ADMIN_LOGINS (comma separated): GitHub logins and/or numeric GitHub ids."""
    raw = os.environ.get("ADMIN_LOGINS", "")
    return {part.strip().lower().removeprefix("@") for part in raw.split(",") if part.strip()}


def is_admin(github_id: int, login: str) -> bool:
    """Listed in ADMIN_LOGINS by login or by numeric id (the id survives a rename)."""
    entries = admin_logins()
    return login.lower() in entries or str(github_id) in entries


def invite_key(who: str) -> str:
    """Normalize a GitHub login or numeric id to the key used in the invitations table."""
    value = who.strip().lower().removeprefix("@")
    if value.isascii() and value.isdecimal():
        return f"id:{int(value)}"
    if not _LOGIN.fullmatch(value):
        raise ValueError(f"not a GitHub login or numeric id: {who!r}")
    return value


def init_db() -> None:
    from app import (
        exclusions,
        history,
        membership,
        project_tools,
        suppressions,
        uploads,
    )  # they use connect(): imported late (cycle)

    with closing(connect()) as conn:
        # Readers do not wait for the writer, and a crash cannot corrupt the file. The mode is
        # stored in the database file, so setting it on every start is harmless.
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS accounts ("
            " github_id INTEGER PRIMARY KEY,"
            " login TEXT NOT NULL,"
            " blocked INTEGER NOT NULL DEFAULT 0,"
            " allowed INTEGER NOT NULL DEFAULT 0,"
            " created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
            " last_login_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(accounts)")}
        if "allowed" not in columns:
            # Databases from the open-registration version: nobody is allowed until invited.
            conn.execute("ALTER TABLE accounts ADD COLUMN allowed INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS invites ("
            " key TEXT PRIMARY KEY,"
            " created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        # Event log (see events.py). `source` lets other services report here later.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts INTEGER NOT NULL,"
            " source TEXT NOT NULL DEFAULT 'api',"
            " level TEXT NOT NULL,"
            " kind TEXT NOT NULL,"
            " actor TEXT NOT NULL DEFAULT '',"
            " message TEXT NOT NULL DEFAULT '')"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS events_kind ON events (kind, id)")
        history.init_schema(conn)
        membership.init_schema(conn)  # after the scans table: it moves old scans into projects
        suppressions.init_schema(conn)  # after projects: it refers to them
        exclusions.init_schema(conn)
        project_tools.init_schema(conn)
        uploads.init_schema(conn)
        conn.commit()


def record_login(github_id: int, login: str, *, trusted: bool = False) -> bool:
    """Create or update the account of someone who signed in. False: not allowed in.

    trusted=True skips the invitation check (the fake development login only).
    """
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT blocked, allowed FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
        if row and row["blocked"]:
            return False
        grant = trusted or open_signup() or bool(row and row["allowed"])
        if not grant:
            # An invitation is consumed by the first sign-in, whether it names the login or the id.
            keys = (login.lower(), f"id:{github_id}")
            consumed = conn.execute("DELETE FROM invites WHERE key IN (?, ?)", keys).rowcount
            grant = consumed > 0
        if not grant and not is_admin(github_id, login):
            conn.commit()
            return False  # not invited: nothing is written
        conn.execute(
            "INSERT INTO accounts (github_id, login, allowed) VALUES (?, ?, ?)"
            " ON CONFLICT(github_id) DO UPDATE SET"
            " login = excluded.login, last_login_at = CURRENT_TIMESTAMP,"
            " allowed = MAX(accounts.allowed, excluded.allowed)",
            (github_id, login, int(grant)),
        )
        conn.commit()
        return True


def access_allowed(github_id: int, login: str) -> bool:
    """May this account use the application now? Checked on every request of a session."""
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT blocked, allowed FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
    if row and row["blocked"]:
        return False
    if open_signup():
        return True
    return is_admin(github_id, login) or bool(row and row["allowed"])


def is_blocked(github_id: int) -> bool:
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT blocked FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
        return bool(row and row["blocked"])


def invite(who: str) -> bool:
    """Allow a GitHub login or numeric id to sign in. True: an existing account was enabled.

    False: nobody has signed in with it yet, so an invitation waits for the first sign-in.
    """
    key = invite_key(who)
    with closing(connect()) as conn:
        if key.startswith("id:"):
            cur = conn.execute(
                "UPDATE accounts SET allowed = 1 WHERE github_id = ?", (int(key[3:]),)
            )
        else:
            cur = conn.execute(
                "UPDATE accounts SET allowed = 1 WHERE login = ? COLLATE NOCASE", (key,)
            )
        if cur.rowcount == 0:
            conn.execute("INSERT OR IGNORE INTO invites (key) VALUES (?)", (key,))
        conn.commit()
        return cur.rowcount > 0


def revoke(who: str) -> int:
    """Take the permission back (also from an open session) and cancel a waiting invitation.

    Returns how many accounts and invitations were changed.
    """
    key = invite_key(who)
    with closing(connect()) as conn:
        if key.startswith("id:"):
            cur = conn.execute(
                "UPDATE accounts SET allowed = 0 WHERE github_id = ?", (int(key[3:]),)
            )
        else:
            cur = conn.execute(
                "UPDATE accounts SET allowed = 0 WHERE login = ? COLLATE NOCASE", (key,)
            )
        gone = conn.execute("DELETE FROM invites WHERE key = ?", (key,)).rowcount
        conn.commit()
        return cur.rowcount + gone


def cancel_invite(key: str) -> int:
    """Remove one waiting invitation by the key list_invites() shows. Returns how many."""
    with closing(connect()) as conn:
        cur = conn.execute("DELETE FROM invites WHERE key = ?", (key,))
        conn.commit()
        return cur.rowcount


def list_invites() -> list[sqlite3.Row]:
    with closing(connect()) as conn:
        return conn.execute("SELECT key, created_at FROM invites ORDER BY created_at").fetchall()


def set_blocked_by_id(github_id: int, blocked: bool) -> None:
    """Block or unblock a GitHub account, also one that has never signed in."""
    with closing(connect()) as conn:
        conn.execute(
            "INSERT INTO accounts (github_id, login, blocked) VALUES (?, ?, ?)"
            " ON CONFLICT(github_id) DO UPDATE SET blocked = excluded.blocked",
            (github_id, "(never signed in)", int(blocked)),
        )
        conn.commit()


def set_blocked_by_login(login: str, blocked: bool) -> int:
    """Block or unblock the accounts that signed in with this name. Returns how many matched."""
    with closing(connect()) as conn:
        cur = conn.execute(
            "UPDATE accounts SET blocked = ? WHERE login = ? COLLATE NOCASE", (int(blocked), login)
        )
        conn.commit()
        return cur.rowcount


def list_accounts() -> list[sqlite3.Row]:
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT github_id, login, blocked, allowed, created_at, last_login_at FROM accounts"
            " ORDER BY last_login_at DESC"
        ).fetchall()


def drop_legacy_users() -> bool:
    """Delete the password table of the previous login system. Returns True if it existed."""
    with closing(connect()) as conn:
        existed = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'"
        ).fetchone()
        conn.execute("DROP TABLE IF EXISTS users")
        conn.commit()
        return bool(existed)
