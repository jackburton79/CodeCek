"""Minimal SQLite store: one row per GitHub account that has signed in.

The numeric GitHub id is the identity. The login name is only for display and can change.
"""

import os
import sqlite3
from contextlib import closing


def _path() -> str:
    return os.environ.get("DB_PATH", "/data/codecheck.db")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_path(), timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(connect()) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS accounts ("
            " github_id INTEGER PRIMARY KEY,"
            " login TEXT NOT NULL,"
            " blocked INTEGER NOT NULL DEFAULT 0,"
            " created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
            " last_login_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        conn.commit()


def record_login(github_id: int, login: str) -> bool:
    """Create or update the account. Returns False if it has been blocked."""
    with closing(connect()) as conn:
        conn.execute(
            "INSERT INTO accounts (github_id, login) VALUES (?, ?)"
            " ON CONFLICT(github_id) DO UPDATE SET"
            " login = excluded.login, last_login_at = CURRENT_TIMESTAMP",
            (github_id, login),
        )
        row = conn.execute(
            "SELECT blocked FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
        conn.commit()
        return not row["blocked"]


def is_blocked(github_id: int) -> bool:
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT blocked FROM accounts WHERE github_id = ?", (github_id,)
        ).fetchone()
        return bool(row and row["blocked"])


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
            "SELECT github_id, login, blocked, created_at, last_login_at FROM accounts"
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
