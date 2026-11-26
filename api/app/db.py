"""Minimal SQLite store for user accounts."""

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
            "CREATE TABLE IF NOT EXISTS users ("
            " id INTEGER PRIMARY KEY,"
            " email TEXT NOT NULL UNIQUE,"
            " password_hash TEXT NOT NULL,"
            " created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        conn.commit()


def create_user(email: str, password_hash: str) -> int:
    with closing(connect()) as conn:
        cur = conn.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, password_hash)
        )
        conn.commit()
        return int(cur.lastrowid)


def get_user_by_email(email: str) -> sqlite3.Row | None:
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, email, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()
