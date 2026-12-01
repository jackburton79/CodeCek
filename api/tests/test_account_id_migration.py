"""Entries made before the account id was stored get it from the account with the same login,
but only when that is unambiguous (suppressions.py, exclusions.py)."""

import sqlite3

from app import exclusions, suppressions

OLD_SUPPRESSIONS = (
    "CREATE TABLE suppressions ("
    " id TEXT PRIMARY KEY, project TEXT NOT NULL, scope TEXT NOT NULL,"
    " rule TEXT NOT NULL DEFAULT '', file TEXT NOT NULL DEFAULT '',"
    " message TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, reason TEXT NOT NULL,"
    " created_by TEXT NOT NULL, created INTEGER NOT NULL, since INTEGER NOT NULL,"
    " expires INTEGER, ended_from INTEGER)"
)
OLD_EXCLUSIONS = (
    "CREATE TABLE project_exclusions ("
    " project TEXT PRIMARY KEY, patterns TEXT NOT NULL, updated INTEGER NOT NULL,"
    " updated_by TEXT NOT NULL)"
)


def _database():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE projects (id TEXT PRIMARY KEY)")
    conn.execute("CREATE TABLE accounts (github_id INTEGER PRIMARY KEY, login TEXT NOT NULL)")
    conn.executemany(
        "INSERT INTO accounts VALUES (?, ?)", [(1, "alice"), (2, "Twin"), (3, "twin")]
    )
    conn.execute(OLD_SUPPRESSIONS)
    conn.execute(OLD_EXCLUSIONS)
    for n, login in enumerate(["alice", "ALICE", "twin", "nobody"]):
        conn.execute(
            "INSERT INTO suppressions (id, project, scope, status, reason, created_by, created,"
            " since) VALUES (?, 'p', 'rule', 'false_positive', 'x', ?, 1, 1)",
            (f"s{n}", login),
        )
    for n, login in enumerate(["alice", "twin"]):
        conn.execute(
            "INSERT INTO project_exclusions VALUES (?, 'a', 1, ?)", (f"p{n}", login)
        )
    return conn


def test_old_entries_get_the_id_when_one_account_has_that_login():
    conn = _database()
    suppressions.init_schema(conn)
    exclusions.init_schema(conn)
    found = dict(conn.execute("SELECT created_by, created_by_uid FROM suppressions"))
    assert found["alice"] == "gh1" and found["ALICE"] == "gh1"  # the login is case-insensitive
    assert found["twin"] is None  # two accounts: not guessed
    assert found["nobody"] is None  # no account: not guessed
    by_login = dict(conn.execute("SELECT updated_by, updated_by_uid FROM project_exclusions"))
    assert by_login == {"alice": "gh1", "twin": None}


def test_running_it_again_changes_nothing():
    conn = _database()
    for _ in range(2):
        suppressions.init_schema(conn)
        exclusions.init_schema(conn)
    rows = conn.execute("SELECT id, created_by_uid FROM suppressions ORDER BY id").fetchall()
    assert rows == [("s0", "gh1"), ("s1", "gh1"), ("s2", None), ("s3", None)]
