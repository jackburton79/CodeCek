"""Scans sent by CI pipelines: per-project upload tokens and the archives they bring.

A CI job (Forgejo Actions, GitHub Actions, GitLab CI...) runs `git archive --format=tar.gz HEAD`
and POSTs it to /api/projects/<id>/uploads with a token that an owner created on the project
page. CodeCek then needs no credential for the repository host at all.

Tokens:
- belong to one project and can only send scans to it: they read nothing, not even results;
- are shown once; only their SHA-256 is stored (they are 256-bit random, so a plain hash is
  enough: there is nothing to brute-force);
- are revoked by the project's owners, and stop working at once;
- also stop working while the member who created them is blocked or is no longer an owner or
  scanner of the project (removed, left, demoted): a token never outlives the access of the
  person behind it (SEC-027). They work again if that person is unblocked or re-added.

The archive is checked here only for size and for being gzip, and written to the uploads
volume under a name derived from the job id. It is unpacked by the fetcher, the component built
for untrusted input, never here. The API deletes it once the fetcher is done with it.

What the CI reports about the commit (SHA, branch) is a claim, not something CodeCek
verified: scans from CI are labelled as such.
"""

import hashlib
import logging
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import NamedTuple

import redis

from app import db
from app.settings import int_limit

log = logging.getLogger("codecek.uploads")

KEY_PREFIX = "cct_"
_TOKEN = re.compile(r"cct_[A-Za-z0-9_-]{43}")
TOKEN_NAME = re.compile(r"[A-Za-z0-9 ._-]{1,40}")
MAX_TOKENS_PER_PROJECT = 10
# Limits follow the person who created a token, not the token (SEC-022): otherwise anyone could
# multiply them by creating more tokens or more projects.
MAX_TOKENS_PER_USER = 10  # active, across all projects
# All of a user's tokens together.
UPLOADS_PER_USER_PER_HOUR = int_limit("LIMIT_UPLOADS_PER_USER_PER_HOUR", 30, 300)
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # compressed; the fetcher bounds the unpacked size
# Per token, inside the per-user limit above.
UPLOADS_PER_HOUR = int_limit("LIMIT_UPLOADS_PER_TOKEN_PER_HOUR", 20, 200)
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,100}")
CLEAN_SECONDS = 60
UPLOAD_SECONDS = 600  # the whole body must arrive within this time (a slow or stalled sender)
TMP_ORPHAN_SECONDS = 15 * 60  # a half-written file nobody is writing any more (> UPLOAD_SECONDS)
MAX_DIR_BYTES = 1024 * 1024 * 1024  # archives waiting for the fetcher, and partial uploads
MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024  # free space the disk must keep for the database
ORPHAN_SECONDS = 2 * 3600  # an archive nobody fetched within this time is deleted anyway
_NEEDED_BY_FETCHER = {"queued", "fetching"}
_FILE = re.compile(r"([0-9a-f-]{36})\.tar\.gz")


class TokenError(ValueError):
    """A token change that is refused. The message is shown to the owner."""


class Token(NamedTuple):
    id: str
    project: str
    name: str
    created_by: str  # uid of the member who created it: whose limits its scans count against


def uploads_dir() -> Path:
    return Path(os.environ.get("UPLOADS_DIR", "/uploads"))


def has_room() -> bool:
    """False when the uploads folder is full or the disk is nearly (SEC-023): new uploads wait."""
    folder = uploads_dir()
    try:
        used = sum(p.stat().st_size for p in folder.iterdir() if p.is_file())
        free = shutil.disk_usage(folder).free
    except OSError:
        return False
    return used < MAX_DIR_BYTES and free > MIN_FREE_BYTES


def archive_path(job_id: str) -> Path:
    return uploads_dir() / f"{uuid.UUID(job_id)}.tar.gz"  # the id is validated again here


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS upload_tokens ("
        " id TEXT PRIMARY KEY,"  # shown in URLs; not secret
        " project TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,"
        " name TEXT NOT NULL,"
        " token_hash TEXT NOT NULL UNIQUE,"  # SHA-256 of the token; the token itself is not kept
        " created INTEGER NOT NULL,"
        " created_by TEXT NOT NULL,"
        " last_used INTEGER,"
        " revoked INTEGER NOT NULL DEFAULT 0)"
    )
    # The tokens that may be used right now (SEC-027): not revoked, and the person who created
    # the token (created_by, a uid like "gh123") is still an owner or scanner of its project and
    # is not blocked. authenticate() and is_active() both read this view, so they cannot disagree.
    # Dropped and created again at every start, so a change of the definition takes effect.
    conn.execute("DROP VIEW IF EXISTS usable_upload_tokens")
    conn.execute(
        "CREATE VIEW usable_upload_tokens AS SELECT t.* FROM upload_tokens t"
        " WHERE t.revoked = 0 AND EXISTS ("
        "  SELECT 1 FROM project_members m"
        "  WHERE m.project = t.project AND m.uid = t.created_by AND m.role IN ('owner', 'scanner')"
        "  AND NOT EXISTS (SELECT 1 FROM accounts a"
        "   WHERE a.github_id = CAST(substr(m.uid, 3) AS INTEGER) AND a.blocked = 1))"
    )


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create(project: str, name: str, created_by: str) -> tuple[str, str]:
    """A new token for the project: (token id, token). The token is never shown again."""
    name = name.strip()
    if not TOKEN_NAME.fullmatch(name):
        raise TokenError("Name: 1-40 letters, digits, spaces, dots, dashes or underscores.")
    token = KEY_PREFIX + secrets.token_urlsafe(32)
    token_id = secrets.token_hex(6)
    with closing(db.connect()) as conn:
        active = conn.execute(
            "SELECT COUNT(*) FROM upload_tokens WHERE project = ? AND revoked = 0", (project,)
        ).fetchone()[0]
        if active >= MAX_TOKENS_PER_PROJECT:
            raise TokenError(f"A project can have at most {MAX_TOKENS_PER_PROJECT} active tokens.")
        by_user = conn.execute(
            "SELECT COUNT(*) FROM upload_tokens WHERE created_by = ? AND revoked = 0", (created_by,)
        ).fetchone()[0]
        if by_user >= MAX_TOKENS_PER_USER:
            raise TokenError(
                f"You can have at most {MAX_TOKENS_PER_USER} active tokens in all your projects."
            )
        conn.execute(
            "INSERT INTO upload_tokens (id, project, name, token_hash, created, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (token_id, project, name, _hash(token), int(time.time()), created_by),
        )
        conn.commit()
    return token_id, token


def of_project(project: str) -> list[dict]:
    with closing(db.connect()) as conn:
        rows = conn.execute(
            "SELECT id, name, created, created_by, last_used FROM upload_tokens"
            " WHERE project = ? AND revoked = 0 ORDER BY created",
            (project,),
        ).fetchall()
    return [dict(row) for row in rows]


def revoke(project: str, token_id: str) -> str:
    """Revoke a token of this project. Returns its name."""
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT name FROM upload_tokens WHERE id = ? AND project = ? AND revoked = 0",
            (token_id, project),
        ).fetchone()
        if row is None:
            raise TokenError("No such token.")
        conn.execute("UPDATE upload_tokens SET revoked = 1 WHERE id = ?", (token_id,))
        conn.commit()
    return row["name"]


def authenticate(authorization: str, project: str) -> Token | None:
    """The token in an `Authorization: Bearer ...` header, if it is valid for this project."""
    scheme, _, value = authorization.partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not _TOKEN.fullmatch(value):
        return None
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT id, project, name, created_by FROM usable_upload_tokens WHERE token_hash = ?",
            (_hash(value),),
        ).fetchone()
        # A valid token of another project, or one whose creator may no longer scan, is refused
        # the same way as an unknown one: nothing tells the caller which case it was.
        if row is None or row["project"] != project:
            return None
        conn.execute(
            "UPDATE upload_tokens SET last_used = ? WHERE id = ?", (int(time.time()), row["id"])
        )
        conn.commit()
    return Token(row["id"], row["project"], row["name"], row["created_by"])


def is_active(token_id: str) -> bool:
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT 1 FROM usable_upload_tokens WHERE id = ?", (token_id,)
        ).fetchone()
    return row is not None


def owner_key(token: Token) -> str:
    """Who a scan from this token is recorded as started by, and whose limits it counts against:
    the member who created the token. Scans from the web and from CI share the same limits
    (running scans, hourly budget), so creating more tokens or projects gains nothing."""
    return token.created_by


def clean(r: redis.Redis, now: float | None = None) -> int:
    """Delete the archives the fetcher no longer needs. Returns how many."""
    now = time.time() if now is None else now
    removed = 0
    try:
        entries = list(uploads_dir().iterdir())
    except OSError:
        return 0
    for path in entries:
        match = _FILE.fullmatch(path.name)
        if match is None:
            try:
                stale = (
                    path.name.startswith(".tmp-")
                    and now - path.stat().st_mtime > TMP_ORPHAN_SECONDS
                )
            except OSError:
                continue
            if stale:
                path.unlink(missing_ok=True)
            continue
        status = r.hget(f"analysis:{match.group(1)}", "status")
        try:
            old = now - path.stat().st_mtime > ORPHAN_SECONDS
        except OSError:
            continue
        if status not in _NEEDED_BY_FETCHER or old:
            path.unlink(missing_ok=True)
            removed += 1
    return removed


def start_cleaner(get_redis: Callable[[], redis.Redis]) -> threading.Event:
    """Run clean() in a daemon thread until the returned event is set."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(CLEAN_SECONDS):
            try:
                clean(get_redis())
            except Exception as exc:  # noqa: BLE001 - keep going, the next run retries
                log.warning("upload cleaner failed: %s", type(exc).__name__)

    threading.Thread(target=loop, name="upload-cleaner", daemon=True).start()
    return stop
