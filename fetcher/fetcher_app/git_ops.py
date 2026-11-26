"""Hardened, non-executing repository fetch.

The fetcher is the only component with internet access. It never runs code
from the repository: it clones, strips risky entries and hands the tree over.
"""

import logging
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv, no shell
from pathlib import Path
from urllib.parse import urlparse

ALLOWED_HOSTS = {"github.com", "gitlab.com", "codeberg.org"}
_REPO_PATH = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\.git)?$")
CLONE_TIMEOUT_SECONDS = 120
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FILES = 50_000
GIT_BIN = "/usr/bin/git"

log = logging.getLogger("fetcher.git")


class FetchError(Exception):
    pass


def validate_repo_url(url: str) -> str:
    """Same rules as the API: https only, allowlisted host, no credentials/port."""
    if len(url) > 200:
        raise FetchError("repo_url too long")
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise FetchError("url not allowed")
    if parsed.username or parsed.password or parsed.port or parsed.query or parsed.fragment:
        raise FetchError("url not allowed")
    if not _REPO_PATH.match(parsed.path):
        raise FetchError("url not allowed")
    return url


def sanitize_tree(root: Path) -> None:
    """Remove .git and every symlink, then enforce size and file-count limits.

    Symlinks are removed because the tree is later read by another container,
    where a link could resolve to files that do not belong to the repository.
    """
    shutil.rmtree(root / ".git", ignore_errors=True)
    total = 0
    files = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in list(dirnames) + filenames:
            p = Path(dirpath) / name
            if p.is_symlink():
                p.unlink()
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.exists():
                continue
            files += 1
            total += p.stat().st_size
            if files > MAX_FILES or total > MAX_TOTAL_BYTES:
                raise FetchError("repository too large")


def clone(url: str, dest: Path) -> None:
    validate_repo_url(url)
    cmd = [
        GIT_BIN,
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "core.hooksPath=/dev/null",
        "-c", "transfer.fsckObjects=true",
        "clone", "--depth", "1", "--single-branch", "--no-tags",
        "--no-recurse-submodules", "--", url, str(dest),
    ]  # fmt: skip
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",  # noqa: S108  # nosec B108 - per-container tmpfs
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, url validated
            cmd,
            capture_output=True,
            timeout=CLONE_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise FetchError("clone timed out") from exc
    if proc.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        # Details go to the container log only; users just see a generic error.
        detail = proc.stderr.decode(errors="replace").strip()[-500:]
        log.warning("git clone exited with %s: %s", proc.returncode, detail)
        raise FetchError("clone failed")
    sanitize_tree(dest)
