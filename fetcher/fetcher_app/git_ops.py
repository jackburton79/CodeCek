"""Hardened, non-executing repository fetch.

The fetcher is the only component with internet access. It never runs code
from the repository: it clones, strips risky entries and hands the tree over.
"""

import base64
import logging
import os
import re
import shutil
import signal
import subprocess  # nosec B404 - fixed argv, no shell
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

from fetcher_app.exclude import remove_excluded
from fetcher_app.workspaces import tree_usage

ALLOWED_HOSTS = {"github.com", "gitlab.com", "codeberg.org"}
_REPO_PATH = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\.git)?$")
CLONE_TIMEOUT_SECONDS = 120
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FILES = 50_000
# While git runs the tree holds both the pack in .git and the checked-out files,
# so the ceiling during the clone is higher than the one on the final checkout.
MAX_CLONE_BYTES = 2 * MAX_TOTAL_BYTES
MAX_CLONE_FILES = 2 * MAX_FILES
CLONE_POLL_SECONDS = 0.5
GIT_BIN = "/usr/bin/git"
# Where git must send its HTTPS traffic (SEC-006): the fetcher has no direct route to the
# internet, only to this allowlisting proxy. Unset only for local development.
PROXY_ENV = "EGRESS_PROXY"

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


_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,100}")


def head_info(root: Path) -> dict[str, str]:
    """Commit and branch of a fresh clone, read from .git without running git again.

    Best effort: anything unexpected gives an empty result, never a failed fetch.
    """
    git_dir = root / ".git"
    try:
        head = (git_dir / "HEAD").read_text(encoding="ascii")[:200].strip()
        if _SHA.fullmatch(head):
            return {"commit": head}  # detached HEAD
        ref = head.removeprefix("ref: ")
        if ref == head or not ref.startswith("refs/heads/"):
            return {}
        branch = ref.removeprefix("refs/heads/")
        if not _BRANCH.fullmatch(branch) or ".." in branch:
            return {}
        loose = git_dir / "refs" / "heads" / branch
        if loose.is_file() and not loose.is_symlink():
            sha = loose.read_text(encoding="ascii")[:100].strip()
        else:  # packed refs: "<sha> refs/heads/<branch>" lines
            sha = ""
            packed = git_dir / "packed-refs"
            if packed.is_file() and not packed.is_symlink():
                for line in packed.read_text(encoding="ascii").splitlines()[:10_000]:
                    value, _, name = line.partition(" ")
                    if name == ref:
                        sha = value
                        break
    except (OSError, UnicodeDecodeError):
        return {}
    return {"commit": sha, "branch": branch} if _SHA.fullmatch(sha) else {"branch": branch}


def sanitize_tree(root: Path, exclude: object = None) -> int:
    """Remove .git, the excluded paths and every symlink, then enforce size and file-count
    limits. Returns how many paths the exclusions matched.

    The exclusions go first, so a vendored directory the owner left out does not count against
    the limits.

    Symlinks are removed because the tree is later read by another container,
    where a link could resolve to files that do not belong to the repository.
    """
    shutil.rmtree(root / ".git", ignore_errors=True)
    try:
        excluded = remove_excluded(root, exclude)
    except ValueError as exc:
        raise FetchError(str(exc)) from None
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
    return excluded


# GitHub App installation tokens, as the API hands them out (see api/app/github_app.py).
TOKEN_PATTERN = re.compile(r"ghs_[A-Za-z0-9_]{20,250}")


def _auth_env(url: str, token: str | None) -> dict[str, str]:
    """git configuration, passed in the environment, that sends the token to github.com only.

    Never in the URL or on the command line: from there it would end up in .git/config, in error
    messages and in the process list. The header is bound to https://github.com/, and redirects
    are refused, so it cannot be sent anywhere else.
    """
    if token is None:
        return {}
    if not TOKEN_PATTERN.fullmatch(token) or urlparse(url).hostname != "github.com":
        raise FetchError("invalid credentials for this repository")
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    return {
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
        "GIT_CONFIG_KEY_1": "http.followRedirects",
        "GIT_CONFIG_VALUE_1": "false",
    }


def clone(url: str, dest: Path, token: str | None = None, exclude: object = None) -> dict[str, str]:
    """Clone, sanitize, and return what was checked out (see head_info).

    `token` is a read-only installation token for a private GitHub repository, or None.
    """
    validate_repo_url(url)
    auth = _auth_env(url, token)
    cmd = [
        GIT_BIN,
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "core.hooksPath=/dev/null",
        "-c", "transfer.fsckObjects=true",
        *(["-c", f"http.proxy={proxy}"] if (proxy := os.environ.get(PROXY_ENV)) else []),
        "clone", "--depth", "1", "--single-branch", "--no-tags",
        "--no-recurse-submodules", "--", url, str(dest),
    ]  # fmt: skip
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",  # noqa: S108  # nosec B108 - per-container tmpfs
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        **auth,
    }
    with tempfile.TemporaryFile() as stderr:
        # Own session so a limit breach or timeout can stop git and the helpers it spawned.
        proc = subprocess.Popen(  # noqa: S603  # nosec B603 - fixed argv, url validated
            cmd, stdout=subprocess.DEVNULL, stderr=stderr, env=env, start_new_session=True
        )
        try:
            _wait_for_clone(proc, dest)
        except FetchError:
            _kill_group(proc)
            shutil.rmtree(dest, ignore_errors=True)
            raise
        if proc.returncode != 0:
            shutil.rmtree(dest, ignore_errors=True)
            # Details go to the container log only; users just see a generic error.
            stderr.seek(0, os.SEEK_END)
            stderr.seek(max(0, stderr.tell() - 500))
            log.warning(
                "git clone exited with %s: %s",
                proc.returncode,
                stderr.read().decode(errors="replace").strip(),
            )
            # Private repositories without the GitHub App look exactly like missing ones.
            raise FetchError("clone failed: the repository does not exist, or it is private")
    info = head_info(dest)
    excluded = sanitize_tree(dest, exclude)
    return {**info, **({"excluded": str(excluded)} if exclude else {})}


def _wait_for_clone(proc: subprocess.Popen, dest: Path) -> None:
    """Wait for git, stopping it if it runs too long or writes too much (SEC-002)."""
    deadline = time.monotonic() + CLONE_TIMEOUT_SECONDS
    while True:
        try:
            proc.wait(timeout=CLONE_POLL_SECONDS)
            return
        except subprocess.TimeoutExpired:
            pass
        if time.monotonic() > deadline:
            raise FetchError("clone timed out")
        used, files = tree_usage(dest, max_bytes=MAX_CLONE_BYTES, max_files=MAX_CLONE_FILES)
        if used > MAX_CLONE_BYTES or files > MAX_CLONE_FILES:
            raise FetchError("repository too large")


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()
