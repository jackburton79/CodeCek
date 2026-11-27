"""Disk accounting and cleanup for the shared workspace volume (SEC-002).

Nothing here runs or opens the files it counts: only directory metadata is read.
"""

import os
import shutil
import time
import uuid
from pathlib import Path

# Total space the fetcher allows itself on the workspace volume, and the free space
# that must remain on the filesystem underneath it (the API's user database may live there too).
MAX_WORKSPACES_BYTES = 2 * 1024**3
MIN_FREE_BYTES = 1024**3


def tree_usage(
    root: Path, max_bytes: int | None = None, max_files: int | None = None
) -> tuple[int, int]:
    """Return (bytes on disk, file count) under root, never following symlinks.

    Stops early, returning the partial total, as soon as a limit is exceeded, so a
    huge tree is not walked to the end just to learn that it is too big.
    """
    total = 0
    files = 0
    stack = [str(root)]
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():  # removed by sanitize_tree, takes no space
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            continue
                    except OSError:  # file vanished while we were looking
                        continue
                    files += 1
                    total += st.st_blocks * 512
                    if (max_bytes is not None and total > max_bytes) or (
                        max_files is not None and files > max_files
                    ):
                        return total, files
        except OSError:
            continue
    return total, files


def has_capacity(root: Path) -> bool:
    """False when the volume is already at its quota or the disk is nearly full."""
    if shutil.disk_usage(root).free < MIN_FREE_BYTES:
        return False
    used, _ = tree_usage(root, max_bytes=MAX_WORKSPACES_BYTES)
    return used <= MAX_WORKSPACES_BYTES


def sweep_orphans(root: Path, max_age_seconds: float, now: float | None = None) -> int:
    """Delete job directories older than max_age_seconds; return how many were removed.

    A job directory only ever holds the checkout, so its mtime is its creation time.
    Normal cleanup is requested by the worker; this catches the cases where that never
    happened (a service killed mid-job, a lost message). Only directories named like a
    job UUID are touched, and symlinks are never followed.
    """
    cutoff = (time.time() if now is None else now) - max_age_seconds
    removed = 0
    for entry in root.iterdir():
        try:
            if str(uuid.UUID(entry.name)) != entry.name:
                continue
            st = entry.lstat()
        except (ValueError, OSError):
            continue
        if not entry.is_dir() or entry.is_symlink() or st.st_mtime > cutoff:
            continue
        shutil.rmtree(entry, ignore_errors=True)
        removed += 1
    return removed
