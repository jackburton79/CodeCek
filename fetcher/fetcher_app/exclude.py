"""Paths the owner does not want analyzed: removed from the checkout before anything reads it.

Patterns are a small subset of the .gitignore syntax, one per line:
  *.cpp      a file or directory name, at any depth
  lib/       a directory (trailing slash: only directories), at any depth
  /lib       anchored at the root of the repository
  lib/*      a pattern with a slash inside is anchored too; a matching directory goes with
             everything in it
  **/gen/    ** crosses directories
No negation, no character classes. The API checks the same rules when it takes a pattern in
(api/app/exclusions.py); they are checked again here because this is where they take effect.
"""

import os
import re
import shutil
from pathlib import Path

MAX_PATTERNS = 100  # the project's plus the scan's own
MAX_LENGTH = 200
MAX_WILDCARDS = 6  # runs of * in one pattern: keeps matching cheap
_ALLOWED = re.compile(r"[A-Za-z0-9._/*?+@~ -]+")


def _regex(pattern: str) -> tuple[re.Pattern[str], bool]:
    """(compiled pattern, directories only)."""
    if not isinstance(pattern, str) or not 0 < len(pattern) <= MAX_LENGTH:
        raise ValueError("invalid exclusion pattern")
    if not _ALLOWED.fullmatch(pattern) or "//" in pattern or pattern.startswith("**/**"):
        raise ValueError("invalid exclusion pattern")
    if pattern.strip("/ ") in ("", ".", "..") or ".." in pattern.split("/"):
        raise ValueError("invalid exclusion pattern")
    if len(re.findall(r"\*+", pattern)) > MAX_WILDCARDS:
        raise ValueError("invalid exclusion pattern")
    only_dirs = pattern.endswith("/")
    body = pattern.strip("/")
    anchored = pattern.startswith("/") or "/" in body
    out: list[str] = []
    i = 0
    while i < len(body):
        if body.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif body.startswith("/**", i) and i + 3 == len(body):
            out.append("/.*")
            i += 3
        elif body.startswith("**", i):
            out.append(".*")
            i += 2
        elif body[i] == "*":
            out.append("[^/]*")
            i += 1
        elif body[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(body[i]))
            i += 1
    return re.compile(("" if anchored else "(?:.*/)?") + "".join(out)), only_dirs


def compile_all(patterns: object) -> list[tuple[re.Pattern[str], bool]]:
    if patterns is None:
        return []
    if not isinstance(patterns, list) or len(patterns) > MAX_PATTERNS:
        raise ValueError("invalid exclusion patterns")
    return [_regex(p) for p in patterns]


def remove_excluded(root: Path, patterns: object) -> int:
    """Delete what the patterns match under `root`; returns how many files and directories
    matched. A matching directory is removed whole. Links are never followed: a matching link
    is deleted, not what it points to."""
    rules = compile_all(patterns)
    if not rules:
        return 0
    removed = 0

    def walk(directory: Path, prefix: str) -> None:
        nonlocal removed
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            is_link = entry.is_symlink()
            is_dir = not is_link and entry.is_dir(follow_symlinks=False)
            if any(rx.fullmatch(rel) and (is_dir or not only_dirs) for rx, only_dirs in rules):
                removed += 1
                if is_dir:
                    shutil.rmtree(entry.path, ignore_errors=True)
                else:
                    try:
                        os.unlink(entry.path)
                    except OSError:
                        pass
            elif is_dir:
                walk(Path(entry.path), f"{rel}/")

    walk(root, "")
    return removed
