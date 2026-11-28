"""Archives uploaded by a CI pipeline (`git archive --format=tar.gz`), unpacked safely.

The archive comes from outside, through the API, which only checks its size and that it is
gzip: it is opened here, in the component built for untrusted input, never in the API.

Only directories and regular files are unpacked. Everything else is skipped: symbolic and hard
links (they could point outside the tree, or at another job's files once the worker reads it),
devices, FIFOs. Each name goes through tarfile's "data" filter (no absolute paths, no "..", no
escape from the destination), files are written with fixed permissions, and the number of
files and the bytes written are capped while unpacking, so a small archive cannot expand into
something huge (a "zip bomb").

tarfile reads the headers it cannot stream (GNU long names, PAX) whole into memory, and the size
a header declares is not limited, so a tiny archive can ask for gigabytes (SEC-021). For that the
unpacking runs in a child process (fetcher_app.unpack) with a cap on its address space and a
wall-clock limit: whatever the archive does, it can only kill the child, never the fetcher.
"""

import os
import shutil
import subprocess  # nosec B404 - fixed argv, no shell
import sys
import tarfile
import time
import zlib
from pathlib import Path
from typing import BinaryIO

from fetcher_app.git_ops import MAX_FILES, MAX_TOTAL_BYTES, FetchError

MAX_MEMBERS = 2 * MAX_FILES  # entries looked at, skipped ones included
MAX_SECONDS = 300
WALL_SECONDS = MAX_SECONDS + 30  # the child is killed after this, whatever it is doing
EXIT_REFUSED = 2  # the child's exit code for an archive it refuses (message on stderr)
_CHUNK = 1024 * 1024


def _copy(source: BinaryIO, target: Path, budget: int) -> int:
    """Write at most `budget` bytes; more means the archive is too large."""
    written = 0
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as out:
        while chunk := source.read(_CHUNK):
            written += len(chunk)
            if written > budget:
                raise FetchError("repository too large")
            out.write(chunk)
    return written


def extract(archive: Path, dest: Path) -> None:
    """Unpack a .tar.gz into `dest` (which must not exist yet). FetchError on anything wrong.

    Runs extract_here() in a child process with a memory cap (see the module docstring).
    """
    if not archive.is_file() or archive.is_symlink():
        raise FetchError("the uploaded archive is missing")
    package_parent = Path(__file__).resolve().parent.parent
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, paths from the job id
            [sys.executable, "-m", "fetcher_app.unpack", str(archive), str(dest)],
            cwd=package_parent,
            env={"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=WALL_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        raise FetchError("repository too large") from None
    if proc.returncode == 0:
        return
    shutil.rmtree(dest, ignore_errors=True)
    if proc.returncode == EXIT_REFUSED:
        message = proc.stderr.decode("ascii", "replace").strip().splitlines()[:1]
        raise FetchError((message[0] if message else "invalid archive")[:100])
    # Killed (out of memory, a signal) or crashed: the archive asked for too much.
    raise FetchError("invalid archive (too large to unpack)")


def extract_here(archive: Path, dest: Path) -> None:
    """The unpacking itself, in this process (called by fetcher_app.unpack)."""
    if not archive.is_file() or archive.is_symlink():
        raise FetchError("the uploaded archive is missing")
    dest.mkdir(mode=0o755)
    root = dest.resolve()
    files = members = total = 0
    deadline = time.monotonic() + MAX_SECONDS
    try:
        # Streaming mode ("r|gz"): one pass, nothing is seeked or kept in memory.
        with tarfile.open(archive, mode="r|gz") as tar:
            for member in tar:
                members += 1
                if members > MAX_MEMBERS or time.monotonic() > deadline:
                    raise FetchError("repository too large")
                if not (member.isfile() or member.isdir()):
                    continue  # links, devices, FIFOs
                try:
                    safe = tarfile.data_filter(member, str(root))
                except tarfile.FilterError as exc:
                    raise FetchError("invalid archive (unsafe path)") from exc
                target = (root / safe.name).resolve()
                if target != root and root not in target.parents:
                    raise FetchError("invalid archive (unsafe path)")
                if member.isdir():
                    target.mkdir(mode=0o755, parents=True, exist_ok=True)
                    continue
                files += 1
                if files > MAX_FILES:
                    raise FetchError("repository too large")
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                if target.is_symlink() or target.is_dir():
                    raise FetchError("invalid archive (duplicate entry)")
                source = tar.extractfile(member)
                if source is None:
                    continue
                total += _copy(source, target, MAX_TOTAL_BYTES - total)
    except FetchError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (tarfile.TarError, EOFError, zlib.error, OSError, ValueError) as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise FetchError("invalid archive (expected the output of git archive, tar.gz)") from exc
