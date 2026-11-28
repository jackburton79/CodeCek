"""Archives uploaded by a CI pipeline (`git archive --format=tar.gz`), unpacked safely.

The archive comes from outside, through the API, which only checks its size and that it is
gzip: it is opened here, in the component built for untrusted input, never in the API.

Only directories and regular files are unpacked. Everything else is skipped: symbolic and hard
links (they could point outside the tree, or at another job's files once the worker reads it),
devices, FIFOs. Each name goes through tarfile's "data" filter (no absolute paths, no "..", no
escape from the destination), files are written with fixed permissions, and the number of
files and the bytes written are capped while unpacking, so a small archive cannot expand into
something huge (a "zip bomb").
"""

import os
import shutil
import tarfile
import time
import zlib
from pathlib import Path
from typing import BinaryIO

from fetcher_app.git_ops import MAX_FILES, MAX_TOTAL_BYTES, FetchError

MAX_MEMBERS = 2 * MAX_FILES  # entries looked at, skipped ones included
MAX_SECONDS = 300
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
    """Unpack a .tar.gz into `dest` (which must not exist yet). FetchError on anything wrong."""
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
