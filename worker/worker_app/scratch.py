"""Leave no state behind between jobs (SEC-009).

One worker container scans the code of many users, one job after another. The analyzers run as
the same user as the worker and share /tmp (HOME), so a compromised analyzer could leave files
(a ~/.semgrep configuration, for example) or a process that keeps running and influences the
next user's scan. After every job the worker therefore kills every other process of its user
and empties the scratch directory, and it stops taking jobs if it cannot.

This is not the isolation of a container per job: memory of the worker itself and anything the
analyzers can reach outside /tmp and their own processes are not reset.
"""

import contextlib
import logging
import os
import signal
import time
from collections.abc import Callable, Iterable
from pathlib import Path

SCRATCH = Path("/tmp")  # noqa: S108  # nosec B108 - the container's own tmpfs
PROC = Path("/proc")
KILL_WAIT_SECONDS = 3.0

log = logging.getLogger("worker.scratch")


class ScratchError(Exception):
    """The worker could not be returned to a clean state and must not take another job."""


def find_strays(uid: int, keep: Iterable[int], proc_root: Path = PROC) -> list[int]:
    """Pids of live processes of this user, except those in keep (the worker and the init)."""
    keep = set(keep)
    strays = []
    for entry in proc_root.iterdir():
        if not entry.name.isdecimal() or int(entry.name) in keep:
            continue
        try:
            fields = {}
            for line in (entry / "status").read_text().splitlines():
                key, _, value = line.partition(":")
                fields[key] = value.split()
        except OSError:
            continue  # it exited while we were looking
        if not fields.get("Uid") or int(fields["Uid"][0]) != uid:
            continue
        if fields.get("State", ["?"])[0] in ("Z", "X"):
            continue  # already dead, only waiting to be reaped by the init
        strays.append(int(entry.name))
    return strays


def kill_pids(pids: Iterable[int], kill: Callable[[int, int], None] = os.kill) -> None:
    for pid in pids:
        with contextlib.suppress(ProcessLookupError):
            kill(pid, signal.SIGKILL)


def kill_strays(uid: int | None = None, proc_root: Path = PROC) -> None:
    """Kill everything of this user except the worker, until nothing is left or time runs out."""
    uid = os.getuid() if uid is None else uid
    keep = {1, os.getpid()}
    deadline = time.monotonic() + KILL_WAIT_SECONDS
    while True:
        strays = find_strays(uid, keep, proc_root)
        if not strays:
            return
        if time.monotonic() > deadline:
            raise ScratchError(f"processes survived SIGKILL: {strays}")
        kill_pids(strays)
        time.sleep(0.05)


def wipe(root: Path = SCRATCH) -> None:
    """Delete everything inside root (not root itself), without following symlinks.

    Written by hand instead of shutil.rmtree: a directory created without permissions (an
    analyzer can do that) cannot be listed or emptied until it is made accessible, and
    rmtree does not retry. Not recursive, so a very deep tree cannot exhaust the stack.
    """
    top = os.fspath(root)
    directories = [top]
    pending = [top]
    while pending:
        current = pending.pop()
        if current != top:
            os.chmod(current, 0o700)  # noqa: S103 - owner only; makes it listable and writable
        with os.scandir(current) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    directories.append(entry.path)
                    pending.append(entry.path)
                else:
                    os.unlink(entry.path)
    for directory in reversed(directories[1:]):  # children before parents
        os.rmdir(directory)


def reset_scratch(root: Path = SCRATCH, uid: int | None = None, proc_root: Path = PROC) -> None:
    """Return the worker to a clean state: no stray processes, empty scratch directory."""
    try:
        kill_strays(uid, proc_root)
        wipe(root)
        leftovers = [e.name for e in os.scandir(root)]
    except OSError as exc:
        raise ScratchError(f"could not clean {root}: {exc}") from exc
    if leftovers:
        raise ScratchError(f"{len(leftovers)} entries survived the cleanup of {root}")


ISOLATED_ENV = "WORKER_ISOLATED"


def reset_in_container() -> None:
    """reset_scratch(), but only inside the worker image (which sets WORKER_ISOLATED=1).

    The reset kills every process of the current user and empties /tmp: right for a container
    that exists only to run the worker, destructive if the worker is started by hand on a
    developer machine. Outside the image it does nothing.
    """
    if os.environ.get(ISOLATED_ENV) == "1":
        reset_scratch()
