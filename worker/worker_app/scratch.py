"""Leave no state behind between jobs (SEC-009).

One worker container scans the code of many users, one job after another, and the analyzers run
as the worker's own user. Two layers keep one job from influencing the next:

1. Always: every scan gets its own randomly named directory, used as HOME and TMPDIR and
   removed afterwards, and each analyzer runs in its own process group that is killed when it
   ends or times out (job_scratch, run_in_own_group). They touch only what they created, so they
   are safe anywhere, including a developer machine.
2. Inside the worker image only (WORKER_ISOLATED=1): after every job all other processes of the
   user are killed and /tmp is emptied (reset_in_container). This also catches an analyzer that
   left its process group or wrote outside its directory. If it fails the worker stops.

Neither is the isolation of a container per job: memory of the worker itself, and anything the
analyzers can reach beyond /tmp and their own processes, is not reset.
"""

import contextlib
import logging
import os
import signal
import subprocess  # nosec B404 - fixed argv, no shell
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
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


def remove_tree(path: Path) -> None:
    """Delete path and everything in it. A symlink is removed, never followed."""
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        wipe(path)
        path.rmdir()


@contextlib.contextmanager
def job_scratch(base: Path = SCRATCH) -> Iterator[Path]:
    """A private, randomly named directory for one scan, removed afterwards (SEC-009).

    The analyzers get it as HOME and TMPDIR, so what they write normally lands here and goes
    away with it, and the cleanup touches only a directory this function created. It does not
    stop a compromised analyzer from writing elsewhere in /tmp: that is what reset_scratch()
    is for, inside the container.
    """
    path = Path(tempfile.mkdtemp(prefix="scan-", dir=base))  # random name, mode 0700
    try:
        yield path
    finally:
        remove_tree(path)


def _kill_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


def run_in_own_group(cmd: list[str], env: dict[str, str], timeout: float) -> tuple[int, str, str]:
    """Run an analyzer in its own process group and kill the whole group when it is over.

    subprocess.run() on a timeout kills only the process it started, so helper processes of the
    analyzer (Semgrep's own engine, for one) would keep running into the next job. Returns
    (exit code, stdout, stderr); raises subprocess.TimeoutExpired, carrying the output written so
    far, after killing the group.
    A process that deliberately leaves the group (setsid) is not reached here; the reset
    inside the container handles that case.
    """
    # Output goes to anonymous temporary files, not pipes: a helper left running would keep a
    # pipe open and make us wait for it, and a job that finished would look like a timeout.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(  # noqa: S603  # nosec B603 - fixed argv, no shell
            cmd, stdout=out, stderr=err, env=env, start_new_session=True
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_group(proc.pid)
            proc.wait()
            out.seek(0)
            err.seek(0)
            # What the analyzer had written when it was stopped travels with the exception, so
            # a caller that can use a partial result (cppcheck) does not lose it.
            raise subprocess.TimeoutExpired(
                cmd,
                timeout,
                output=out.read().decode(errors="replace"),
                stderr=err.read().decode(errors="replace"),
            ) from None
        finally:
            _kill_group(proc.pid)
        out.seek(0)
        err.seek(0)
        return (
            proc.returncode,
            out.read().decode(errors="replace"),
            err.read().decode(errors="replace"),
        )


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
