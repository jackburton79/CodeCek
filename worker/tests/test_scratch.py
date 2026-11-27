import os
import subprocess
import sys

import pytest

from worker_app import scratch
from worker_app.scratch import (
    ScratchError,
    find_strays,
    kill_pids,
    reset_in_container,
    reset_scratch,
    wipe,
)


def _fake_proc(root, pid, uid, state="S"):
    d = root / str(pid)
    d.mkdir()
    (d / "status").write_text(f"Name:\tx\nState:\t{state} (x)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")


def test_find_strays_picks_only_live_processes_of_this_user(tmp_path):
    _fake_proc(tmp_path, 1, 1000)  # init
    _fake_proc(tmp_path, 7, 1000)  # the worker
    _fake_proc(tmp_path, 20, 1000)  # a stray
    _fake_proc(tmp_path, 21, 1000, state="Z")  # dead, waiting to be reaped
    _fake_proc(tmp_path, 22, 0)  # someone else's
    (tmp_path / "self").mkdir()  # non-numeric entries in /proc
    (tmp_path / "30").mkdir()  # exited between listing and reading: no status file
    assert find_strays(1000, keep={1, 7}, proc_root=tmp_path) == [20]


def test_wipe_empties_the_directory_but_keeps_it(tmp_path):
    root = tmp_path / "scratch"
    root.mkdir()
    (root / ".semgrep").mkdir()
    (root / ".semgrep" / "settings.yml").write_text("x")
    (root / "a").write_text("x")
    (root / ".hidden").write_text("x")
    (root / "deep" / "er" / "still").mkdir(parents=True)
    (root / "deep" / "er" / "still" / "f").write_text("x")
    wipe(root)
    assert root.is_dir() and list(root.iterdir()) == []


def test_wipe_handles_very_deep_trees(tmp_path):
    root = tmp_path / "scratch"
    root.mkdir()
    current = root
    for _ in range(150):  # deep, but within the path length limit
        current = current / "d"
        current.mkdir()
    wipe(root)
    assert list(root.iterdir()) == []


def test_wipe_does_not_follow_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious").write_text("keep")
    root = tmp_path / "scratch"
    root.mkdir()
    (root / "link-to-dir").symlink_to(outside)
    (root / "link-to-file").symlink_to(outside / "precious")
    wipe(root)
    assert list(root.iterdir()) == []
    assert (outside / "precious").read_text() == "keep"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_wipe_removes_directories_without_permissions(tmp_path):
    root = tmp_path / "scratch"
    locked = root / "locked" / "inner"
    locked.mkdir(parents=True)
    (locked / "f").write_text("x")
    (root / "locked").chmod(0o000)
    try:
        wipe(root)
    finally:
        if (root / "locked").exists():
            (root / "locked").chmod(0o700)
    assert list(root.iterdir()) == []


def test_kill_pids_kills_a_process_that_left_its_session():
    child = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True
    )
    kill_pids([child.pid])
    assert child.wait(timeout=5) == -9


def test_kill_pids_ignores_processes_that_are_already_gone():
    child = subprocess.Popen([sys.executable, "-c", "pass"])  # noqa: S603
    child.wait()
    kill_pids([child.pid])  # no exception


def test_reset_kills_strays_then_empties_scratch(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    proc.mkdir()
    _fake_proc(proc, 1, 1000)
    _fake_proc(proc, 50, 1000)
    root = tmp_path / "scratch"
    root.mkdir()
    (root / "planted").write_text("x")
    killed = []

    def fake_kill(pid, sig):
        killed.append((pid, sig))
        (proc / str(pid) / "status").unlink()
        (proc / str(pid)).rmdir()

    real_kill_pids = scratch.kill_pids
    monkeypatch.setattr(scratch, "kill_pids", lambda pids: real_kill_pids(pids, kill=fake_kill))
    reset_scratch(root, uid=1000, proc_root=proc)
    assert [pid for pid, _ in killed] == [50]
    assert list(root.iterdir()) == []


def test_reset_fails_loudly_when_a_process_survives(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    proc.mkdir()
    _fake_proc(proc, 50, 1000)
    root = tmp_path / "scratch"
    root.mkdir()
    monkeypatch.setattr(scratch, "KILL_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(scratch, "kill_pids", lambda pids: None)  # SIGKILL has no effect
    with pytest.raises(ScratchError, match="survived"):
        reset_scratch(root, uid=1000, proc_root=proc)


def test_reset_fails_loudly_when_files_cannot_be_removed(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    (root / "stuck").write_text("x")
    proc = tmp_path / "proc"
    proc.mkdir()
    monkeypatch.setattr(scratch, "wipe", lambda r: None)  # the cleanup did nothing
    with pytest.raises(ScratchError, match="survived the cleanup"):
        reset_scratch(root, uid=os.getuid(), proc_root=proc)


def test_reset_does_nothing_outside_the_worker_image(tmp_path, monkeypatch):
    """Started by hand on a developer machine it must not kill processes or empty /tmp."""
    calls = []
    monkeypatch.setattr(scratch, "reset_scratch", lambda *a, **k: calls.append(1))
    monkeypatch.delenv("WORKER_ISOLATED", raising=False)
    reset_in_container()
    assert calls == []
    monkeypatch.setenv("WORKER_ISOLATED", "1")
    reset_in_container()
    assert calls == [1]
