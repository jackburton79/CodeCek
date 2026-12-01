import os
import subprocess
import sys
import time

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


# --- per-scan private directory and process group -----------------------------------------------


from worker_app import scanner  # noqa: E402
from worker_app.scratch import job_scratch, remove_tree, run_in_own_group  # noqa: E402


def _alive(pid: int) -> bool:
    try:
        status = open(f"/proc/{pid}/status").read()  # noqa: SIM115
    except OSError:
        return False
    return "\nState:\tZ" not in status  # a zombie is dead, only waiting to be reaped


def _wait_dead(pid: int, seconds: float = 3.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return False


def test_job_scratch_is_private_random_and_removed(tmp_path):
    (tmp_path / "someone-elses-file").write_text("keep")
    (tmp_path / "scan-not-ours").mkdir()
    with job_scratch(tmp_path) as first:
        assert first.parent == tmp_path and first.name.startswith("scan-")
        assert (first.stat().st_mode & 0o777) == 0o700
        (first / "x").write_text("x")
        with job_scratch(tmp_path) as second:
            assert second != first
    assert not first.exists() and not second.exists()
    # Only what the function created is removed: this is what makes it safe on a laptop.
    assert (tmp_path / "someone-elses-file").read_text() == "keep"
    assert (tmp_path / "scan-not-ours").is_dir()


def test_job_scratch_is_removed_when_the_scan_raises(tmp_path):
    with pytest.raises(RuntimeError), job_scratch(tmp_path) as path:
        (path / "sub").mkdir()
        raise RuntimeError
    assert list(tmp_path.iterdir()) == []


def test_remove_tree_never_follows_a_symlink(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "f").write_text("keep")
    link = tmp_path / "link"
    link.symlink_to(target)
    remove_tree(link)
    assert not link.exists() and (target / "f").read_text() == "keep"


def test_run_in_own_group_returns_output_and_exit_code():
    code, out, err = run_in_own_group(["sh", "-c", "echo out; echo err >&2; exit 3"], {}, 10)
    assert (code, out.strip(), err.strip()) == (3, "out", "err")


def test_helpers_left_running_by_the_analyzer_are_killed(tmp_path):
    pidfile = tmp_path / "pid"
    # The "analyzer" starts a helper and exits at once, as a crashing scanner might.
    code, _, _ = run_in_own_group(
        ["sh", "-c", f"sleep 60 & echo $! > {pidfile}"], {"PATH": "/usr/bin:/bin"}, 10
    )
    assert code == 0
    assert _wait_dead(int(pidfile.read_text()))


def test_timeout_kills_the_whole_group(tmp_path):
    pidfile = tmp_path / "pid"
    cmd = ["sh", "-c", f"sleep 60 & echo $! > {pidfile}; wait"]
    with pytest.raises(subprocess.TimeoutExpired):
        run_in_own_group(cmd, {"PATH": "/usr/bin:/bin"}, 0.5)
    assert _wait_dead(int(pidfile.read_text()))


def test_analyzers_get_the_private_directory_as_home_and_tmpdir(tmp_path, monkeypatch):
    seen = []

    def fake(cmd, env, timeout):
        seen.append(env)
        return 0, '{"results": []}', ""

    monkeypatch.setattr(scanner, "run_in_own_group", fake)
    assert scanner.run_semgrep(tmp_path, tmp_path / "job") == []
    assert scanner.run_cppcheck(tmp_path, tmp_path / "job") == []
    assert scanner.run_bandit(tmp_path, tmp_path / "job") == []
    for env in seen:
        assert env["HOME"] == env["TMPDIR"] == str(tmp_path / "job")


def test_scan_removes_its_private_directory(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("print(1)")
    base = tmp_path / "tmp"
    base.mkdir()
    created = []

    def fake_semgrep(root, scratch, packs=None):
        created.append(scratch)
        assert scratch.is_dir() and scratch.parent == base
        (scratch / "left-behind").write_text("x")
        return []

    monkeypatch.setattr(scanner, "run_semgrep", fake_semgrep)
    monkeypatch.setattr(scanner, "run_gitleaks", lambda root, scratch: [])
    monkeypatch.setattr(scanner, "job_scratch", lambda: job_scratch(base))
    scanner.scan(src)
    assert len(created) == 1 and not created[0].exists()
    assert list(base.iterdir()) == []


def test_timeout_carries_the_output_written_so_far(tmp_path):
    cmd = ["sh", "-c", "echo out; echo err >&2; sleep 60"]
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        run_in_own_group(cmd, {"PATH": "/usr/bin:/bin"}, 0.5)
    assert caught.value.output.strip() == "out" and caught.value.stderr.strip() == "err"
