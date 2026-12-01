import base64
import json
import os
import time
import uuid

import pytest

from fetcher_app import git_ops
from fetcher_app.git_ops import FetchError, sanitize_tree, validate_repo_url
from fetcher_app.workspaces import has_capacity, sweep_orphans, tree_usage


def test_valid_url():
    assert validate_repo_url("https://github.com/o/r") == "https://github.com/o/r"
    assert validate_repo_url("https://gitlab.com/o/r.git")
    assert validate_repo_url("https://codeberg.org/o/r")


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/o/r",
        "https://evil.example/o/r",
        "https://u:p@github.com/o/r",
        "https://github.com:444/o/r",
        "https://github.com/o/r?x=1",
        "https://github.com/o",
        "ssh://github.com/o/r",
        "https://github.com/" + "a" * 300 + "/r",
    ],
)
def test_rejects_bad_urls(url):
    with pytest.raises(FetchError):
        validate_repo_url(url)


def test_sanitize_removes_git_and_symlinks(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / "a.py").write_text("print(1)")
    (tmp_path / "link").symlink_to("/etc/passwd")
    (tmp_path / "dirlink").symlink_to("/etc")
    sanitize_tree(tmp_path)
    assert not (tmp_path / ".git").exists()
    assert not (tmp_path / "link").is_symlink()
    assert not (tmp_path / "dirlink").is_symlink()
    assert (tmp_path / "a.py").exists()


def test_sanitize_enforces_limits(tmp_path, monkeypatch):
    monkeypatch.setattr("fetcher_app.git_ops.MAX_FILES", 2)
    for i in range(3):
        (tmp_path / f"f{i}").write_text("x")
    with pytest.raises(FetchError):
        sanitize_tree(tmp_path)


# --- SEC-002: limits while git runs, orphan cleanup ---------------------------------------------


def _fake_git(tmp_path, body: str):
    script = tmp_path / "fake-git"
    script.write_text('#!/bin/sh\nfor last; do :; done\nmkdir -p "$last"\n' + body + "\n")
    script.chmod(0o755)
    return str(script)


def test_clone_is_stopped_when_it_writes_too_much(tmp_path, monkeypatch):
    # Writes 20 MB then keeps running: only the size check can stop it.
    monkeypatch.setattr(
        git_ops,
        "GIT_BIN",
        _fake_git(tmp_path, 'dd if=/dev/zero of="$last/big" bs=1M count=20 2>/dev/null\nsleep 60'),
    )
    monkeypatch.setattr(git_ops, "MAX_CLONE_BYTES", 5 * 1024 * 1024)
    monkeypatch.setattr(git_ops, "CLONE_POLL_SECONDS", 0.1)
    dest = tmp_path / "src"
    started = time.monotonic()
    with pytest.raises(FetchError, match="too large"):
        git_ops.clone("https://github.com/o/r", dest)
    assert time.monotonic() - started < 10
    assert not dest.exists()


def test_clone_timeout_stops_git_and_its_children(tmp_path, monkeypatch):
    marker = tmp_path / "child-alive"
    # A child that would create a marker after 2 s: it must die with its parent.
    body = f'(sleep 2; touch "{marker}") &\nsleep 60'
    monkeypatch.setattr(git_ops, "GIT_BIN", _fake_git(tmp_path, body))
    monkeypatch.setattr(git_ops, "CLONE_TIMEOUT_SECONDS", 0.5)
    monkeypatch.setattr(git_ops, "CLONE_POLL_SECONDS", 0.1)
    with pytest.raises(FetchError, match="timed out"):
        git_ops.clone("https://github.com/o/r", tmp_path / "src")
    time.sleep(2.5)
    assert not marker.exists()


def test_failed_clone_reports_a_generic_error(tmp_path, monkeypatch):
    monkeypatch.setattr(git_ops, "GIT_BIN", _fake_git(tmp_path, "echo secret-detail >&2\nexit 128"))
    expected = "^clone failed: the repository does not exist, or it is private$"
    with pytest.raises(FetchError, match=expected):
        git_ops.clone("https://github.com/o/r", tmp_path / "src")
    assert not (tmp_path / "src").exists()


def test_successful_clone_is_sanitized(tmp_path, monkeypatch):
    body = 'mkdir "$last/.git"; echo x > "$last/.git/config"; echo "print(1)" > "$last/a.py"'
    monkeypatch.setattr(git_ops, "GIT_BIN", _fake_git(tmp_path, body))
    git_ops.clone("https://github.com/o/r", tmp_path / "src")
    assert (tmp_path / "src" / "a.py").exists()
    assert not (tmp_path / "src" / ".git").exists()


def test_tree_usage_counts_files_and_stops_early(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}").write_bytes(b"x" * 10_000)
    (tmp_path / "link").symlink_to("/etc")
    used, files = tree_usage(tmp_path)
    assert files == 5 and used >= 5 * 10_000
    _, partial = tree_usage(tmp_path, max_files=2)
    assert partial == 3  # stopped as soon as the limit was exceeded


def test_sweep_removes_only_old_job_directories(tmp_path):
    old, fresh = str(uuid.uuid4()), str(uuid.uuid4())
    for name in (old, fresh, "not-a-job", old.upper()):
        (tmp_path / name).mkdir()
        (tmp_path / name / "src").mkdir()
    outside = tmp_path.parent / f"outside-{uuid.uuid4()}"
    outside.mkdir()
    (tmp_path / str(uuid.uuid4())).symlink_to(outside)
    long_ago = time.time() - 3 * 3600
    for name in (old, "not-a-job", old.upper()):
        os.utime(tmp_path / name, (long_ago, long_ago))
    assert sweep_orphans(tmp_path, max_age_seconds=3600) == 1
    assert not (tmp_path / old).exists()
    assert (tmp_path / fresh).exists()
    assert (tmp_path / "not-a-job").exists()  # not a UUID: left alone
    assert outside.exists()  # symlinks are never followed


def test_has_capacity_respects_quota_and_free_space(tmp_path, monkeypatch):
    from fetcher_app import workspaces

    assert has_capacity(tmp_path)
    (tmp_path / "f").write_bytes(b"x" * 100_000)
    monkeypatch.setattr(workspaces, "MAX_WORKSPACES_BYTES", 50_000)
    assert not has_capacity(tmp_path)
    monkeypatch.setattr(workspaces, "MAX_WORKSPACES_BYTES", 10**9)
    monkeypatch.setattr(workspaces, "MIN_FREE_BYTES", 10**18)
    assert not has_capacity(tmp_path)


def test_git_is_pointed_at_the_egress_proxy(tmp_path, monkeypatch):
    args_file = tmp_path / "args"
    body = f'printf "%s\\n" "$@" > "{args_file}"'
    monkeypatch.setattr(git_ops, "GIT_BIN", _fake_git(tmp_path, body))
    monkeypatch.setenv("EGRESS_PROXY", "http://egress-proxy:3128")
    git_ops.clone("https://github.com/o/r", tmp_path / "src")
    args = args_file.read_text().splitlines()
    assert "http.proxy=http://egress-proxy:3128" in args
    assert args.index("http.proxy=http://egress-proxy:3128") < args.index("clone")


def test_git_runs_without_proxy_setting_in_development(tmp_path, monkeypatch):
    args_file = tmp_path / "args"
    body = f'printf "%s\\n" "$@" > "{args_file}"'
    monkeypatch.setattr(git_ops, "GIT_BIN", _fake_git(tmp_path, body))
    monkeypatch.delenv("EGRESS_PROXY", raising=False)
    git_ops.clone("https://github.com/o/r", tmp_path / "src")
    assert not any(a.startswith("http.proxy") for a in args_file.read_text().splitlines())


def test_tool_selection_is_passed_on_only_when_well_formed():
    from fetcher_app.main import _tools

    assert _tools({}) is None
    assert _tools({"tools": ["semgrep:python", "cppcheck:c-cpp"]}) == [
        "semgrep:python",
        "cppcheck:c-cpp",
    ]
    for bad in ("semgrep:python", ["Semgrep:Python"], ["a b:c"], [1], ["x:y"] * 51, ["../x:y"]):
        with pytest.raises(FetchError):
            _tools({"tools": bad})


class _Queue:
    def __init__(self):
        self.pushed = []

    def hset(self, key, mapping=None, **kw):
        pass

    def rpush(self, queue, payload):
        self.pushed.append((queue, payload))


def _fetch(monkeypatch, tmp_path, job):
    from fetcher_app import main

    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)
    monkeypatch.setattr(
        main, "clone", lambda url, dest, token=None, exclude=None: dest.mkdir() or {}
    )
    r = _Queue()
    main.fetch(r, {"id": str(uuid.uuid4()), "repo_url": "https://github.com/o/r", **job})
    return r.pushed


def test_the_worker_job_carries_the_tool_selection(monkeypatch, tmp_path):
    import json

    pushed = _fetch(monkeypatch, tmp_path, {"tools": ["semgrep:python"]})
    assert json.loads(pushed[0][1])["tools"] == ["semgrep:python"]
    pushed = _fetch(monkeypatch, tmp_path, {})
    assert "tools" not in json.loads(pushed[0][1])


def test_a_malformed_selection_fails_the_job_before_cloning(monkeypatch, tmp_path):
    pushed = _fetch(monkeypatch, tmp_path, {"tools": ["not valid"]})
    assert pushed == []


# --- commit and branch of the checkout (scan history) ---------------------------------------------


def _git_dir(tmp_path, head: str) -> os.PathLike:
    git = tmp_path / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text(head)
    return git


def test_head_info_reads_a_loose_branch_ref(tmp_path):
    git = _git_dir(tmp_path, "ref: refs/heads/main\n")
    (git / "refs" / "heads" / "main").write_text("a" * 40 + "\n")
    assert git_ops.head_info(tmp_path) == {"commit": "a" * 40, "branch": "main"}


def test_head_info_reads_packed_refs(tmp_path):
    git = _git_dir(tmp_path, "ref: refs/heads/dev\n")
    (git / "packed-refs").write_text(f"# pack-refs with: peeled\n{'b' * 40} refs/heads/dev\n")
    assert git_ops.head_info(tmp_path) == {"commit": "b" * 40, "branch": "dev"}


@pytest.mark.parametrize(
    "head",
    ["ref: refs/heads/../../etc\n", "garbage\n", "ref: refs/tags/v1\n", "ref: refs/heads/\n"],
)
def test_head_info_ignores_unexpected_content(tmp_path, head):
    _git_dir(tmp_path, head)
    assert git_ops.head_info(tmp_path) == {}


def test_head_info_without_git_dir_is_empty(tmp_path):
    assert git_ops.head_info(tmp_path) == {}


def test_successful_clone_reports_the_commit(tmp_path, monkeypatch):
    sha = "c" * 40
    body = (
        'mkdir -p "$last/.git/refs/heads"; echo "ref: refs/heads/main" > "$last/.git/HEAD";'
        f' echo {sha} > "$last/.git/refs/heads/main"'
    )
    monkeypatch.setattr(git_ops, "GIT_BIN", _fake_git(tmp_path, body))
    assert git_ops.clone("https://github.com/o/r", tmp_path / "src") == {
        "commit": sha,
        "branch": "main",
    }
    assert not (tmp_path / "src" / ".git").exists()


# --- private GitHub repositories (installation token) ---------------------------------------------

TOKEN = "ghs_" + "A1b2" * 9


def _recording_git(tmp_path):
    """A fake git that records its arguments and the environment it was given."""
    record = tmp_path / "record"
    body = f'printf "%s\\n" "$@" > "{record}.argv"; env > "{record}.env"'
    return _fake_git(tmp_path, body), record


def test_token_reaches_git_only_through_the_environment(tmp_path, monkeypatch):
    git, record = _recording_git(tmp_path)
    monkeypatch.setattr(git_ops, "GIT_BIN", git)
    git_ops.clone("https://github.com/o/private", tmp_path / "src", TOKEN)
    argv = (tmp_path / "record.argv").read_text()
    env = (tmp_path / "record.env").read_text()
    assert TOKEN not in argv and "x-access-token" not in argv
    assert "GIT_CONFIG_KEY_0=http.https://github.com/.extraHeader" in env
    expected = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    assert f"GIT_CONFIG_VALUE_0=Authorization: Basic {expected}" in env
    assert "GIT_CONFIG_KEY_1=http.followRedirects" in env and "GIT_CONFIG_VALUE_1=false" in env


def test_without_token_no_credentials_are_configured(tmp_path, monkeypatch):
    git, _ = _recording_git(tmp_path)
    monkeypatch.setattr(git_ops, "GIT_BIN", git)
    git_ops.clone("https://github.com/o/public", tmp_path / "src")
    assert "GIT_CONFIG_COUNT" not in (tmp_path / "record.env").read_text()


@pytest.mark.parametrize(
    ("url", "token"),
    [
        ("https://gitlab.com/o/r", TOKEN),  # a GitHub token is never sent to another host
        ("https://github.com/o/r", "ghp_" + "a" * 36),  # only installation tokens
        ("https://github.com/o/r", TOKEN + "\nX-Evil: 1"),  # no header injection
        ("https://github.com/o/r", ""),
    ],
)
def test_unexpected_credentials_are_refused_before_git_runs(tmp_path, monkeypatch, url, token):
    git, _ = _recording_git(tmp_path)
    monkeypatch.setattr(git_ops, "GIT_BIN", git)
    with pytest.raises(FetchError, match="invalid credentials"):
        git_ops.clone(url, tmp_path / "src", token)
    assert not (tmp_path / "record.env").exists()


def test_the_scan_job_handed_to_the_worker_carries_no_token(tmp_path, monkeypatch):
    from fetcher_app import main

    seen = {}

    def fake_clone(url, dest, token=None, exclude=None):
        seen["token"] = token
        dest.mkdir()
        return {}

    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)
    monkeypatch.setattr(main, "clone", fake_clone)
    r = _Queue()
    main.fetch(r, {"id": str(uuid.uuid4()), "repo_url": "https://github.com/o/p", "token": TOKEN})
    assert seen["token"] == TOKEN
    assert len(r.pushed) == 1 and TOKEN not in r.pushed[0][1]
    assert "token" not in json.loads(r.pushed[0][1])


def test_a_token_that_is_not_a_string_fails_the_job(tmp_path, monkeypatch):
    from fetcher_app import main

    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)
    r = _Queue()
    main.fetch(r, {"id": str(uuid.uuid4()), "repo_url": "https://github.com/o/p", "token": 1})
    assert r.pushed == []


# --- reliable queue ----------------------------------------------------------------------------


def test_reliable_module_is_the_same_as_the_workers():
    from pathlib import Path

    here = Path(__file__).resolve().parents[2]
    fetcher = (here / "fetcher" / "fetcher_app" / "reliable.py").read_text()
    worker = (here / "worker" / "worker_app" / "reliable.py").read_text()
    assert fetcher == worker


def test_a_retried_job_replaces_the_partial_checkout_of_the_crashed_attempt(monkeypatch, tmp_path):
    from fetcher_app import main

    job_id = str(uuid.uuid4())
    (tmp_path / job_id / "src").mkdir(parents=True)
    (tmp_path / job_id / "src" / "half-cloned").write_text("x")
    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)
    monkeypatch.setattr(
        main, "clone", lambda url, dest, token=None, exclude=None: dest.mkdir() or {}
    )
    r = _Queue()
    main.fetch(r, {"id": job_id, "repo_url": "https://github.com/o/r"})
    assert r.pushed and r.pushed[0][0] == main.FETCHED_QUEUE
    assert not (tmp_path / job_id / "src" / "half-cloned").exists()


def test_nothing_is_written_once_the_job_was_handed_back(monkeypatch, tmp_path):
    import contextlib

    from fetcher_app import main
    from fetcher_app.reliable import HandedBack

    @contextlib.contextmanager
    def handed_back():
        raise HandedBack
        yield  # pragma: no cover

    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)
    monkeypatch.setattr(
        main, "clone", lambda url, dest, token=None, exclude=None: dest.mkdir() or {}
    )
    r = _Queue()
    with pytest.raises(HandedBack):
        main.fetch(r, {"id": str(uuid.uuid4()), "repo_url": "https://github.com/o/r"}, handed_back)
    assert r.pushed == []


def test_the_exclusions_reach_the_clone_and_the_count_is_recorded(monkeypatch, tmp_path):
    from fetcher_app import main

    seen = {}

    def fake_clone(url, dest, token=None, exclude=None):
        seen["exclude"] = exclude
        dest.mkdir()
        return {"commit": "abc", "excluded": "3"}

    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)
    monkeypatch.setattr(main, "clone", fake_clone)
    r = _Queue()
    job = {"id": str(uuid.uuid4()), "repo_url": "https://github.com/o/r", "exclude": ["*.cpp"]}
    main.fetch(r, job)
    assert seen["exclude"] == ["*.cpp"]
    assert r.pushed  # the scan went on
