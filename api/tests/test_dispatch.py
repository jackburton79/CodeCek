"""A commit already scanned with the same settings takes the earlier results (dispatch.py)."""

import json

import pytest

from app import dispatch, history, web

ORIGIN = {"Origin": "http://testserver"}
REPO = "https://github.com/owner/repo"
COMMIT = "a" * 40


@pytest.fixture(autouse=True)
def release_version(monkeypatch):
    monkeypatch.setattr(web, "app_version", lambda: "v1.2.3")


def _session(env, login="dev-a"):
    for key in env.keys("session:*"):
        if env.hget(key, "login") == login:
            return env.hgetall(key)
    raise AssertionError("no session")


def _login(client, name="dev-a"):
    client.post("/auth/dev/login", data={"login": name}, headers=ORIGIN)


def _create(client, env, **form):
    res = client.post(
        "/analyses",
        data={"repo_url": REPO, "csrf_token": _session(env)["csrf"], **form},
        headers=ORIGIN,
    )
    assert res.status_code == 303
    env.delete("rl:submit:" + _session(env)["uid"])
    return res.headers["location"].rsplit("/", 1)[1]


def _fetched(env, job_id, commit=COMMIT):
    """What the fetcher does after the checkout."""
    env.hset(f"analysis:{job_id}", mapping={"status": "fetched", "commit": commit})
    payload = json.dumps({"id": job_id, "tools": ["semgrep"]})
    env.rpush(dispatch.FETCHED_QUEUE, payload)
    return payload


def _scanned(client, env, job_id, findings=None, **extra):
    """What the worker does, then a page view so the history stores the result."""
    findings = (
        findings
        if findings is not None
        else [{"rule": "r1", "tool": "semgrep", "severity": "high", "file": "a.py", "line": 3}]
    )
    env.set(f"analysis:{job_id}:findings", json.dumps(findings))
    env.hset(
        f"analysis:{job_id}",
        mapping={"status": "completed", "tools_run": "semgrep", "files_total": "7",
                 "findings_high": "1", "findings_medium": "0", "findings_low": "0",
                 "findings_total": "1", **extra},
    )  # fmt: skip
    assert client.get(f"/analyses/{job_id}").status_code == 200


def _first_scan(client, env, **extra):
    _login(client)
    first = _create(client, env)
    _fetched(env, first)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"
    env.delete(dispatch.SCAN_QUEUE)
    _scanned(client, env, first, **extra)
    return first


def test_a_new_commit_goes_to_the_worker(client, env):
    _login(client)
    job_id = _create(client, env)
    payload = _fetched(env, job_id)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"
    assert env.lrange(dispatch.SCAN_QUEUE, 0, -1) == [payload]
    assert env.llen(dispatch.DISPATCHING) == 0


def test_the_same_commit_takes_the_earlier_results(client, env):
    first = _first_scan(client, env)
    second = _create(client, env)
    _fetched(env, second)
    assert dispatch.dispatch_one(env, timeout=0.1) == "reused"
    assert env.llen(dispatch.SCAN_QUEUE) == 0  # the worker never sees it
    assert json.loads(env.lpop(dispatch.CLEANUP_QUEUE)) == {"id": second}  # checkout deleted
    page = client.get(f"/analyses/{second}")
    assert "the code was not scanned again" in page.text
    assert f"/analyses/{first}" in page.text
    stored = history.load_findings(env, second)
    assert [f["rule"] for f in stored] == ["r1"]
    scan = history.get_scan(env, _session(env)["uid"], second)
    assert scan["status"] == "completed" and scan["reused_from"] == first
    assert scan["findings_high"] == "1" and scan["files_total"] == "7"


def test_force_scans_again(client, env):
    first = _first_scan(client, env)
    pid = history.get_scan(env, _session(env)["uid"], first)["project"]
    res = client.post(
        f"/projects/{pid}/rescan",
        data={"csrf_token": _session(env)["csrf"], "force": "1"},
        headers=ORIGIN,
    )
    assert res.status_code == 303
    forced = res.headers["location"].rsplit("/", 1)[1]
    assert env.hget(f"analysis:{forced}", "force") == "1"
    _fetched(env, forced)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"


@pytest.mark.parametrize(
    "change",
    [
        {"commit": "b" * 40},  # another commit
        {"tools": "semgrep,bandit"},  # other tools
        {"exclude": "vendor/"},  # other exclusions
        {"scanner_version": "v1.2.4"},  # another release of the scanners
        {"source": "ci"},  # code sent by CI: the commit is only a claim
    ],
)
def test_different_settings_are_scanned(client, env, change):
    _first_scan(client, env)
    second = _create(client, env)
    commit = change.pop("commit", COMMIT)
    if change:
        env.hset(f"analysis:{second}", mapping=change)
    _fetched(env, second, commit)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"


def test_partial_results_are_not_reused(client, env):
    _first_scan(client, env, warnings="bandit: timed out")
    second = _create(client, env)
    _fetched(env, second)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"


def test_development_builds_never_reuse(client, env, monkeypatch):
    monkeypatch.setattr(web, "app_version", lambda: "dev")
    _first_scan(client, env)
    second = _create(client, env)
    _fetched(env, second)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"


def test_a_failure_while_deciding_still_scans(client, env, monkeypatch):
    _login(client)
    job_id = _create(client, env)
    _fetched(env, job_id)

    def broken(*_):
        raise RuntimeError("database locked")

    monkeypatch.setattr(dispatch, "find_earlier", broken)
    assert dispatch.dispatch_one(env, timeout=0.1) == "scan"


def test_jobs_left_mid_decision_are_put_back(env):
    env.rpush(dispatch.DISPATCHING, '{"id": "x"}')
    dispatch.recover(env)
    assert env.lrange(dispatch.FETCHED_QUEUE, 0, -1) == ['{"id": "x"}']
    assert env.llen(dispatch.DISPATCHING) == 0


def test_malformed_jobs_are_dropped(env):
    env.rpush(dispatch.FETCHED_QUEUE, "not json")
    assert dispatch.dispatch_one(env, timeout=0.1) == "dropped"
    assert env.llen(dispatch.SCAN_QUEUE) == 0 and env.llen(dispatch.DISPATCHING) == 0


def test_a_job_that_could_not_be_handed_over_is_not_left_stuck(client, env, monkeypatch):
    _login(client)
    job_id = _create(client, env)
    payload = _fetched(env, job_id)
    real = dispatch.SCAN_QUEUE
    monkeypatch.setattr(dispatch, "SCAN_QUEUE", "analysis:scan:broken")
    original_rpush = env.rpush

    def failing(name, *values):
        if name == "analysis:scan:broken":
            raise RuntimeError("redis refused")
        return original_rpush(name, *values)

    monkeypatch.setattr(env, "rpush", failing)
    state = {"recovered": True}
    assert dispatch.tick(lambda: env, state) is False
    assert env.lrange(dispatch.DISPATCHING, 0, -1) == [payload]  # left there by the failure
    monkeypatch.setattr(env, "rpush", original_rpush)
    monkeypatch.setattr(dispatch, "SCAN_QUEUE", real)
    assert dispatch.tick(lambda: env, state) is True  # puts it back, then decides it
    assert env.lrange(real, 0, -1) == [payload]
    assert env.llen(dispatch.DISPATCHING) == 0


def test_a_job_already_decided_is_not_scanned_again(client, env):
    first = _first_scan(client, env)
    second = _create(client, env)
    payload = _fetched(env, second)
    assert dispatch.dispatch_one(env, timeout=0.1) == "reused"
    env.lpop(dispatch.CLEANUP_QUEUE)
    # The API stopped before removing it from the list: after the restart it comes back.
    env.rpush(dispatch.DISPATCHING, payload)
    dispatch.recover(env)
    assert dispatch.dispatch_one(env, timeout=0.1) == "skipped"
    assert env.llen(dispatch.SCAN_QUEUE) == 0
    assert env.hget(f"analysis:{second}", "status") == "completed"  # not overwritten
    assert first != second


def test_a_job_whose_scan_expired_is_not_scanned(env):
    payload = json.dumps({"id": "11111111-2222-3333-4444-555555555555"})
    env.rpush(dispatch.FETCHED_QUEUE, payload)
    assert dispatch.dispatch_one(env, timeout=0.1) == "skipped"
    assert env.llen(dispatch.SCAN_QUEUE) == 0
