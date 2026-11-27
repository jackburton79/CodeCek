import json
import uuid

from app import store

ORIGIN = {"Origin": "http://testserver"}


def _login(client, name="dev-a"):
    return client.post("/auth/dev/login", data={"login": name}, headers=ORIGIN)


def _uid(env):
    keys = env.keys("session:*")
    assert len(keys) == 1
    return env.hget(keys[0], "uid")


def _finding(rule, file="a.py", line=1, severity="low", message="m"):
    return {"rule": rule, "severity": severity, "file": file, "line": line, "cwe": None,
            "message": message, "category": "security", "end_line": line}  # fmt: skip


def _seed(env, uid, repo_url, created, findings, status="completed"):
    job_id = str(uuid.uuid4())
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium", "low")}
    env.hset(
        f"analysis:{job_id}",
        mapping={
            "repo_url": repo_url, "owner": uid, "created": str(created), "status": status,
            "findings_high": counts["high"], "findings_medium": counts["medium"],
            "findings_low": counts["low"],
        },
    )  # fmt: skip
    env.set(f"analysis:{job_id}:findings", json.dumps(findings))
    env.zadd(f"user:{uid}:analyses", {job_id: created})
    return job_id


def test_project_id_ignores_case_slash_and_dot_git():
    base = store.project_id("https://github.com/Owner/Repo")
    assert store.project_id("https://github.com/owner/repo/") == base
    assert store.project_id("https://github.com/owner/repo.git") == base
    assert store.project_id("https://github.com/owner/other") != base


def test_compare_matches_findings_without_looking_at_line_numbers():
    old = [
        _finding("r1", line=3),
        _finding("r2"),
        _finding("r2"),
        _finding("gone", severity="high"),
    ]
    new = [_finding("r1", line=40), _finding("r2"), _finding("fresh", severity="high")]
    diff = store.compare(old, new)
    assert [f["rule"] for f in diff["new"]] == ["fresh"]
    assert sorted(f["rule"] for f in diff["resolved"]) == ["gone", "r2"]
    assert diff["unchanged"] == 2


def test_two_scans_of_one_repository_form_one_project(client, env):
    _login(client)
    uid = _uid(env)
    first = [_finding("r1"), _finding("old-bug", severity="high")]
    second = [_finding("r1"), _finding("new-bug", severity="medium")]
    _seed(env, uid, "https://github.com/Owner/Repo", 1000, first)
    _seed(env, uid, "https://github.com/owner/repo.git", 2000, second)
    _seed(env, uid, "https://github.com/owner/other", 1500, [])

    listing = client.get("/projects").text
    assert listing.count("/projects/") == 2  # two projects, not three
    pid = store.project_id("https://github.com/owner/repo")
    page = client.get(f"/projects/{pid}")
    assert page.status_code == 200
    assert "new-bug" in page.text and "old-bug" in page.text
    assert "1</strong> new" in page.text and "1</strong> resolved" in page.text
    assert "1</strong> unchanged" in page.text


def test_project_needs_two_completed_scans_to_compare(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    _seed(env, uid, "https://github.com/owner/repo", 2000, [], status="running")
    page = client.get(f"/projects/{store.project_id('https://github.com/owner/repo')}").text
    assert "At least two completed scans" in page


def test_projects_are_private_and_the_id_is_validated(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    pid = store.project_id("https://github.com/owner/repo")
    other = type(client)(client.app, follow_redirects=False)
    _login(other, "dev-b")
    assert other.get(f"/projects/{pid}").status_code == 404
    assert "owner/repo" not in other.get("/projects").text
    for bad in ("zzzz", "0" * 16, "../x", "A" * 16):
        assert client.get(f"/projects/{bad}").status_code == 404


def test_projects_require_login(client):
    assert client.get("/projects").status_code == 303
    assert client.get("/projects/" + "0" * 16).status_code == 303


def test_progress_shows_what_the_scan_is_doing():
    now = 10_000
    data = {
        "status": "fetching", "created": str(now - 75), "stage": "clone",
        "stage_started": str(now - 60), "heartbeat": str(now - 1),
        "bytes": str(5 * 1024 * 1024), "files": "120",
    }  # fmt: skip
    info = store.progress(data, now)
    assert info["label"] == "Cloning the repository"
    assert info["detail"] == "5.0 MB downloaded, 120 files"
    assert info["stage_elapsed"] == "1:00" and info["total_elapsed"] == "1:15"
    assert info["alive"] and not info["stalled"]

    running = {
        "status": "running", "created": str(now - 10), "stage": "cppcheck", "stage_index": "2",
        "stage_total": "2", "stage_started": str(now - 5), "heartbeat": str(now),
        "files_supported": "79", "files_total": "102",
    }  # fmt: skip
    info = store.progress(running, now)
    assert info["label"] == "Running cppcheck" and info["step"] == "step 2 of 2"
    assert info["detail"] == "79 of 102 files covered"


def test_progress_flags_a_silent_service_and_waiting_jobs():
    now = 10_000
    stuck = {"status": "running", "created": str(now - 500), "stage": "semgrep",
             "heartbeat": str(now - 90)}  # fmt: skip
    info = store.progress(stuck, now)
    assert info["stalled"] and not info["alive"] and info["last_signal"] == "1:30"
    queued = store.progress({"status": "queued", "created": str(now - 7)}, now)
    assert queued["label"] == "Waiting in the queue" and queued["waiting"]
    assert not queued["stalled"]
    assert store.progress({"status": "completed"}, now) is None
    assert store.progress({"status": "failed", "stage": "clone"}, now) is None


def test_analysis_page_shows_progress_only_while_active(client, env):
    _login(client)
    uid = _uid(env)
    now = int(__import__("time").time())
    job = _seed(env, uid, "https://github.com/owner/repo", now, [], status="running")
    env.hset(f"analysis:{job}", mapping={"stage": "semgrep", "heartbeat": str(now),
                                         "stage_started": str(now)})  # fmt: skip
    page = client.get(f"/analyses/{job}").text
    assert "Running Semgrep" in page and 'role="status"' in page
    env.hset(f"analysis:{job}", "status", "completed")
    assert "Running Semgrep" not in client.get(f"/analyses/{job}").text
