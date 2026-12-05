import json
import uuid

from app import access, store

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
    assert listing.count('class="pname"') == 2  # two projects, not three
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
    # The project link, not the repository name: "owner/repo" is also in the form placeholder.
    assert f"/projects/{pid}" not in other.get("/projects").text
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
    assert "Running Opengrep" in page and 'role="status"' in page
    env.hset(f"analysis:{job}", "status", "completed")
    assert "Running Opengrep" not in client.get(f"/analyses/{job}").text


def _csrf_of(env, uid):
    for key in env.keys("session:*"):
        if env.hget(key, "uid") == uid:
            return env.hget(key, "csrf")
    raise AssertionError("no session")


def _rescan(client, env, uid, pid, token=None):
    token = token or _csrf_of(env, uid)
    return client.post(f"/projects/{pid}/rescan", data={"csrf_token": token}, headers=ORIGIN)


def test_rescan_queues_a_new_scan_of_the_same_repository(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    pid = store.project_id("https://github.com/owner/repo")
    assert "Rescan" in client.get(f"/projects/{pid}").text

    res = _rescan(client, env, uid, pid)
    assert res.status_code == 303 and res.headers["location"].startswith("/analyses/")
    job = json.loads(env.lpop("analysis:jobs"))
    assert job["repo_url"] == "https://github.com/owner/repo"
    assert env.hget(f"analysis:{job['id']}", "owner") == uid
    assert len(store.project_analyses(env, pid)) == 2
    from app import events

    created = events.recent(kind="scan.created")[0]
    assert created and created[0]["actor"] == "dev-a"


def test_rescan_is_replaced_by_a_link_while_a_scan_is_running(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [], status="running")
    page = client.get(f"/projects/{store.project_id('https://github.com/owner/repo')}").text
    assert "Rescan" not in page and "A scan is in progress" in page


def test_rescan_needs_csrf_login_and_ownership(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    pid = store.project_id("https://github.com/owner/repo")
    assert _rescan(client, env, uid, pid, token="wrong").status_code == 403
    assert env.llen("analysis:jobs") == 0

    other = type(client)(client.app, follow_redirects=False)
    _login(other, "dev-b")
    other_uid = next(env.hget(k, "uid") for k in env.keys("session:*") if env.hget(k, "uid") != uid)
    assert _rescan(other, env, other_uid, pid).status_code == 404
    assert _rescan(client, env, uid, "zzzz").status_code == 404
    assert env.llen("analysis:jobs") == 0

    anonymous = type(client)(client.app, follow_redirects=False)
    res = anonymous.post(f"/projects/{pid}/rescan", data={"csrf_token": "x"}, headers=ORIGIN)
    assert res.status_code == 303 and env.llen("analysis:jobs") == 0


def test_rescan_obeys_the_same_limits_as_a_new_analysis(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    pid = store.project_id("https://github.com/owner/repo")
    assert _rescan(client, env, uid, pid).status_code == 303
    assert _rescan(client, env, uid, pid).status_code == 303
    res = _rescan(client, env, uid, pid)  # third in a row: two are already queued
    assert res.status_code == 429 and "Retry-After" in res.headers
    assert "already have" in res.text and env.llen("analysis:jobs") == 2
    from app import events

    assert events.recent(kind="scan.refused")[0][0]["level"] == "warning"


def _queued_job(env):
    return json.loads(env.lpop("analysis:jobs"))


def _scan_form(client, env, **fields):
    data = {"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf_of(env, _uid(env))}
    return client.post("/analyses", data={**data, **fields}, headers=ORIGIN)


def _project_scan(client, env, pid, **fields):
    data = {"csrf_token": _csrf_of(env, _uid(env)), **fields}
    return client.post(f"/projects/{pid}/scan", data=data, headers=ORIGIN)


def test_the_form_offers_every_tool_with_its_languages_and_purpose(client, env):
    _login(client)
    _seed(env, _uid(env), "https://github.com/owner/repo", 1000, [])
    page = client.get(f"/projects/{store.project_id('https://github.com/owner/repo')}/scan").text
    for item in (
        "semgrep:python",
        "semgrep:secrets",
        "gitleaks:secrets",
        "bandit:python",
        "cppcheck:c-cpp",
    ):
        assert f'value="{item}"' in page
    assert "C, C++" in page and "Bugs, undefined behavior" in page
    assert 'value="bandit:python">' in page  # offered, but not ticked by default
    assert 'value="semgrep:python" checked>' in page


def test_a_scan_uses_the_tools_chosen_in_the_form(client, env):
    _login(client)
    res = _scan_form(client, env, tools_form="1", tools=["semgrep:python", "cppcheck:c-cpp"])
    assert res.status_code == 303
    job = _queued_job(env)
    assert job["tools"] == ["semgrep:python", "cppcheck:c-cpp"]
    assert env.hget(f"analysis:{job['id']}", "tools") == "semgrep:python,cppcheck:c-cpp"


def test_a_form_without_the_tools_field_gets_the_defaults(client, env):
    _login(client)
    assert _scan_form(client, env).status_code == 303
    assert set(_queued_job(env)["tools"]) == {
        "semgrep:python", "semgrep:javascript", "semgrep:cpp", "semgrep:secrets",
        "semgrep:tob-python", "semgrep:tob-js", "semgrep:tob-go", "semgrep:tob-ruby",
        "semgrep:tob-jvm", "semgrep:tob-swift", "semgrep:tob-config", "semgrep:tob-iac",
        "semgrep:tob-generic", "gitleaks:secrets", "cppcheck:c-cpp",
    }  # fmt: skip


def test_an_empty_or_unknown_selection_is_refused_and_nothing_is_queued(client, env):
    _login(client)
    res = _scan_form(client, env, tools_form="1")
    assert res.status_code == 422 and "Select at least one tool." in res.text
    res = _scan_form(client, env, tools_form="1", tools=["semgrep:python", "../etc"])
    assert res.status_code == 422 and "Unknown tool selected." in res.text
    assert env.llen("analysis:jobs") == 0


def test_rescan_repeats_the_tools_of_the_last_scan(client, env):
    _login(client)
    uid = _uid(env)
    job_id = _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    env.hset(f"analysis:{job_id}", "tools", "semgrep:python")
    pid = store.project_id("https://github.com/owner/repo")
    assert _rescan(client, env, uid, pid).status_code == 303
    assert _queued_job(env)["tools"] == ["semgrep:python"]


def _tooled(rule, tool, file="a.py"):
    return {**_finding(rule, file=file), "tool": tool}


def test_scans_with_different_tools_are_compared_only_on_the_tools_they_share(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    old = _seed(env, uid, repo, 1000, [_tooled("py-rule", "semgrep:python"),
                                       _tooled("cpp-rule", "cppcheck:c-cpp", "b.c")])  # fmt: skip
    new = _seed(env, uid, repo, 2000, [_tooled("py-rule", "semgrep:python")])
    env.hset(f"analysis:{old}", "tools_run", "semgrep:python,cppcheck:c-cpp")
    env.hset(f"analysis:{new}", "tools_run", "semgrep:python")
    page = client.get(f"/projects/{store.project_id(repo)}").text
    assert "0</strong> resolved" in page and "cpp-rule" not in page
    assert "Not compared" in page and "cppcheck · C / C++" in page


def test_scans_with_the_same_tools_are_compared_as_before(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    old = _seed(env, uid, repo, 1000, [_tooled("gone", "semgrep:python")])
    new = _seed(env, uid, repo, 2000, [])
    for job in (old, new):
        env.hset(f"analysis:{job}", "tools_run", "semgrep:python")
    page = client.get(f"/projects/{store.project_id(repo)}").text
    assert "1</strong> resolved" in page and "Not compared" not in page


def test_the_change_in_counts_is_not_shown_when_the_tools_differ(env):
    repo = "https://github.com/owner/repo"

    def delta(uid, newer_tools):
        # Finished scans are stored once and never change, so each case has its own user.
        a = _seed(env, uid, repo, 1000, [_finding("r", severity="high")])
        b = _seed(env, uid, repo, 2000, [])
        env.hset(f"analysis:{a}", "tools_run", "semgrep:python,cppcheck:c-cpp")
        env.hset(f"analysis:{b}", "tools_run", newer_tools)
        visible = access.visible(env, {"uid": uid, "login": "dev-x"})
        return store.list_projects(env, uid, visible)[0]["delta"]

    assert delta("u1", "semgrep:python") is None
    assert delta("u2", "semgrep:python,cppcheck:c-cpp")["high"] == -1


def test_the_result_page_lists_the_tools_that_ran_and_the_ones_that_did_not(client, env):
    _login(client)
    uid = _uid(env)
    job = _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    env.hset(
        f"analysis:{job}",
        mapping={
            "tools_run": "semgrep:python",
            "tools_skipped": "cppcheck:c-cpp=no matching files",
            "files_total": "1",
            "files_supported": "1",
            "languages": "Python:1",
        },
    )
    page = client.get(f"/analyses/{job}").text
    assert "Opengrep · Python" in page and "cppcheck · C / C++ (no matching files)" in page


def test_the_list_shows_the_name_and_the_full_address_is_on_the_project_page(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/alpha", 1000, [])
    _seed(env, uid, "https://github.com/one/same", 2000, [])
    _seed(env, uid, "https://github.com/two/same", 3000, [])

    listing = client.get("/projects").text
    assert ">alpha</a>" in listing  # the name, not github.com/owner/alpha
    assert ">one/same</a>" in listing and ">two/same</a>" in listing  # a shared name gets its owner
    assert ">github.com/owner/alpha</a>" not in listing
    pid = store.project_id("https://github.com/owner/alpha")
    page = client.get(f"/projects/{pid}").text
    assert '<h1 class="repo">alpha</h1>' in page  # the title is the name too
    assert "github.com/owner/alpha" in page  # the full address stays in the details
    assert "<title>alpha · CodeCek</title>" in page


def test_the_scan_form_takes_paths_to_leave_out(client, env):
    _login(client)
    res = _scan_form(client, env, exclude="# generated\n*.cpp\nlib/\n*.cpp")
    assert res.status_code == 303
    pid = store.project_id("https://github.com/owner/repo")
    assert 'name="exclude"' in client.get(f"/projects/{pid}/scan").text
    job = _queued_job(env)
    assert job["exclude"] == ["*.cpp", "lib/"]
    assert env.hget(f"analysis:{job['id']}", "exclude") == "*.cpp\nlib/"
    page = client.get(f"/analyses/{job['id']}").text
    assert "Left out of this scan" in page and "<code>lib/</code>" in page


def test_a_bad_path_pattern_is_refused_and_kept_in_the_form(client, env):
    _login(client)
    _seed(env, _uid(env), "https://github.com/owner/repo", 1000, [])
    pid = store.project_id("https://github.com/owner/repo")
    res = _project_scan(client, env, pid, tools=["semgrep:python"], exclude="ok/\n../etc")
    assert res.status_code == 422
    assert "Line 2" in res.text and "../etc" in res.text
    assert env.llen("analysis:jobs") == 0


def test_a_scan_without_paths_has_no_exclude_field(client, env):
    _login(client)
    _scan_form(client, env)
    job = _queued_job(env)
    assert "exclude" not in job
    assert env.hget(f"analysis:{job['id']}", "exclude") is None


def _set_exclusions(client, env, pid, text):
    data = {"csrf_token": _csrf_of(env, _uid(env)), "patterns": text}
    return client.post(f"/projects/{pid}/exclusions", data=data, headers=ORIGIN)


def test_the_owner_sets_the_paths_every_scan_of_the_project_leaves_out(client, env, monkeypatch):
    monkeypatch.setattr("app.web.MAX_ACTIVE_PER_USER", 10)  # three scans in a row here
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    _seed(env, uid, repo, 1000, [_finding("r1")])
    pid = store.project_id(repo)
    res = _set_exclusions(client, env, pid, "vendor/\n*.min.js")
    assert res.status_code == 303
    assert "vendor/" in client.get(f"/projects/{pid}/settings").text
    # Rescan and a scan with its own paths: the project's come first, then the scan's.
    assert _rescan(client, env, uid, pid).status_code == 303
    assert _queued_job(env)["exclude"] == ["vendor/", "*.min.js"]
    env.delete(f"rl:submit:{uid}")
    _scan_form(client, env, exclude="docs/\nvendor/")
    assert _queued_job(env)["exclude"] == ["vendor/", "*.min.js", "docs/"]
    assert _set_exclusions(client, env, pid, "").status_code == 303  # clearing the list
    env.delete(f"rl:submit:{uid}")
    _rescan(client, env, uid, pid)
    assert "exclude" not in _queued_job(env)


def test_a_bad_project_list_is_refused(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    _seed(env, uid, repo, 1000, [_finding("r1")])
    pid = store.project_id(repo)
    res = _set_exclusions(client, env, pid, "a/../b")
    assert res.status_code == 422 and "Line 1" in res.text
    res = client.post(f"/projects/{pid}/exclusions", data={"patterns": "x"}, headers=ORIGIN)
    assert res.status_code == 422  # no CSRF token


def test_a_scan_from_the_project_uses_its_form_and_stays_in_the_project(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    _seed(env, uid, repo, 1000, [_finding("r1")])
    pid = store.project_id(repo)
    res = _project_scan(
        client, env, pid, tools=["semgrep:python", "bandit:python"], exclude="docs/", force="1"
    )
    assert res.status_code == 303 and res.headers["location"].startswith("/analyses/")
    job = _queued_job(env)
    assert job["repo_url"] == repo and job["tools"] == ["semgrep:python", "bandit:python"]
    assert job["exclude"] == ["docs/"]
    assert env.hget(f"analysis:{job['id']}", "force") == "1"


def test_a_scan_from_the_project_needs_a_tool_and_the_scanner_role(client, env):
    _login(client)
    _seed(env, _uid(env), "https://github.com/owner/repo", 1000, [])
    pid = store.project_id("https://github.com/owner/repo")
    res = _project_scan(client, env, pid)
    assert res.status_code == 422 and "Select at least one tool." in res.text
    assert env.llen("analysis:jobs") == 0
    other = type(client)(client.app, follow_redirects=False)
    _login(other, "dev-b")
    assert other.get(f"/projects/{pid}/scan").status_code == 404


def test_findings_of_a_project_open_its_last_completed_scan(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    older = _seed(env, uid, repo, 1000, [_finding("r1")])
    newer = _seed(env, uid, repo, 2000, [_finding("r2")])
    _seed(env, uid, repo, 3000, [], status="running")
    pid = store.project_id(repo)
    res = client.get(f"/projects/{pid}/findings")
    assert res.status_code == 303 and res.headers["location"] == f"/analyses/{newer}"
    res = client.get(f"/projects/{pid}/findings", params={"scan": older})
    assert res.headers["location"] == f"/analyses/{older}"
    # Only the project's own scans can be picked.
    res = client.get(f"/projects/{pid}/findings", params={"scan": str(uuid.uuid4())})
    assert res.headers["location"] == f"/analyses/{newer}"
    page = client.get(f"/analyses/{older}").text
    assert 'aria-current="page">Findings</a>' in page and f'value="{newer}"' in page


def test_home_lists_the_projects_and_activity_the_scans(client, env):
    _login(client)
    uid = _uid(env)
    job = _seed(env, uid, "https://github.com/owner/repo", 1000, [_finding("r1")])
    home = client.get("/").text
    assert 'class="pname"' in home and 'name="action" value="scan"' in home
    assert job in client.get("/activity").text


def _set_tools(client, env, pid, **fields):
    data = {"csrf_token": _csrf_of(env, _uid(env)), **fields}
    return client.post(f"/projects/{pid}/tools", data=data, headers=ORIGIN)


def test_the_owner_sets_default_tools_used_by_rescan_and_the_scan_form(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    job = _seed(env, uid, repo, 1000, [_finding("r1")])
    env.hset(f"analysis:{job}", "tools", "semgrep:python")
    pid = store.project_id(repo)
    res = _set_tools(client, env, pid, tools=["gitleaks:secrets", "bandit:python"])
    assert res.status_code == 303 and res.headers["location"].endswith("/settings#tools")
    form = client.get(f"/projects/{pid}/scan").text
    assert "the project&#39;s default tools" in form
    assert 'value="bandit:python" checked>' in form and 'value="semgrep:python">' in form
    assert _rescan(client, env, uid, pid).status_code == 303
    assert _queued_job(env)["tools"] == ["gitleaks:secrets", "bandit:python"]
    # Without a default, Rescan repeats the last scan again.
    assert _set_tools(client, env, pid, clear="1").status_code == 303
    env.delete(f"rl:submit:{uid}")
    env.hset(f"analysis:{job}", "tools", "semgrep:python")
    assert "the tools of the last scan" in client.get(f"/projects/{pid}/scan").text


def test_default_tools_are_validated_and_only_for_owners(client, env):
    _login(client)
    uid = _uid(env)
    _seed(env, uid, "https://github.com/owner/repo", 1000, [])
    pid = store.project_id("https://github.com/owner/repo")
    res = _set_tools(client, env, pid, tools=["../etc"])
    assert res.status_code == 422 and "Unknown tool selected." in res.text
    res = _set_tools(client, env, pid)
    assert res.status_code == 422 and "Select at least one tool." in res.text
    res = client.post(f"/projects/{pid}/tools", data={"tools": "bandit:python"}, headers=ORIGIN)
    assert res.status_code == 422  # no CSRF token
    other = type(client)(client.app, follow_redirects=False)
    _login(other, "dev-b")
    other_csrf = next(
        env.hget(k, "csrf") for k in env.keys("session:*") if env.hget(k, "uid") != uid
    )
    res = other.post(
        f"/projects/{pid}/tools",
        data={"csrf_token": other_csrf, "tools": "bandit:python"},
        headers=ORIGIN,
    )
    assert res.status_code == 404


def test_the_scan_form_can_save_its_tools_as_the_default(client, env):
    _login(client)
    _seed(env, _uid(env), "https://github.com/owner/repo", 1000, [])
    pid = store.project_id("https://github.com/owner/repo")
    res = _project_scan(client, env, pid, tools=["bandit:python"], save_default="1")
    assert res.status_code == 303
    from app import project_tools

    assert project_tools.get(pid) == ["bandit:python"]


def test_findings_can_show_only_what_changed_since_the_previous_scan(client, env):
    _login(client)
    uid = _uid(env)
    repo = "https://github.com/owner/repo"
    oldest = _seed(env, uid, repo, 1000, [_finding("steady-rule"), _finding("gone-rule")])
    newer = _seed(env, uid, repo, 2000, [_finding("steady-rule"), _finding("fresh-rule")])
    page = client.get(f"/analyses/{newer}").text
    assert "New since the previous scan (1)" in page and "Resolved (1)" in page
    page = client.get(f"/analyses/{newer}", params={"changes": "new"}).text
    assert "fresh-rule" in page and "gone-rule" not in page and "steady-rule" not in page
    page = client.get(f"/analyses/{newer}", params={"changes": "resolved"}).text
    assert "gone-rule" in page and "fresh-rule" not in page
    md = client.get(f"/analyses/{newer}/export.md", params={"changes": "new"}).text
    assert "fresh-rule" in md and "steady-rule" not in md and "new since the previous scan" in md
    # The oldest scan has nothing to compare with: the parameter is ignored.
    page = client.get(f"/analyses/{oldest}", params={"changes": "new"}).text
    assert "steady-rule" in page and "gone-rule" in page and "Resolved (" not in page
