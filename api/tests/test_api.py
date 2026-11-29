import json
import time

import pytest
from fastapi.testclient import TestClient

from app import web
from app.main import app
from app.redis_client import get_redis

ORIGIN = {"Origin": "http://testserver"}


def _login(client, name="dev-a"):
    return client.post("/auth/dev/login", data={"login": name}, headers=ORIGIN)


def _csrf(env):
    keys = env.keys("session:*")
    assert len(keys) == 1
    return env.hget(keys[0], "csrf")


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_security_headers(client):
    res = client.get("/login")
    assert "default-src 'none'" in res.headers["content-security-policy"]
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["cache-control"] == "no-store"


def test_version_is_shown_next_to_the_app_name(client, monkeypatch):
    monkeypatch.setenv("APP_VERSION", "v1.2.3")
    assert "v1.2.3" in client.get("/login").text
    monkeypatch.setenv("APP_VERSION", "<b>x</b>")  # not a plausible version: ignored
    page = client.get("/login").text
    assert "<b>x</b>" not in page and "dev" in page
    monkeypatch.delenv("APP_VERSION")
    assert "dev" in client.get("/login").text


def test_logo_and_favicons_are_served(client):
    page = client.get("/login").text
    assert 'src="/static/logo.svg"' in page and 'href="/static/favicon.svg"' in page
    for path in ("/favicon.ico", "/static/favicon.svg", "/static/apple-touch-icon.png"):
        assert client.get(path).status_code == 200, path
    assert client.get("/favicon.ico").headers["content-type"] == "image/x-icon"


def test_dashboard_requires_login(client):
    res = client.get("/")
    assert res.status_code == 303
    assert res.headers["location"] == "/login"


def test_api_requires_login_with_401(client):
    res = client.get("/api/analyses/11111111-1111-1111-1111-111111111111")
    assert res.status_code == 401


def test_create_analysis_enqueues_job(client, env):
    _login(client)
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    assert res.status_code == 303
    job = json.loads(env.lpop("analysis:jobs"))
    assert res.headers["location"] == f"/analyses/{job['id']}"
    assert env.hget(f"analysis:{job['id']}", "status") == "queued"
    assert client.get(res.headers["location"]).status_code == 200


def test_create_analysis_needs_valid_csrf(client, env):
    _login(client)
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": "wrong"},
        headers=ORIGIN,
    )
    assert res.status_code == 403
    assert env.llen("analysis:jobs") == 0


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/owner/repo",
        "https://evil.example/owner/repo",
        "https://user:pw@github.com/owner/repo",
        "https://github.com:8443/owner/repo",
        "https://github.com/owner/repo?x=1",
        "https://github.com/owner",
        "https://127.0.0.1/owner/repo",
        "file:///etc/passwd",
    ],
)
def test_rejects_unsafe_urls(client, env, url):
    _login(client)
    res = client.post("/analyses", data={"repo_url": url, "csrf_token": _csrf(env)}, headers=ORIGIN)
    assert res.status_code == 422
    assert env.llen("analysis:jobs") == 0


def test_users_cannot_see_each_others_analyses(client, env):
    _login(client, "dev-a")
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    path = res.headers["location"]
    other = TestClient(app, follow_redirects=False)
    assert _login(other, "dev-b").status_code == 303
    assert other.get(path).status_code == 404
    assert other.get("/api" + path).status_code == 404


def test_findings_are_shown_and_filterable(client, env):
    _login(client)
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    path = res.headers["location"]
    job_id = path.rsplit("/", 1)[1]
    findings = [
        {"rule": "r1", "severity": "high", "file": "<b>x.py</b>", "line": 1, "cwe": None,
         "message": "m1", "category": "security", "end_line": 1},
        {"rule": "r2", "severity": "low", "file": "y.py", "line": 2, "cwe": None,
         "message": "m2", "category": "security", "end_line": 2},
    ]  # fmt: skip
    env.set(f"analysis:{job_id}:findings", json.dumps(findings))
    env.hset(
        f"analysis:{job_id}",
        mapping={
            "status": "completed",
            "findings_high": 1,
            "findings_medium": 0,
            "findings_low": 1,
        },
    )
    page = client.get(path).text
    assert _row("r1") in page and _row("r2") in page
    assert "<b>x.py</b>" not in page  # untrusted file names are escaped
    assert _row("r2") not in client.get(path + "?severity=high").text
    assert client.get("/api" + path + "/findings").json()[0]["rule"] == "r1"


def _row(rule):
    """How a finding's rule is written inside a result row (the rule drop-down lists every rule)."""
    return f'<span class="mono">{rule}</span>'


def _completed_with(client, env, count):
    _login(client)
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    path = res.headers["location"]
    job_id = path.rsplit("/", 1)[1]
    findings = [
        {"rule": f"rule{i:03d}", "severity": "low", "file": "a.py", "line": i, "cwe": None,
         "message": "m", "category": "security", "end_line": i}
        for i in range(count)
    ]  # fmt: skip
    env.set(f"analysis:{job_id}:findings", json.dumps(findings))
    env.hset(
        f"analysis:{job_id}",
        mapping={"status": "completed", "findings_high": 0, "findings_medium": 0,
                 "findings_low": count},
    )  # fmt: skip
    return path


def test_results_are_paginated(client, env):
    path = _completed_with(client, env, 60)
    first = client.get(path).text  # default: 25 per page
    assert _row("rule000") in first and _row("rule024") in first and _row("rule025") not in first
    assert "Rows 1–25 of 60" in first
    second = client.get(path + "?page=3").text
    assert _row("rule050") in second and _row("rule059") in second and _row("rule049") not in second
    assert "Rows 51–60 of 60" in second
    ten = client.get(path + "?per_page=10&page=2").text
    assert _row("rule010") in ten and _row("rule019") in ten and _row("rule009") not in ten
    assert "per_page=10" in ten  # the page size is kept in the links


def test_pagination_ignores_invalid_values(client, env):
    path = _completed_with(client, env, 60)
    bad = ("?page=abc", "?page=-4", "?page=0", "?per_page=7", "?per_page=x", "?per_page=100000")
    for query in bad:
        res = client.get(path + query)
        assert res.status_code == 200, query
    assert "Rows 1–25 of 60" in client.get(path + "?per_page=7").text
    assert "Rows 51–60 of 60" in client.get(path + "?page=999").text
    assert "Rows 1–60 of 60" in client.get(path + "?per_page=100").text


def _create(client, env):
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    return res.headers["location"].rsplit("/", 1)[1]


def test_delete_finished_analysis(client, env):
    _login(client)
    job_id = _create(client, env)
    env.hset(f"analysis:{job_id}", "status", "completed")
    env.set(f"analysis:{job_id}:findings", "[]")
    data = {"csrf_token": _csrf(env)}
    asked = client.post(f"/analyses/{job_id}/delete", data=data, headers=ORIGIN)
    assert asked.status_code == 200  # the question, not the deletion
    assert "cannot be undone" in asked.text
    assert 'name="confirm" value="yes"' in asked.text
    assert env.exists(f"analysis:{job_id}")
    res = client.post(f"/analyses/{job_id}/delete", data={**data, "confirm": "yes"}, headers=ORIGIN)
    assert res.status_code == 303
    assert not env.exists(f"analysis:{job_id}", f"analysis:{job_id}:findings")
    assert client.get(f"/analyses/{job_id}").status_code == 404


def test_cannot_delete_running_analysis(client, env):
    _login(client)
    job_id = _create(client, env)
    res = client.post(f"/analyses/{job_id}/delete", data={"csrf_token": _csrf(env)}, headers=ORIGIN)
    assert res.status_code == 409
    assert env.exists(f"analysis:{job_id}")


def test_delete_requires_csrf_and_ownership(client, env):
    _login(client, "dev-a")
    job_id = _create(client, env)
    env.hset(f"analysis:{job_id}", "status", "completed")
    bad = client.post(f"/analyses/{job_id}/delete", data={"csrf_token": "wrong"}, headers=ORIGIN)
    assert bad.status_code == 403
    other = TestClient(app, follow_redirects=False)
    _login(other, "dev-b")
    sess_keys = [k for k in env.keys("session:*") if env.hget(k, "login") == "dev-b"]
    token = env.hget(sess_keys[0], "csrf")
    res = other.post(f"/analyses/{job_id}/delete", data={"csrf_token": token}, headers=ORIGIN)
    assert res.status_code == 404
    assert env.exists(f"analysis:{job_id}")


def test_clear_finished_keeps_active(client, env):
    _login(client)
    done, active = _create(client, env), _create(client, env)
    env.hset(f"analysis:{done}", "status", "failed")
    data = {"csrf_token": _csrf(env)}
    asked = client.post("/clear-finished", data=data, headers=ORIGIN)
    assert asked.status_code == 200
    assert "Delete 1 finished scan" in asked.text
    assert env.exists(f"analysis:{done}")
    res = client.post("/clear-finished", data={**data, "confirm": "yes"}, headers=ORIGIN)
    assert res.status_code == 303
    assert not env.exists(f"analysis:{done}")
    assert env.exists(f"analysis:{active}")


def test_codeberg_urls_are_accepted(client, env):
    _login(client)
    res = client.post(
        "/analyses",
        data={"repo_url": "https://codeberg.org/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    assert res.status_code == 303
    assert env.llen("analysis:jobs") == 1


def test_redis_client_uses_the_service_credentials(monkeypatch):
    # Each service connects to Redis as its own ACL user (SEC-001).
    secret = "x" * 20
    monkeypatch.setenv("REDIS_USERNAME", "api")
    monkeypatch.setenv("REDIS_PASSWORD", secret)
    get_redis.cache_clear()
    try:
        kwargs = get_redis().connection_pool.connection_kwargs
        assert kwargs["username"] == "api"
        assert kwargs["password"] == secret
    finally:
        get_redis.cache_clear()


# --- SEC-010: capacity limits --------------------------------------------------------------------


def _post_analysis(client, env):
    return client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )


def test_user_cannot_have_more_than_two_active_analyses(client, env):
    _login(client)
    assert _post_analysis(client, env).status_code == 303
    assert _post_analysis(client, env).status_code == 303
    res = _post_analysis(client, env)
    assert res.status_code == 429
    assert res.headers["retry-after"] == "60"
    assert env.llen("analysis:jobs") == 2
    # A refused request must not use up the hourly submission budget.
    assert int(env.get(env.keys("rl:submit:*")[0])) == 2


def test_finished_analysis_frees_a_slot(client, env):
    _login(client)
    first = _create(client, env)
    _create(client, env)
    assert _post_analysis(client, env).status_code == 429
    env.hset(f"analysis:{first}", "status", "completed")
    assert _post_analysis(client, env).status_code == 303


def test_stuck_jobs_do_not_block_the_user_forever(client, env):
    _login(client)
    ids = [_create(client, env), _create(client, env)]
    assert _post_analysis(client, env).status_code == 429
    too_old = int(time.time()) - web.ACTIVE_MAX_AGE_SECONDS - 60
    for job_id in ids:
        env.hset(f"analysis:{job_id}", "created", str(too_old))
    assert _post_analysis(client, env).status_code == 303


def test_global_queue_limit(client, env, monkeypatch):
    monkeypatch.setattr(web, "MAX_QUEUED_TOTAL", 3)
    _login(client)
    env.rpush("analysis:jobs", "{}")  # someone else's jobs
    env.rpush("analysis:scan", "{}")
    assert _post_analysis(client, env).status_code == 303  # 2 waiting, one slot left
    res = _post_analysis(client, env)
    assert res.status_code == 503
    assert res.headers["retry-after"] == "120"
    assert env.llen("analysis:jobs") == 2  # nothing was added by the refused request


# --- sign-in with the fake development login ------------------------------------------------------


def test_login_and_logout(client, env):
    res = _login(client)
    assert res.status_code == 303
    assert "httponly" in res.headers["set-cookie"].lower()
    assert client.get("/").status_code == 200
    out = client.post("/logout", data={"csrf_token": _csrf(env)}, headers=ORIGIN)
    assert out.status_code == 303
    assert client.get("/").status_code == 303


def test_cross_origin_post_is_rejected(client):
    res = client.post(
        "/auth/dev/login", data={"login": "dev-a"}, headers={"Origin": "https://evil.example"}
    )
    assert res.status_code == 403


def test_post_without_origin_is_rejected(client):
    assert client.post("/auth/dev/login", data={"login": "dev-a"}).status_code == 403


@pytest.mark.parametrize("name", ["admin", "dev-", "dev-UPPER!", "dev-" + "x" * 30, "octocat"])
def test_dev_login_accepts_only_dev_names(client, env, name):
    res = _login(client, name)
    assert res.status_code in (422, 400)
    assert not env.keys("session:*")


def test_dev_users_are_separate_accounts(client, env):
    _login(client, "dev-a")
    other = TestClient(app, follow_redirects=False)
    _login(other, "dev-b")
    logins = sorted(env.hget(k, "login") for k in env.keys("session:*"))
    assert logins == ["dev-a", "dev-b"]
    assert len({env.hget(k, "uid") for k in env.keys("session:*")}) == 2
    assert all(int(env.hget(k, "gid")) < 0 for k in env.keys("session:*"))  # never a GitHub id


def _scan_with(client, env, findings):
    path = _completed_with(client, env, 0)
    job_id = path.rsplit("/", 1)[1]
    full = [
        {"cwe": None, "message": f"msg {f['rule']}", "category": "security", "end_line": f["line"],
         "tool": "semgrep:python", **f}
        for f in findings
    ]  # fmt: skip
    env.set(f"analysis:{job_id}:findings", json.dumps(full))
    return path


def test_the_scan_page_filters_by_file_tool_and_rule(client, env):
    path = _scan_with(client, env, [
        {"rule": "r-web", "severity": "high", "file": "api/web.py", "line": 1},
        {"rule": "r-sh", "severity": "low", "file": "deploy/run.sh", "line": 2,
         "tool": "bandit:python"},
    ])  # fmt: skip
    assert _row("r-sh") not in client.get(path + "?file=API/").text
    assert _row("r-web") not in client.get(path + "?path=deploy/run.sh").text
    assert _row("r-web") not in client.get(path + "?tool=bandit:python").text
    assert _row("r-sh") not in client.get(path + "?rule=r-web&severity=high").text
    assert "No issues found" in client.get(path + "?file=nothing-like-this").text
    assert client.get(path + "?tool=<x>&group=evil&rule=%00").status_code == 200


def test_the_scan_page_groups_by_file_and_by_rule(client, env):
    path = _scan_with(client, env, [
        {"rule": "r1", "severity": "low", "file": "b.py", "line": 5},
        {"rule": "r1", "severity": "high", "file": "a.py", "line": 7},
        {"rule": "r2", "severity": "low", "file": "a.py", "line": 9},
    ])  # fmt: skip
    page = client.get(path + "?group=file").text
    assert page.index("a.py") < page.index("b.py")  # the group with the high issue comes first
    assert "All issues in this file" in page and "path=a.py" in page
    assert "Groups 1–2 of 2" in page and "line 7" in page
    by_rule = client.get(path + "?group=rule").text
    assert "All issues of this rule" in by_rule and "rule=r1" in by_rule
    assert "a.py:7" in by_rule  # grouped by rule the file name is shown again


def test_filters_survive_paging_and_the_form(client, env):
    path = _scan_with(client, env, [
        {"rule": f"r{i}", "severity": "low", "file": "src/a.py", "line": i} for i in range(30)
    ])  # fmt: skip
    page = client.get(path + "?file=src&per_page=10").text
    assert "file=src" in page and "per_page=10" in page
    assert 'name="file" value="src"' in page
