import json
import time

import fakeredis
import pytest
from fastapi.testclient import TestClient

from app import db, web
from app.main import app
from app.redis_client import get_redis
from app.security import hash_password, verify_password

PASSWORD = "correct horse battery"
ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    db.init_db()
    fake = fakeredis.FakeRedis(decode_responses=True)
    app.dependency_overrides[get_redis] = lambda: fake
    yield fake
    app.dependency_overrides.clear()


@pytest.fixture
def client(env):
    return TestClient(app, follow_redirects=False)


def _add_user(email="a@example.com"):
    return db.create_user(email, hash_password(PASSWORD))


def _login(client, email="a@example.com", password=PASSWORD):
    return client.post("/login", data={"email": email, "password": password}, headers=ORIGIN)


def _csrf(env):
    keys = env.keys("session:*")
    assert len(keys) == 1
    return env.hget(keys[0], "csrf")


def test_password_hashing():
    stored = hash_password("s3cret-passphrase")
    assert verify_password("s3cret-passphrase", stored)
    assert not verify_password("wrong", stored)
    assert not verify_password("x", "garbage")


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_security_headers(client):
    res = client.get("/login")
    assert "default-src 'none'" in res.headers["content-security-policy"]
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["cache-control"] == "no-store"


def test_dashboard_requires_login(client):
    res = client.get("/")
    assert res.status_code == 303
    assert res.headers["location"] == "/login"


def test_api_requires_login_with_401(client):
    res = client.get("/api/analyses/11111111-1111-1111-1111-111111111111")
    assert res.status_code == 401


def test_login_success_and_logout(client, env):
    _add_user()
    res = _login(client)
    assert res.status_code == 303
    assert "httponly" in res.headers["set-cookie"].lower()
    assert client.get("/").status_code == 200
    out = client.post("/logout", data={"csrf_token": _csrf(env)}, headers=ORIGIN)
    assert out.status_code == 303
    assert client.get("/").status_code == 303


def test_login_wrong_password_and_unknown_user(client):
    _add_user()
    assert _login(client, password="nope nope nope").status_code == 401
    assert _login(client, email="ghost@example.com").status_code == 401


def test_login_is_rate_limited(client):
    _add_user()
    codes = [_login(client, password="bad bad bad bad").status_code for _ in range(6)]
    assert codes[:5] == [401] * 5
    assert codes[5] == 429


def test_cross_origin_post_is_rejected(client):
    _add_user()
    res = client.post(
        "/login",
        data={"email": "a@example.com", "password": PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert res.status_code == 403


def test_post_without_origin_is_rejected(client):
    assert client.post("/login", data={"email": "a", "password": "b"}).status_code == 403


def test_create_analysis_enqueues_job(client, env):
    _add_user()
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
    _add_user()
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
    _add_user()
    _login(client)
    res = client.post("/analyses", data={"repo_url": url, "csrf_token": _csrf(env)}, headers=ORIGIN)
    assert res.status_code == 422
    assert env.llen("analysis:jobs") == 0


def test_users_cannot_see_each_others_analyses(client, env):
    _add_user("a@example.com")
    _add_user("b@example.com")
    _login(client, "a@example.com")
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    path = res.headers["location"]
    other = TestClient(app, follow_redirects=False)
    assert _login(other, "b@example.com").status_code == 303
    assert other.get(path).status_code == 404
    assert other.get("/api" + path).status_code == 404


def test_findings_are_shown_and_filterable(client, env):
    _add_user()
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
    assert "r1" in page and "r2" in page
    assert "<b>x.py</b>" not in page  # untrusted file names are escaped
    assert "r2" not in client.get(path + "?severity=high").text
    assert client.get("/api" + path + "/findings").json()[0]["rule"] == "r1"


def _completed_with(client, env, count):
    _add_user()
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
    assert "rule000" in first and "rule024" in first and "rule025" not in first
    assert "Righe 1–25 di 60" in first
    second = client.get(path + "?page=3").text
    assert "rule050" in second and "rule059" in second and "rule049" not in second
    assert "Righe 51–60 di 60" in second
    ten = client.get(path + "?per_page=10&page=2").text
    assert "rule010" in ten and "rule019" in ten and "rule009" not in ten
    assert "per_page=10" in ten  # the page size is kept in the links


def test_pagination_ignores_invalid_values(client, env):
    path = _completed_with(client, env, 60)
    bad = ("?page=abc", "?page=-4", "?page=0", "?per_page=7", "?per_page=x", "?per_page=100000")
    for query in bad:
        res = client.get(path + query)
        assert res.status_code == 200, query
    assert "Righe 1–25 di 60" in client.get(path + "?per_page=7").text
    assert "Righe 51–60 di 60" in client.get(path + "?page=999").text
    assert "Righe 1–60 di 60" in client.get(path + "?per_page=100").text


def _create(client, env):
    res = client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )
    return res.headers["location"].rsplit("/", 1)[1]


def test_delete_finished_analysis(client, env):
    _add_user()
    _login(client)
    job_id = _create(client, env)
    env.hset(f"analysis:{job_id}", "status", "completed")
    env.set(f"analysis:{job_id}:findings", "[]")
    res = client.post(f"/analyses/{job_id}/delete", data={"csrf_token": _csrf(env)}, headers=ORIGIN)
    assert res.status_code == 303
    assert not env.exists(f"analysis:{job_id}", f"analysis:{job_id}:findings")
    assert client.get(f"/analyses/{job_id}").status_code == 404


def test_cannot_delete_running_analysis(client, env):
    _add_user()
    _login(client)
    job_id = _create(client, env)
    res = client.post(f"/analyses/{job_id}/delete", data={"csrf_token": _csrf(env)}, headers=ORIGIN)
    assert res.status_code == 409
    assert env.exists(f"analysis:{job_id}")


def test_delete_requires_csrf_and_ownership(client, env):
    _add_user("a@example.com")
    _add_user("b@example.com")
    _login(client, "a@example.com")
    job_id = _create(client, env)
    env.hset(f"analysis:{job_id}", "status", "completed")
    bad = client.post(f"/analyses/{job_id}/delete", data={"csrf_token": "wrong"}, headers=ORIGIN)
    assert bad.status_code == 403
    other = TestClient(app, follow_redirects=False)
    _login(other, "b@example.com")
    sess_keys = [k for k in env.keys("session:*") if env.hget(k, "email") == "b@example.com"]
    token = env.hget(sess_keys[0], "csrf")
    res = other.post(f"/analyses/{job_id}/delete", data={"csrf_token": token}, headers=ORIGIN)
    assert res.status_code == 404
    assert env.exists(f"analysis:{job_id}")


def test_clear_finished_keeps_active(client, env):
    _add_user()
    _login(client)
    done, active = _create(client, env), _create(client, env)
    env.hset(f"analysis:{done}", "status", "failed")
    res = client.post("/clear-finished", data={"csrf_token": _csrf(env)}, headers=ORIGIN)
    assert res.status_code == 303
    assert not env.exists(f"analysis:{done}")
    assert env.exists(f"analysis:{active}")


def test_codeberg_urls_are_accepted(client, env):
    _add_user()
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


def test_successful_logins_do_not_use_up_the_ip_budget(client, monkeypatch):
    # Many legitimate users can share one address (SEC-003): only failures count.
    monkeypatch.setattr(web, "LOGIN_IP_LIMIT", 3)
    _add_user()
    assert [_login(client).status_code for _ in range(6)] == [303] * 6


def test_failed_logins_from_one_address_are_limited(client, monkeypatch):
    monkeypatch.setattr(web, "LOGIN_IP_LIMIT", 3)
    monkeypatch.setattr(web, "LOGIN_EMAIL_LIMIT", 100)
    _add_user()
    codes = [
        _login(client, email=f"user{i}@example.com", password="bad bad bad bad").status_code
        for i in range(5)
    ]
    assert codes == [401, 401, 401, 429, 429]


def test_rate_limit_counters_always_expire(client, env):
    _add_user()
    _login(client, password="bad bad bad bad")
    keys = env.keys("rl:login:*")
    assert len(keys) == 2
    assert all(0 < env.ttl(key) <= web.LOGIN_WINDOW_SECONDS for key in keys)


# --- SEC-010: capacity limits --------------------------------------------------------------------


def _post_analysis(client, env):
    return client.post(
        "/analyses",
        data={"repo_url": "https://github.com/owner/repo", "csrf_token": _csrf(env)},
        headers=ORIGIN,
    )


def test_user_cannot_have_more_than_two_active_analyses(client, env):
    _add_user()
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
    _add_user()
    _login(client)
    first = _create(client, env)
    _create(client, env)
    assert _post_analysis(client, env).status_code == 429
    env.hset(f"analysis:{first}", "status", "completed")
    assert _post_analysis(client, env).status_code == 303


def test_stuck_jobs_do_not_block_the_user_forever(client, env):
    _add_user()
    _login(client)
    ids = [_create(client, env), _create(client, env)]
    assert _post_analysis(client, env).status_code == 429
    too_old = int(time.time()) - web.ACTIVE_MAX_AGE_SECONDS - 60
    for job_id in ids:
        env.hset(f"analysis:{job_id}", "created", str(too_old))
    assert _post_analysis(client, env).status_code == 303


def test_global_queue_limit(client, env, monkeypatch):
    monkeypatch.setattr(web, "MAX_QUEUED_TOTAL", 3)
    _add_user()
    _login(client)
    env.rpush("analysis:jobs", "{}")  # someone else's jobs
    env.rpush("analysis:scan", "{}")
    assert _post_analysis(client, env).status_code == 303  # 2 waiting, one slot left
    res = _post_analysis(client, env)
    assert res.status_code == 503
    assert res.headers["retry-after"] == "120"
    assert env.llen("analysis:jobs") == 2  # nothing was added by the refused request
