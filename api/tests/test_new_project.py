"""Projects added without a scan, for repositories that only CI pipelines send."""

import pytest
from fastapi.testclient import TestClient
from test_github_app import FakeGitHub  # api/tests is on sys.path (not a package)

from app import events, github_app, membership, projects, store, web
from app.main import app

ORIGIN = {"Origin": "http://testserver"}
CODEBERG = "https://codeberg.org/acme/widgets"
PRIVATE = "https://github.com/acme/secret"


def _client(login):
    c = TestClient(app, follow_redirects=False)
    c.post("/auth/dev/login", data={"login": login}, headers=ORIGIN)
    c.login = login
    return c


def _sess(env, login):
    for key in env.keys("session:*"):
        if env.hget(key, "login") == login:
            return env.hgetall(key)
    raise AssertionError(login)


def _add(c, env, repo_url, csrf=None):
    csrf = csrf if csrf is not None else _sess(env, c.login)["csrf"]
    return c.post("/projects", data={"repo_url": repo_url, "csrf_token": csrf}, headers=ORIGIN)


def _pid(res):
    assert res.status_code == 303, res.text
    location = res.headers["location"]
    assert location.endswith("/settings#ci")
    return location.removeprefix("/projects/").removesuffix("/settings#ci")


@pytest.fixture
def github(monkeypatch):
    monkeypatch.setenv("GITHUB_APP_SLUG", "code-check")
    monkeypatch.delenv("TOKEN_BROKER_URL", raising=False)

    def install(gh):
        monkeypatch.setattr(github_app, "client", lambda: gh)
        monkeypatch.setattr(github_app, "broker_client", lambda: gh)
        return gh

    return install


def test_adds_an_empty_project_owned_by_the_user(env):
    alice = _client("dev-alice")
    pid = _pid(_add(alice, env, CODEBERG))
    project = membership.get(_sess(env, "dev-alice")["uid"], pid)
    assert project is not None and project.role == "owner" and not project.private
    assert project.repo_url == CODEBERG
    assert env.llen(web.QUEUE) == 0  # nothing is scanned
    assert store.project_analyses(env, pid) == []
    page = alice.get(f"/projects/{pid}/settings")
    assert page.status_code == 200 and "Create upload token" in page.text
    assert "widgets" in alice.get("/projects").text


def test_an_existing_project_is_reused(env):
    alice = _client("dev-alice")
    first = _pid(_add(alice, env, CODEBERG))
    assert _pid(_add(alice, env, CODEBERG + ".git")) == first
    assert len(membership.of_user(_sess(env, "dev-alice")["uid"])) == 1


def test_another_user_gets_a_project_of_their_own(env):
    alice, bob = _client("dev-alice"), _client("dev-bob")
    theirs = _pid(_add(alice, env, CODEBERG))
    mine = _pid(_add(bob, env, CODEBERG))
    assert mine != theirs  # bob does not join alice's project by naming its repository
    assert membership.get(_sess(env, "dev-bob")["uid"], theirs) is None


@pytest.mark.parametrize(
    "url", ["http://codeberg.org/a/b", "https://example.com/a/b", "https://codeberg.org/a"]
)
def test_the_url_is_validated_like_a_scan(env, url):
    alice = _client("dev-alice")
    res = _add(alice, env, url)
    assert res.status_code == 422 and 'role="alert"' in res.text
    assert membership.of_user(_sess(env, "dev-alice")["uid"]) == []


def test_needs_the_csrf_token(env):
    alice = _client("dev-alice")
    assert _add(alice, env, CODEBERG, csrf="wrong").status_code == 403
    assert membership.of_user(_sess(env, "dev-alice")["uid"]) == []


def test_hourly_limit(env, monkeypatch):
    monkeypatch.setattr(projects, "NEW_PROJECTS_PER_HOUR", 2)
    alice = _client("dev-alice")
    for n in range(2):
        _pid(_add(alice, env, f"{CODEBERG}{n}"))
    res = _add(alice, env, f"{CODEBERG}x")
    assert res.status_code == 429 and "per hour" in res.text
    assert len(membership.of_user(_sess(env, "dev-alice")["uid"])) == 2


def test_private_github_repository_is_marked_private(env, github):
    gh = github(FakeGitHub())
    alice = _client("dev-alice")
    pid = _pid(_add(alice, env, PRIVATE))
    assert membership.get(_sess(env, "dev-alice")["uid"], pid).private
    assert gh.revoked()  # the token only proved access: it is not kept
    assert env.llen(web.QUEUE) == 0


def test_private_github_repository_the_user_cannot_read(env, github):
    github(FakeGitHub(permission="none"))
    alice = _client("dev-alice")
    res = _add(alice, env, PRIVATE)
    assert res.status_code == 404 and "cannot read it" in res.text  # same as for a scan
    assert membership.of_user(_sess(env, "dev-alice")["uid"]) == []


def test_github_without_the_app_installed_is_not_private(env, github):
    github(FakeGitHub(installed=False))
    alice = _client("dev-alice")
    pid = _pid(_add(alice, env, PRIVATE))
    assert not membership.get(_sess(env, "dev-alice")["uid"], pid).private


def test_the_event_log_has_the_project_id_not_the_url(env, monkeypatch):
    recorded = []
    monkeypatch.setattr(events, "record", lambda *a, **k: recorded.append((a, k)))
    alice = _client("dev-alice")
    pid = _pid(_add(alice, env, CODEBERG))
    added = [a for a, _ in recorded if a[1] == "project.added"]
    assert added and pid in added[0][2] and "codeberg" not in added[0][2]


def test_scan_from_the_home_page_goes_on_to_the_tools_of_the_first_scan(env):
    alice = _client("dev-alice")
    csrf = _sess(env, "dev-alice")["csrf"]
    data = {"repo_url": CODEBERG, "csrf_token": csrf, "action": "scan"}
    res = alice.post("/projects", data=data, headers=ORIGIN)
    assert res.status_code == 303 and res.headers["location"].endswith("/scan")
    assert env.llen(web.QUEUE) == 0  # the scan starts from that form, not here
    page = alice.get(res.headers["location"])
    assert page.status_code == 200 and 'name="tools"' in page.text
