"""Projects shared between users: roles, member management, and the GitHub check for private
repositories."""

import json

import pytest
from fastapi.testclient import TestClient

from app import access, github_app, history, membership, store
from app.main import app

ORIGIN = {"Origin": "http://testserver"}
REPO = "https://github.com/acme/widgets"
PID = store.project_id(REPO)  # the first project of a repository keeps the URL hash as its id


def _client(env, login):
    c = TestClient(app, follow_redirects=False)
    c.post("/auth/dev/login", data={"login": login}, headers=ORIGIN)
    c.login = login
    return c


def _sess(env, login):
    for key in env.keys("session:*"):
        if env.hget(key, "login") == login:
            return env.hgetall(key)
    raise AssertionError(f"no session for {login}")


def _post(c, env, path, **data):
    return c.post(path, data={"csrf_token": _sess(env, c.login)["csrf"], **data}, headers=ORIGIN)


def _scan(c, env, repo=REPO):
    res = _post(c, env, "/analyses", repo_url=repo)
    assert res.status_code == 303, res.text
    env.delete("rl:submit:" + _sess(env, c.login)["uid"])
    job_id = res.headers["location"].rsplit("/", 1)[1]
    env.lpop("analysis:jobs")
    return job_id


def _complete(env, job_id, rule="r1"):
    finding = {"rule": rule, "tool": "semgrep", "severity": "high", "category": "security",
               "cwe": None, "file": "a.py", "line": 1, "end_line": 1, "message": "m"}  # fmt: skip
    env.set(f"analysis:{job_id}:findings", json.dumps([finding]))
    counts = {"findings_high": "1", "findings_medium": "0", "findings_low": "0"}
    env.hset(f"analysis:{job_id}", mapping={"status": "completed", **counts})
    history.sweep(env)


@pytest.fixture
def team(env):
    """alice owns a project with one completed scan; bob and carol have signed in."""
    alice, bob, carol = (_client(env, n) for n in ("dev-alice", "dev-bob", "dev-carol"))
    job_id = _scan(alice, env)
    _complete(env, job_id)
    return alice, bob, carol, job_id


def test_nothing_is_shared_without_an_invitation(env, team):
    alice, bob, _, job_id = team
    assert bob.get(f"/projects/{PID}").status_code == 404
    assert bob.get(f"/analyses/{job_id}").status_code == 404
    assert bob.get(f"/api/analyses/{job_id}/findings").status_code == 404
    for page in ("/", "/projects"):
        assert "acme/widgets" not in bob.get(page).text


def test_viewer_sees_the_history_but_cannot_scan_or_delete(env, team):
    alice, bob, _, job_id = team
    res = _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="viewer")
    assert res.status_code == 303
    page = bob.get(f"/projects/{PID}")
    assert page.status_code == 200 and "your role: viewer" in page.text
    assert "Rescan" not in page.text and "Add member" not in page.text
    assert bob.get(f"/analyses/{job_id}").status_code == 200
    assert len(bob.get(f"/api/analyses/{job_id}/findings").json()) == 1
    assert job_id in bob.get("/activity").text
    assert _post(bob, env, f"/projects/{PID}/rescan").status_code == 403
    assert _post(bob, env, f"/analyses/{job_id}/delete").status_code == 403
    res = _post(bob, env, f"/projects/{PID}/members", login="dev-carol", role="owner")
    assert res.status_code == 403
    assert env.llen("analysis:jobs") == 0 and bob.get(f"/analyses/{job_id}").status_code == 200


def test_scanner_rescans_into_the_shared_project(env, team):
    alice, bob, _, _ = team
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="scanner")
    res = _post(bob, env, f"/projects/{PID}/rescan")
    assert res.status_code == 303
    job = json.loads(env.lpop("analysis:jobs"))
    assert job["repo_url"] == REPO
    # The scan belongs to the project, is counted against bob, and alice sees who started it.
    assert history.get_scan(env, _sess(env, "dev-alice")["uid"], job["id"])["project"] == PID
    assert env.hget(f"analysis:{job['id']}", "owner") == _sess(env, "dev-bob")["uid"]
    assert "by dev-bob" in alice.get(f"/analyses/{job['id']}").text
    # A scan of the same URL from bob's dashboard goes to the shared project too.
    assert history.get_scan(env, _sess(env, "dev-bob")["uid"], _scan(bob, env))["project"] == PID


def test_viewer_scanning_from_the_dashboard_gets_a_project_of_their_own(env, team):
    alice, bob, _, _ = team
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="viewer")
    job_id = _scan(bob, env)
    own = history.get_scan(env, _sess(env, "dev-bob")["uid"], job_id)["project"]
    assert own != PID
    assert alice.get(f"/analyses/{job_id}").status_code == 404  # bob's own project stays his


def test_owner_manages_roles_and_the_last_owner_stays(env, team):
    alice, bob, _, _ = team
    bob_uid = _sess(env, "dev-bob")["uid"]
    alice_uid = _sess(env, "dev-alice")["uid"]
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="viewer")
    res = _post(alice, env, f"/projects/{PID}/members/{bob_uid}/role", role="owner")
    assert res.status_code == 303
    assert "Add member" in bob.get(f"/projects/{PID}/settings").text
    # Now that bob owns it too, alice may step down; then bob is the last owner.
    res = _post(bob, env, f"/projects/{PID}/members/{alice_uid}/role", role="viewer")
    assert res.status_code == 303
    res = _post(bob, env, f"/projects/{PID}/members/{bob_uid}/role", role="viewer")
    assert res.status_code == 422 and "at least one owner" in res.text
    assert _post(bob, env, f"/projects/{PID}/leave", confirm="yes").status_code == 422
    assert membership.get(bob_uid, PID).role == "owner"


def test_removal_ends_access_at_once(env, team):
    alice, bob, _, job_id = team
    bob_uid = _sess(env, "dev-bob")["uid"]
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="scanner")
    assert bob.get(f"/analyses/{job_id}").status_code == 200
    assert (
        _post(alice, env, f"/projects/{PID}/members/{bob_uid}/remove", confirm="yes").status_code
        == 303
    )
    assert bob.get(f"/analyses/{job_id}").status_code == 404
    assert _post(bob, env, f"/projects/{PID}/rescan").status_code == 404


def test_a_member_may_leave(env, team):
    alice, bob, _, job_id = team
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="viewer")
    assert _post(bob, env, f"/projects/{PID}/leave", confirm="yes").status_code == 303
    assert bob.get(f"/analyses/{job_id}").status_code == 404


@pytest.mark.parametrize(
    ("login", "role", "message"),
    [
        ("dev-nobody", "viewer", "must sign in once first"),
        ("dev-bob", "admin", "Unknown role"),
        ("not a login!", "viewer", "not a GitHub login"),
    ],
)
def test_bad_member_additions_are_refused(env, team, login, role, message):
    alice = team[0]
    res = _post(alice, env, f"/projects/{PID}/members", login=login, role=role)
    assert res.status_code == 422 and message in res.text


def test_member_changes_need_csrf_and_valid_ids(env, team):
    alice, bob, _, _ = team
    res = alice.post(
        f"/projects/{PID}/members", data={"login": "dev-bob", "role": "viewer",
                                          "csrf_token": "wrong"}, headers=ORIGIN,
    )  # fmt: skip
    assert res.status_code == 403
    assert membership.get(_sess(env, "dev-bob")["uid"], PID) is None
    assert _post(alice, env, f"/projects/{PID}/members/../x/remove").status_code == 404
    assert _post(alice, env, f"/projects/{PID}/members/admin/role", role="owner").status_code == 404


def test_non_members_cannot_touch_members(env, team):
    _, bob, carol, _ = team
    res = _post(carol, env, f"/projects/{PID}/members", login="dev-bob", role="owner")
    assert res.status_code == 404
    assert membership.get(_sess(env, "dev-bob")["uid"], PID) is None


def test_only_owners_delete_and_clear_finished_spares_shared_projects(env, team):
    alice, bob, _, job_id = team
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="scanner")
    assert _post(bob, env, "/clear-finished", confirm="yes").status_code == 303
    assert alice.get(f"/analyses/{job_id}").status_code == 200  # bob owns nothing here
    assert _post(alice, env, f"/analyses/{job_id}/delete", confirm="yes").status_code == 303
    assert bob.get(f"/analyses/{job_id}").status_code == 404


# --- private GitHub repositories ----------------------------------------------------------------

PRIVATE = "https://github.com/acme/secret"
TOKEN = "ghs_" + "T0k3n" * 8


class FakeGitHub:
    """Broker and GitHub API: which logins can read the repository."""

    def __init__(self, readers=(), down=False):
        self.readers, self.down, self.permission_checks = set(readers), down, []

    def request(self, method, url, *, headers, data=None):
        if self.down:
            return 503, b'{"error": "disabled"}'
        if url.endswith("/token") and method == "POST":
            return 200, json.dumps({"token": TOKEN}).encode()
        if url.endswith("/installation/token"):
            return 204, b""
        if url.endswith("/permission"):
            login = url.rsplit("/", 2)[-2]
            self.permission_checks.append(login)
            permission = "read" if login in self.readers else "none"
            return 200, json.dumps({"permission": permission}).encode()
        return 200, json.dumps({"private": True}).encode()


@pytest.fixture
def private_team(env, monkeypatch):
    monkeypatch.setenv("GITHUB_APP_SLUG", "code-check")
    gh = FakeGitHub(readers={"dev-alice", "dev-bob"})
    monkeypatch.setattr(github_app, "client", lambda: gh)
    monkeypatch.setattr(github_app, "broker_client", lambda: gh)
    alice, bob, carol = (_client(env, n) for n in ("dev-alice", "dev-bob", "dev-carol"))
    job_id = _scan(alice, env, PRIVATE)
    _complete(env, job_id)
    pid = history.get_scan(env, _sess(env, "dev-alice")["uid"], job_id)["project"]
    for login in ("dev-bob", "dev-carol"):
        _post(alice, env, f"/projects/{pid}/members", login=login, role="viewer")
    return gh, (alice, bob, carol), pid, job_id


def test_private_project_also_needs_read_access_on_github(env, private_team):
    gh, (alice, bob, carol), pid, job_id = private_team
    assert membership.get(_sess(env, "dev-carol")["uid"], pid) is not None  # a member, but...
    assert bob.get(f"/analyses/{job_id}").status_code == 200
    assert carol.get(f"/analyses/{job_id}").status_code == 404  # ...not a reader on GitHub
    assert carol.get(f"/projects/{pid}").status_code == 404
    assert "acme/secret" not in carol.get("/projects").text
    settings = bob.get(f"/projects/{pid}/settings").text
    assert "each member must also be able to read it on GitHub" in settings


def test_github_answers_are_cached_briefly(env, private_team):
    gh, (_, bob, _), pid, job_id = private_team
    before = gh.permission_checks.count("dev-bob")
    for _ in range(3):
        assert bob.get(f"/analyses/{job_id}").status_code == 200
    assert gh.permission_checks.count("dev-bob") - before <= 1
    # Losing access on GitHub takes effect once the cached answer expires.
    gh.readers.discard("dev-bob")
    env.delete(f"analysis:acl:{pid}:{_sess(env, 'dev-bob')['uid']}")
    assert bob.get(f"/analyses/{job_id}").status_code == 404


def test_private_project_fails_closed_when_github_cannot_answer(env, private_team):
    gh, (_, bob, _), pid, job_id = private_team
    env.delete(f"analysis:acl:{pid}:{_sess(env, 'dev-bob')['uid']}")
    gh.down = True
    assert bob.get(f"/analyses/{job_id}").status_code == 503
    assert "acme/secret" not in bob.get("/projects").text  # lists hide it instead of failing


def test_private_project_fails_closed_without_the_app(env, private_team, monkeypatch):
    _, (alice, _, _), pid, job_id = private_team
    monkeypatch.delenv("GITHUB_APP_SLUG")
    env.delete(f"analysis:acl:{pid}:{_sess(env, 'dev-alice')['uid']}")
    assert alice.get(f"/analyses/{job_id}").status_code == 404


def test_visible_skips_unchecked_private_projects_beyond_the_budget(env, private_team, monkeypatch):
    gh, _, pid, _ = private_team
    sess = _sess(env, "dev-bob")
    env.delete(f"analysis:acl:{pid}:{sess['uid']}")
    monkeypatch.setattr(access, "MAX_CHECKS_PER_LIST", 0)
    assert pid not in access.visible(env, sess)


def test_removing_and_leaving_ask_first(env, team):
    alice, bob, _, job_id = team
    bob_uid = _sess(env, "dev-bob")["uid"]
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="viewer")
    res = _post(alice, env, f"/projects/{PID}/members/{bob_uid}/remove")
    assert res.status_code == 200 and "Remove dev-bob" in res.text
    assert bob.get(f"/analyses/{job_id}").status_code == 200  # still a member
    res = _post(bob, env, f"/projects/{PID}/leave")
    assert res.status_code == 200 and "Leave this project?" in res.text
    assert bob.get(f"/analyses/{job_id}").status_code == 200


def test_only_the_owner_sets_excluded_paths(env, team):
    alice, bob, _, _ = team
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="scanner")
    assert _post(bob, env, f"/projects/{PID}/exclusions", patterns="lib/").status_code == 403
    page = bob.get(f"/projects/{PID}/settings").text
    assert "Excluded paths" in page and 'name="patterns"' not in page
    assert _post(alice, env, f"/projects/{PID}/exclusions", patterns="lib/").status_code == 303
    assert "lib/" in bob.get(f"/projects/{PID}/settings").text
