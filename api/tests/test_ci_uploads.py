"""Scans sent by CI pipelines: upload tokens, the upload endpoint, and the archive handoff."""

import gzip
import io
import json
import tarfile
import time

import pytest
from fastapi.testclient import TestClient

from app import history, membership, store, uploads
from app.main import app

ORIGIN = {"Origin": "http://testserver"}
REPO = "https://codeberg.org/acme/widgets"
PID = store.project_id(REPO)
SHA = "a" * 40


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


def _post(c, env, path, **data):
    return c.post(path, data={"csrf_token": _sess(env, c.login)["csrf"], **data}, headers=ORIGIN)


def _archive(files=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in (files or {"app.py": b"print(1)\n"}).items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


@pytest.fixture
def ci(env, tmp_path, monkeypatch):
    """alice owns a project for REPO (one finished scan) and has created an upload token."""
    folder = tmp_path / "uploads"  # tmp_path also holds the test database
    folder.mkdir()
    monkeypatch.setenv("UPLOADS_DIR", str(folder))
    monkeypatch.setattr(uploads, "MIN_FREE_BYTES", 0)  # the runner's disk is not what is tested
    alice = _client("dev-alice")
    res = _post(alice, env, "/analyses", repo_url=REPO)
    job_id = res.headers["location"].rsplit("/", 1)[1]
    env.lpop("analysis:jobs")
    env.hset(f"analysis:{job_id}", mapping={"status": "failed", "error": "x"})
    history.sweep(env)
    page = _post(alice, env, f"/projects/{PID}/tokens", name="codeberg-actions")
    assert page.status_code == 200 and "will not be shown again" in page.text
    token = page.text.split('<code class="token">', 1)[1].split("<", 1)[0]
    assert token.startswith("cct_")
    return alice, token, folder


def _upload(token, body=None, pid=PID, **headers):
    anon = TestClient(app, follow_redirects=False)  # a CI job: no cookie, no Origin
    hdrs = {"Authorization": f"Bearer {token}", **headers}
    return anon.post(f"/api/projects/{pid}/uploads", content=body or _archive(), headers=hdrs)


def test_upload_queues_a_scan_of_the_project(env, ci):
    alice, token, uploads_dir = ci
    res = _upload(token, **{"X-Commit": SHA, "X-Branch": "main"})
    assert res.status_code == 202, res.text
    job_id = res.json()["id"]
    job = json.loads(env.lpop("analysis:jobs"))
    assert job == {"id": job_id, "repo_url": REPO, "tools": job["tools"], "source": "upload"}
    assert (uploads_dir / f"{job_id}.tar.gz").read_bytes()[:2] == b"\x1f\x8b"
    data = env.hgetall(f"analysis:{job_id}")
    assert data["source"] == "ci" and data["commit"] == SHA and data["branch"] == "main"
    assert data["by"] == "CI (codeberg-actions)" and data["owner"] == _sess(env, "dev-alice")["uid"]
    page = alice.get(f"/analyses/{job_id}").text
    assert "from CI" in page and "(reported)" in page
    assert history.get_scan(env, _sess(env, "dev-alice")["uid"], job_id)["project"] == PID


def test_the_token_is_stored_only_as_a_hash(env, ci):
    _, token, _ = ci
    from contextlib import closing

    from app import db

    with closing(db.connect()) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM upload_tokens")]
    assert len(rows) == 1 and token not in json.dumps(rows)
    assert token not in ci[0].get(f"/projects/{PID}/settings").text  # shown once, at creation


@pytest.mark.parametrize(
    "auth",
    ["", "Bearer", "Bearer cct_short", "Basic abc", "Bearer cct_" + "A" * 43],
)
def test_bad_tokens_are_refused(env, ci, auth):
    anon = TestClient(app, follow_redirects=False)
    headers = {"Authorization": auth} if auth else {}
    res = anon.post(f"/api/projects/{PID}/uploads", content=_archive(), headers=headers)
    assert res.status_code == 401 and env.llen("analysis:jobs") == 0


def test_a_token_works_for_its_own_project_only(env, ci):
    _, token, _ = ci
    assert _upload(token, pid="0" * 16).status_code == 401
    assert _upload(token, pid="../x").status_code in (403, 404)  # not the upload route


def test_a_revoked_token_stops_at_once(env, ci):
    alice, token, _ = ci
    token_id = uploads.of_project(PID)[0]["id"]
    assert (
        _post(alice, env, f"/projects/{PID}/tokens/{token_id}/revoke", confirm="yes").status_code
        == 303
    )
    assert _upload(token).status_code == 401


def test_the_session_cookie_is_not_a_credential_here(env, ci):
    alice, _, _ = ci
    res = alice.post(f"/api/projects/{PID}/uploads", content=_archive(), headers=ORIGIN)
    assert res.status_code == 401


def test_only_owners_manage_tokens(env, ci):
    alice, _, _ = ci
    bob = _client("dev-bob")
    _post(alice, env, f"/projects/{PID}/members", login="dev-bob", role="scanner")
    assert _post(bob, env, f"/projects/{PID}/tokens", name="x").status_code == 403
    token_id = uploads.of_project(PID)[0]["id"]
    assert _post(bob, env, f"/projects/{PID}/tokens/{token_id}/revoke").status_code == 403
    assert "Create upload token" not in bob.get(f"/projects/{PID}/settings").text
    carol = _client("dev-carol")
    assert _post(carol, env, f"/projects/{PID}/tokens", name="x").status_code == 404


def test_token_creation_needs_csrf_and_a_sane_name(env, ci):
    alice, _, _ = ci
    res = alice.post(f"/projects/{PID}/tokens", data={"name": "x", "csrf_token": "no"},
                     headers=ORIGIN)  # fmt: skip
    assert res.status_code == 403
    res = _post(alice, env, f"/projects/{PID}/tokens", name="<script>")
    assert res.status_code == 422 and "<script>" not in res.text


def test_not_gzip_is_refused_and_leaves_nothing(env, ci):
    _, token, uploads_dir = ci
    res = _upload(token, body=b"PK\x03\x04 a zip file")
    assert res.status_code == 400 and list(uploads_dir.iterdir()) == []
    assert env.llen("analysis:jobs") == 0


def test_oversized_archives_are_refused(env, ci, monkeypatch):
    _, token, uploads_dir = ci
    monkeypatch.setattr(uploads, "MAX_UPLOAD_BYTES", 1000)
    res = _upload(token, body=gzip.compress(b"x") + b"\0" * 2000)
    assert res.status_code == 413 and list(uploads_dir.iterdir()) == []


@pytest.mark.parametrize(
    ("header", "value"), [("X-Commit", "HEAD"), ("X-Commit", "abc"), ("X-Branch", "../../x")]
)
def test_reported_commit_and_branch_are_validated(env, ci, header, value):
    _, token, _ = ci
    assert _upload(token, **{header: value}).status_code == 400


def test_uploads_are_rate_limited_per_token(env, ci, monkeypatch):
    _, token, _ = ci
    monkeypatch.setattr(uploads, "UPLOADS_PER_HOUR", 1)
    assert _upload(token).status_code == 202
    env.delete("analysis:jobs")
    for key in env.keys("analysis:*"):
        if env.hget(key, "status") == "queued":
            env.hset(key, "status", "completed")
    res = _upload(token)
    assert res.status_code == 429 and "Retry-After" in res.headers


def test_cleaner_deletes_archives_once_fetched(env, ci):
    _, token, uploads_dir = ci
    job_id = _upload(token).json()["id"]
    assert uploads.clean(env) == 0  # still queued: the fetcher needs it
    env.hset(f"analysis:{job_id}", "status", "fetched")
    assert uploads.clean(env) == 1 and list(uploads_dir.iterdir()) == []


def test_cleaner_deletes_orphans(env, ci):
    _, token, uploads_dir = ci
    _upload(token)
    assert uploads.clean(env, now=time.time() + uploads.ORPHAN_SECONDS + 1) == 1


def test_tokens_go_with_their_project(env, ci):
    _, token, _ = ci
    from contextlib import closing

    from app import db

    with closing(db.connect()) as conn:
        conn.execute("DELETE FROM projects WHERE id = ?", (PID,))
        conn.commit()
    assert membership.get_by_id(PID) is None
    assert _upload(token).status_code == 401


def _bob_as_second_owner(env, alice):
    """bob joins as owner, so alice can be removed or demoted (a project needs one owner)."""
    bob = _client("dev-bob")
    membership.add(PID, "dev-bob", "owner")
    return bob


def test_a_blocked_creator_disables_the_token_until_unblocked(env, ci):
    """SEC-027: blocking an account must not leave its CI tokens working."""
    from app import db

    alice, token, _ = ci
    github_id = int(_sess(env, alice.login)["uid"].removeprefix("gh"))
    assert _upload(token).status_code == 202
    db.set_blocked_by_id(github_id, True)
    res = _upload(token)
    assert res.status_code == 401  # the same answer as for an unknown token
    assert res.json() == _upload("cct_" + "A" * 43).json()
    assert not uploads.is_active(uploads.of_project(PID)[0]["id"])
    db.set_blocked_by_id(github_id, False)
    env.delete("analysis:jobs")
    for key in env.keys("analysis:*"):
        if env.hget(key, "status") == "queued":
            env.hset(key, "status", "completed")
    assert _upload(token).status_code == 202


def test_a_creator_removed_from_the_project_disables_the_token(env, ci):
    alice, token, _ = ci
    _bob_as_second_owner(env, alice)
    uid = _sess(env, alice.login)["uid"]
    assert uploads.authenticate(f"Bearer {token}", PID) is not None
    membership.remove(PID, uid)
    assert _upload(token).status_code == 401


def test_a_creator_who_leaves_the_project_disables_the_token(env, ci):
    alice, token, _ = ci
    _bob_as_second_owner(env, alice)
    res = _post(alice, env, f"/projects/{PID}/leave", confirm="yes")
    assert res.status_code == 303
    assert _upload(token).status_code == 401


def test_a_creator_demoted_to_viewer_disables_the_token_but_scanner_keeps_it(env, ci):
    alice, token, _ = ci
    _bob_as_second_owner(env, alice)
    uid = _sess(env, alice.login)["uid"]
    membership.set_role(PID, uid, "scanner")  # may still start scans from the web
    assert _upload(token).status_code == 202
    membership.set_role(PID, uid, "viewer")  # may not
    assert _upload(token).status_code == 401


def test_a_token_stops_between_the_check_and_the_queueing(env, ci):
    """The creator is blocked while the archive is still arriving: is_active() says no."""
    from app import db

    alice, _, _ = ci
    token_id = uploads.of_project(PID)[0]["id"]
    assert uploads.is_active(token_id)
    db.set_blocked_by_id(int(_sess(env, alice.login)["uid"].removeprefix("gh")), True)
    assert not uploads.is_active(token_id)


def _second_token(alice, env, name):
    page = _post(alice, env, f"/projects/{PID}/tokens", name=name)
    return page.text.split('<code class="token">', 1)[1].split("<", 1)[0]


def test_running_scans_are_counted_per_user_not_per_token(env, ci):
    """SEC-022: a second token does not give a second allowance of running scans."""
    alice, first, _ = ci
    second = _second_token(alice, env, "other")
    assert _upload(first).status_code == 202
    assert _upload(second).status_code == 202
    assert _upload(first).status_code == 429  # alice already has 2 scans waiting
    assert _upload(second).status_code == 429


def test_the_hourly_budget_is_per_user_not_per_token(env, ci, monkeypatch):
    alice, first, _ = ci
    second = _second_token(alice, env, "other")
    monkeypatch.setattr(uploads, "UPLOADS_PER_USER_PER_HOUR", 2)

    def finish():
        env.delete("analysis:jobs")
        for key in env.keys("analysis:*"):
            if env.hget(key, "status") == "queued":
                env.hset(key, "status", "completed")

    assert _upload(first).status_code == 202
    finish()
    assert _upload(second).status_code == 202
    finish()
    res = _upload(first)
    assert res.status_code == 429 and "all your tokens" in res.json()["detail"]
    assert _upload(second).status_code == 429


def test_tokens_per_user_are_capped_across_projects(env, ci, monkeypatch):
    alice, _, _ = ci
    monkeypatch.setattr(uploads, "MAX_TOKENS_PER_USER", 2)
    _second_token(alice, env, "second")  # alice now has 2 active tokens
    page = _post(alice, env, f"/projects/{PID}/tokens", name="third")
    assert page.status_code == 422 and "at most 2 active tokens in all" in page.text


class _FakeRequest:
    """A request whose body arrives as `chunks`, then fails or stalls as the test says."""

    def __init__(self, chunks, then=None):
        self.chunks, self.then = chunks, then

    async def stream(self):
        for chunk in self.chunks:
            yield chunk
        if self.then is not None:
            await self.then()


def _store(tmp_path, request):
    import asyncio

    from app import ci

    temp, final = tmp_path / ".tmp-x", tmp_path / "x.tar.gz"
    try:
        asyncio.run(ci._store(request, temp, final))
    finally:
        assert not temp.exists()  # SEC-023: never left behind, whatever happened
    return final


def test_a_sender_that_disconnects_leaves_no_file(tmp_path):
    from starlette.requests import ClientDisconnect

    async def gone():
        raise ClientDisconnect

    with pytest.raises(ClientDisconnect):
        _store(tmp_path, _FakeRequest([b"\x1f\x8b" + b"a" * 1000], gone))
    assert list(tmp_path.iterdir()) == []


def test_a_stalled_sender_times_out_and_leaves_no_file(tmp_path, monkeypatch):
    import asyncio

    async def stall():
        await asyncio.sleep(5)

    monkeypatch.setattr(uploads, "UPLOAD_SECONDS", 0.05)
    with pytest.raises(TimeoutError):
        _store(tmp_path, _FakeRequest([b"\x1f\x8b" + b"a"], stall))
    assert list(tmp_path.iterdir()) == []


def test_a_complete_body_is_kept(tmp_path):
    final = _store(tmp_path, _FakeRequest([b"\x1f\x8b", b"rest"]))
    assert final.read_bytes() == b"\x1f\x8brest"


def test_uploads_wait_when_the_folder_is_full(env, ci, monkeypatch):
    _, token, folder = ci
    monkeypatch.setattr(uploads, "MAX_DIR_BYTES", 10)
    (folder / "something").write_bytes(b"x" * 100)
    res = _upload(token)
    assert res.status_code == 503 and not [p for p in folder.iterdir() if p.name.startswith(".")]


def test_uploads_wait_when_the_disk_is_nearly_full(env, ci, monkeypatch):
    _, token, _ = ci
    monkeypatch.setattr(uploads, "MIN_FREE_BYTES", 2**62)
    assert _upload(token).status_code == 503


def test_cleaner_removes_stale_partial_uploads_sooner(env, ci):
    _, _, folder = ci
    (folder / ".tmp-abc").write_bytes(b"x")
    assert uploads.clean(env) == 0 and (folder / ".tmp-abc").exists()  # a recent one may be live
    uploads.clean(env, now=time.time() + uploads.TMP_ORPHAN_SECONDS + 1)
    assert not (folder / ".tmp-abc").exists()


def test_revoking_a_token_asks_first(env, ci):
    alice, token, _ = ci
    token_id = uploads.of_project(PID)[0]["id"]
    res = _post(alice, env, f"/projects/{PID}/tokens/{token_id}/revoke")
    assert res.status_code == 200 and "Revoke the upload token" in res.text
    assert _upload(token).status_code != 401
