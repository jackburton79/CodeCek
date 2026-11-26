import pytest
from fastapi.testclient import TestClient

from app.main import app, get_redis


class FakeRedis:
    def __init__(self):
        self.hashes: dict[str, dict] = {}
        self.queue: list[str] = []
        self.strings: dict[str, str] = {}

    def hset(self, key, mapping):
        self.hashes[key] = dict(mapping)

    def expire(self, key, seconds):
        pass

    def rpush(self, key, value):
        self.queue.append(value)

    def hgetall(self, key):
        return self.hashes.get(key, {})

    def get(self, key):
        return self.strings.get(key)


@pytest.fixture
def client():
    fake = FakeRedis()
    app.dependency_overrides[get_redis] = lambda: fake
    yield TestClient(app), fake
    app.dependency_overrides.clear()


def test_health(client):
    c, _ = client
    assert c.get("/health").json() == {"status": "ok"}


def test_create_and_get_analysis(client):
    c, fake = client
    res = c.post("/analyses", json={"repo_url": "https://github.com/owner/repo"})
    assert res.status_code == 202
    job_id = res.json()["id"]
    assert len(fake.queue) == 1
    assert c.get(f"/analyses/{job_id}").json()["status"] == "queued"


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
def test_rejects_unsafe_urls(client, url):
    c, fake = client
    assert c.post("/analyses", json={"repo_url": url}).status_code == 422
    assert fake.queue == []


def test_findings(client):
    c, fake = client
    job_id = "11111111-1111-1111-1111-111111111111"
    assert c.get(f"/analyses/{job_id}/findings").status_code == 404
    fake.strings[f"analysis:{job_id}:findings"] = '[{"rule": "r", "severity": "high"}]'
    assert c.get(f"/analyses/{job_id}/findings").json()[0]["severity"] == "high"


def test_unknown_job_is_404(client):
    c, _ = client
    assert c.get("/analyses/00000000-0000-0000-0000-000000000000").status_code == 404
