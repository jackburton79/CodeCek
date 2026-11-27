import fakeredis
import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.redis_client import get_redis


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Redis and database for one test, with the fake development login (AUTH_MODE=dev)."""
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("AUTH_MODE", "dev")
    for name in ("PUBLIC_URL", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "EGRESS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    db.init_db()
    fake = fakeredis.FakeRedis(decode_responses=True)
    app.dependency_overrides[get_redis] = lambda: fake
    yield fake
    app.dependency_overrides.clear()


@pytest.fixture
def client(env):
    return TestClient(app, follow_redirects=False)
