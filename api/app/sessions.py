"""Server-side sessions kept in Redis. Only a hash of the token is stored."""

import secrets

import redis

from app.security import sha256_hex
from app.settings import SESSION_TTL_SECONDS


def _key(token: str) -> str:
    return f"session:{sha256_hex(token)}"


def user_key(github_id: int) -> str:
    """Owner id used in Redis keys. The prefix keeps it apart from ids of earlier versions."""
    return f"gh{github_id}"


def create_session(r: redis.Redis, github_id: int, login: str) -> str:
    token = secrets.token_urlsafe(32)
    key = _key(token)
    r.hset(
        key,
        mapping={
            "uid": user_key(github_id),
            "gid": str(github_id),
            "login": login,
            "csrf": secrets.token_urlsafe(32),
        },
    )
    r.expire(key, SESSION_TTL_SECONDS)
    return token


def load_session(r: redis.Redis, token: str) -> dict[str, str] | None:
    data = r.hgetall(_key(token))
    # A session without these fields comes from an earlier version (password login): not valid.
    if not data or not all(k in data for k in ("uid", "gid", "login", "csrf")):
        return None
    return data


def destroy_session(r: redis.Redis, token: str) -> None:
    r.delete(_key(token))
