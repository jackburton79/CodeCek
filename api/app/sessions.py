"""Server-side sessions kept in Redis. Only a hash of the token is stored."""

import secrets

import redis

from app.security import sha256_hex
from app.settings import SESSION_TTL_SECONDS


def _key(token: str) -> str:
    return f"session:{sha256_hex(token)}"


def create_session(r: redis.Redis, user_id: int, email: str) -> str:
    token = secrets.token_urlsafe(32)
    key = _key(token)
    r.hset(key, mapping={"uid": str(user_id), "email": email, "csrf": secrets.token_urlsafe(32)})
    r.expire(key, SESSION_TTL_SECONDS)
    return token


def load_session(r: redis.Redis, token: str) -> dict[str, str] | None:
    return r.hgetall(_key(token)) or None


def destroy_session(r: redis.Redis, token: str) -> None:
    r.delete(_key(token))
