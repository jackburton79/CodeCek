"""Fixed-window counters in Redis."""

import redis


def hit(r: redis.Redis, key: str, window_seconds: int, delta: int = 1) -> int:
    """Count one event. INCR and EXPIRE run in one transaction and the expiry is set only on
    the first hit, so a counter can never be left without a TTL (a permanent lockout)."""
    pipe = r.pipeline()
    pipe.incrby(key, delta)
    pipe.expire(key, window_seconds, nx=True)
    return int(pipe.execute()[0])


def allow(r: redis.Redis, key: str, limit: int, window_seconds: int) -> bool:
    return hit(r, key, window_seconds) <= limit
