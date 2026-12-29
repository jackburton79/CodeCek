import os
from functools import lru_cache

import redis
from redis.backoff import NoBackoff
from redis.retry import Retry


@lru_cache
def get_redis() -> redis.Redis:
    return redis.Redis(
        host=os.environ.get("REDIS_HOST", "redis"),
        port=6379,
        username=os.environ.get("REDIS_USERNAME") or None,
        password=os.environ.get("REDIS_PASSWORD") or None,
        decode_responses=True,
        socket_timeout=5,
        # Never repeat a command by itself:
        # BLMOVE and RPUSH are not safe to run twice.
        # redis-py >= 6 retries by default.
        retry=Retry(NoBackoff(), 0),
    )
