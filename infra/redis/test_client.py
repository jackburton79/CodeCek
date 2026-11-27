"""Client-side check of the Redis ACLs, run in CI next to infra/redis/test_acl.sh.

redis-cli proves what the server allows; this proves that the real client library
(redis-py, pinned in the service requirements) works with each restricted user,
including its connection handshake. It needs a running Redis started with
infra/redis/entrypoint.sh and the three REDIS_*_PASSWORD variables set.
"""

import os
import sys

import redis

HOST = os.environ.get("REDIS_HOST", "127.0.0.1")
JOB = "analysis:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def connect(user: str) -> redis.Redis:
    return redis.Redis(
        host=HOST,
        port=int(os.environ.get("REDIS_PORT", "6379")),
        username=user,
        password=os.environ[f"REDIS_{user.upper()}_PASSWORD"],
        decode_responses=True,
        socket_timeout=5,
    )


def must_be_denied(name: str, call) -> None:
    try:
        call()
    except redis.exceptions.NoPermissionError:
        print(f"ok    {name}")
        return
    print(f"FAIL  {name}: the call was allowed")
    sys.exit(1)


api, fetcher, worker = connect("api"), connect("fetcher"), connect("worker")

# Allowed operations, exactly as the services use them.
api.hset("session:test", mapping={"uid": "1", "email": "a@example.com", "csrf": "x"})
api.expire("session:test", 60)
if api.hgetall("session:test").get("uid") != "1":
    print("FAIL  api cannot read back its own session")
    sys.exit(1)
api.rpush("analysis:jobs", "{}")
api.delete("rl:login:ip:test")
pipe = api.pipeline()  # same transaction as the login rate limiter in api/app/web.py
pipe.incrby("rl:login:ip:test", 1)
pipe.expire("rl:login:ip:test", 900, nx=True)
if pipe.execute() != [1, True]:  # first hit: counter is 1 and the expiry was set
    print("FAIL  api rate limit transaction")
    sys.exit(1)
fetcher.blpop(["analysis:cleanup", "analysis:jobs"], timeout=1)
fetcher.hset(JOB, mapping={"status": "fetching"})
fetcher.rpush("analysis:scan", "{}")
worker.blpop(["analysis:scan"], timeout=1)
worker.hset(JOB, mapping={"status": "running"})
worker.set(f"{JOB}:findings", "[]", ex=60)
worker.rpush("analysis:cleanup", "{}")
print("ok    allowed operations work with redis-py")

# Denied operations: a compromised worker or fetcher must not reach sessions or other users' data.
must_be_denied("worker cannot write a session", lambda: worker.hset("session:test", "uid", "2"))
must_be_denied("worker cannot read a session", lambda: worker.hgetall("session:test"))
must_be_denied("worker cannot read a job", lambda: worker.hgetall(JOB))
must_be_denied("fetcher cannot write a session", lambda: fetcher.hset("session:test", "uid", "2"))
must_be_denied("fetcher cannot read findings", lambda: fetcher.get(f"{JOB}:findings"))
print("redis-py ACL check passed")
