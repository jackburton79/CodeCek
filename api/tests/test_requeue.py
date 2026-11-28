"""The reaper puts back the jobs of a fetcher or worker that died mid-job (requeue.py)."""

import json
import uuid

import fakeredis
import pytest

from app import requeue

CID = str(uuid.uuid4())


@pytest.fixture
def r():
    client = fakeredis.FakeRedis(decode_responses=True)
    client.flushall()
    return client


def _dead_consumer(r, service, *job_ids):
    r.sadd(requeue.CONSUMERS, f"{service}:{CID}")
    for job_id in job_ids:
        r.hset(f"analysis:{job_id}", mapping={"status": "running", "stage": "semgrep"})
        r.rpush(f"analysis:{service}:processing:{CID}", json.dumps({"id": job_id}))


def test_the_job_of_a_dead_worker_goes_back_to_the_front_of_the_scan_queue(r):
    job_id = str(uuid.uuid4())
    r.rpush("analysis:scan", json.dumps({"id": "waiting"}))
    _dead_consumer(r, "worker", job_id)
    assert requeue.reap(r) == 1
    assert json.loads(r.lrange("analysis:scan", 0, -1)[0])["id"] == job_id
    data = r.hgetall(f"analysis:{job_id}")
    assert data["status"] == "fetched" and data["stage"] == "" and data["crashes"] == "1"
    assert r.llen(f"analysis:worker:processing:{CID}") == 0
    assert f"worker:{CID}" not in r.smembers(requeue.CONSUMERS)


def test_the_job_of_a_dead_fetcher_goes_back_to_the_jobs_queue(r):
    job_id = str(uuid.uuid4())
    _dead_consumer(r, "fetcher", job_id)
    requeue.reap(r)
    assert [json.loads(p)["id"] for p in r.lrange("analysis:jobs", 0, -1)] == [job_id]
    assert r.hget(f"analysis:{job_id}", "status") == "queued"


def test_a_live_consumer_is_left_alone(r):
    job_id = str(uuid.uuid4())
    _dead_consumer(r, "worker", job_id)
    r.set(f"analysis:worker:alive:{CID}", "1", ex=30)
    assert requeue.reap(r) == 0
    assert r.llen(f"analysis:worker:processing:{CID}") == 1
    assert r.llen("analysis:scan") == 0
    assert f"worker:{CID}" in r.smembers(requeue.CONSUMERS)


def test_a_job_that_keeps_crashing_the_worker_is_failed(r):
    job_id = str(uuid.uuid4())
    _dead_consumer(r, "worker", job_id)
    r.hset(f"analysis:{job_id}", mapping={"crashes": str(requeue.MAX_CRASHES - 1)})
    requeue.reap(r)
    data = r.hgetall(f"analysis:{job_id}")
    assert data["status"] == "failed" and "not retried" in data["error"]
    assert r.llen("analysis:scan") == 0
    # Its workspace is removed by the fetcher.
    assert json.loads(r.lpop("analysis:cleanup")) == {"id": job_id}


def test_expired_and_malformed_jobs_are_dropped(r):
    r.sadd(requeue.CONSUMERS, f"worker:{CID}")
    proc = f"analysis:worker:processing:{CID}"
    r.rpush(proc, json.dumps({"id": str(uuid.uuid4())}), "not json", json.dumps({"id": "../x"}))
    assert requeue.reap(r) == 3
    assert r.llen("analysis:scan") == 0 and r.llen(proc) == 0


def test_registry_entries_that_our_services_never_write_are_removed(r):
    for member in ("evil:" + CID, "worker:not-a-uuid", "worker", f"worker:{CID.upper()}"):
        r.sadd(requeue.CONSUMERS, member)
    requeue.reap(r)
    assert r.smembers(requeue.CONSUMERS) == set()
