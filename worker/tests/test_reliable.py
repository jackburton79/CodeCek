"""Reliable queue (reliable.py): jobs survive a stop or a crash of the consumer.

The module is the same in fetcher and worker; it is tested here once, and the test of the
fetcher only checks that both copies stay identical.
"""

import json
import threading
import time
import uuid

import fakeredis
import pytest

from worker_app import reliable
from worker_app.reliable import Consumer, HandedBack

QUEUE = "analysis:scan"


class Exited(Exception):
    pass


@pytest.fixture
def r():
    client = fakeredis.FakeRedis(decode_responses=True)
    client.flushall()
    return client


def _job() -> str:
    return json.dumps({"id": str(uuid.uuid4())})


def _consumer(r, exits=None, handed=None):
    def on_handback(payload):
        (handed if handed is not None else []).append(payload)
        job_id = json.loads(payload)["id"]
        r.hset(f"analysis:{job_id}", mapping={"status": "fetched"})

    def exit_process(code):
        if exits is not None:
            exits.append(code)

    return Consumer(r, "worker", QUEUE, on_handback=on_handback, exit_process=exit_process)


def test_start_registers_and_marks_alive(r):
    c = _consumer(r)
    c.start()
    try:
        assert f"worker:{c.cid}" in r.smembers(reliable.CONSUMERS)
        assert r.get(reliable.alive_key("worker", c.cid)) == "1"
        assert 0 < r.ttl(reliable.alive_key("worker", c.cid)) <= reliable.ALIVE_TTL_SECONDS
    finally:
        c.close()


def test_a_taken_job_stays_in_the_processing_list_until_finished(r):
    c = _consumer(r)
    job = _job()
    r.rpush(QUEUE, job)
    assert c.take(timeout=1) == job
    assert r.llen(QUEUE) == 0
    assert r.lrange(c.processing, 0, -1) == [job]  # a crash now leaves it here for the reaper
    with c.finishing():
        pass
    assert r.llen(c.processing) == 0


def test_take_times_out_with_nothing_to_do(r):
    assert _consumer(r).take(timeout=0.1) is None


def test_done_drops_a_job_that_could_not_be_processed(r):
    c = _consumer(r)
    r.rpush(QUEUE, "not json")
    c.take(timeout=1)
    c.done()
    c.done()  # idempotent
    assert r.llen(c.processing) == 0 and r.llen(QUEUE) == 0


def test_give_back_puts_the_job_at_the_front_of_the_queue(r):
    handed = []
    c = _consumer(r, handed=handed)
    job, other = _job(), _job()
    r.rpush(QUEUE, job, other)
    c.take(timeout=1)
    c.give_back()
    assert r.lrange(QUEUE, 0, -1) == [job, other]
    assert r.llen(c.processing) == 0
    assert handed == [job]
    assert r.hget(f"analysis:{json.loads(job)['id']}", "status") == "fetched"


def test_shutdown_hands_back_a_job_that_runs_past_the_grace_period(r):
    exits = []
    c = _consumer(r, exits=exits)
    job = _job()
    r.rpush(QUEUE, job)
    c.take(timeout=1)
    c.shutdown(0.05)
    time.sleep(0.3)
    assert exits == [0]
    assert r.lrange(QUEUE, 0, -1) == [job]
    assert r.llen(c.processing) == 0
    # The job's own thread, if it ever got there, may no longer write a final state.
    with pytest.raises(HandedBack), c.finishing():
        raise AssertionError("must not run")


def test_a_job_that_finishes_in_time_is_not_handed_back(r):
    exits = []
    c = _consumer(r, exits=exits)
    r.rpush(QUEUE, _job())
    c.take(timeout=1)
    c.shutdown(0.2)
    with c.finishing():
        pass
    time.sleep(0.4)
    assert r.llen(QUEUE) == 0 and r.llen(c.processing) == 0
    assert exits == [0]  # the timer still ends the process; there is nothing to give back


def test_finishing_and_hand_back_never_both_happen(r):
    """The hand-back waits for a final state that is being written, and then finds no job."""
    exits = []
    c = _consumer(r, exits=exits)
    r.rpush(QUEUE, _job())
    c.take(timeout=1)
    inside = threading.Event()
    release = threading.Event()

    def finish():
        with c.finishing():
            inside.set()
            release.wait(2)

    t = threading.Thread(target=finish)
    t.start()
    inside.wait(2)
    c.shutdown(0.01)
    time.sleep(0.1)
    assert exits == []  # blocked on the lock held by finishing()
    release.set()
    t.join(2)
    time.sleep(0.1)
    assert exits == [0]
    assert r.llen(QUEUE) == 0 and r.llen(c.processing) == 0


def test_close_cancels_the_shutdown_timer(r):
    exits = []
    c = _consumer(r, exits=exits)
    c.shutdown(0.1)
    c.close()
    time.sleep(0.3)
    assert exits == []
