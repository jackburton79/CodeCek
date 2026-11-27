import time

import redis

from fetcher_app.progress import Heartbeat


class FakeRedis:
    def __init__(self, fail=False):
        self.data = {}
        self.fail = fail

    def hset(self, key, mapping):
        if self.fail:
            raise redis.RedisError("down")
        self.data.setdefault(key, {}).update(mapping)


def test_heartbeat_publishes_fields_and_clears_the_stage():
    r = FakeRedis()
    with Heartbeat(r, "k", {"stage": "clone"}, interval=0.05) as beat:
        first = int(r.data["k"]["heartbeat"])
        beat.update(stage_index=2)
        time.sleep(0.2)
        assert r.data["k"]["stage"] == "clone" and r.data["k"]["stage_index"] == "2"
        assert int(r.data["k"]["heartbeat"]) >= first
    assert r.data["k"]["stage"] == ""


def test_heartbeat_stops_writing_when_the_block_ends():
    r = FakeRedis()
    with Heartbeat(r, "k", {"stage": "x"}, interval=0.05):
        pass
    r.data["k"]["status"] = "completed"
    time.sleep(0.2)
    assert r.data["k"]["status"] == "completed"  # nothing overwrote the final state
    assert r.data["k"]["stage"] == ""


def test_heartbeat_includes_dynamic_details_and_survives_their_errors():
    r = FakeRedis()
    calls = []

    def detail():
        calls.append(1)
        if len(calls) == 1:
            raise OSError("not there yet")
        return {"bytes": 123}

    with Heartbeat(r, "k", {"stage": "clone"}, detail=detail, interval=0.05):
        time.sleep(0.25)
        assert r.data["k"]["bytes"] == "123"


def test_redis_errors_never_break_the_job():
    r = FakeRedis(fail=True)
    with Heartbeat(r, "k", {"stage": "x"}, interval=0.05) as beat:
        beat.update(stage="y")
        time.sleep(0.15)
