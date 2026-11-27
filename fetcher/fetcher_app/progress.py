"""Tells the API, every few seconds, that a job is alive and what it is doing.

Only HSET is used: the Redis user of this service may write to the job's hash but nothing else.
The thread is stopped before the job's final status is written, so a late heartbeat can never
overwrite or resurrect a finished job. (The same module exists in the fetcher and in the worker:
each service is built from its own directory.)
"""

import logging
import threading
import time
from collections.abc import Callable
from types import TracebackType

import redis

log = logging.getLogger("fetcher")
INTERVAL_SECONDS = 2.0


class Heartbeat:
    def __init__(
        self,
        r: redis.Redis,
        key: str,
        initial: dict[str, object],
        detail: Callable[[], dict[str, object]] | None = None,
        interval: float = INTERVAL_SECONDS,
    ) -> None:
        self._r = r
        self._key = key
        self._detail = detail
        self._interval = interval
        self._fields = {k: str(v) for k, v in initial.items()}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="heartbeat")

    def update(self, **fields: object) -> None:
        with self._lock:
            self._fields.update({k: str(v) for k, v in fields.items()})
        self._push()

    def _push(self) -> None:
        with self._lock:
            data = dict(self._fields)
        if self._detail is not None:
            try:
                data.update({k: str(v) for k, v in self._detail().items()})
            except OSError:  # the thing being measured does not exist yet, or just went away
                pass
        data["heartbeat"] = str(int(time.time()))
        try:
            self._r.hset(self._key, mapping=data)
        except redis.RedisError as exc:  # progress is a courtesy: never fail the job for it
            log.debug("heartbeat not sent: %s", exc)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self._push()

    def __enter__(self) -> "Heartbeat":
        self._push()
        self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        self._thread.join(timeout=self._interval + 5)
        try:  # HDEL is not allowed for this user: an empty stage means "nothing in progress"
            self._r.hset(self._key, mapping={"stage": ""})
        except redis.RedisError as err:
            log.debug("heartbeat not cleared: %s", err)
