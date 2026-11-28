"""At-least-once job queues on Redis lists: no job is lost when a service dies mid-job.

A consumer moves each job atomically (BLMOVE) from the queue to a processing list of its own and
removes it from there only after the job's final state is written. So a job is never only in the
memory of a process that can die:

- Killed (out of memory, SIGKILL): the consumer's short-lived "alive" key stops being refreshed;
  once it has expired, the API's reaper (api/app/requeue.py) puts the consumer's jobs back at the
  front of the queue, or fails a job that has already crashed a consumer too many times.
- Stopped (SIGTERM, for example by a deploy): the job in progress is finished if it can be within
  the stop grace period; otherwise, just before the grace period ends, the consumer hands it back
  to the queue itself and exits (shutdown). A handed-back job does not count as a crash.

The final writes of a job happen under a lock (finishing), so a job is either finished or handed
back, never both. Only commands on the service's own keys are used; see infra/redis/entrypoint.sh.
(The same module exists in the fetcher and in the worker: each service is built from its own
directory.)
"""

import contextlib
import logging
import os
import threading
import uuid
from collections.abc import Callable, Iterator

import redis

log = logging.getLogger("reliable")

CONSUMERS = "analysis:consumers"  # "<service>:<consumer id>" of every consumer ever started
ALIVE_TTL_SECONDS = 30
KEEPALIVE_SECONDS = 10


def processing_key(service: str, cid: str) -> str:
    return f"analysis:{service}:processing:{cid}"


def alive_key(service: str, cid: str) -> str:
    return f"analysis:{service}:alive:{cid}"


class HandedBack(Exception):
    """The job was given back to the queue: this process is exiting and must write nothing."""


class Consumer:
    def __init__(
        self,
        r: redis.Redis,
        service: str,
        queue: str,
        on_handback: Callable[[str], None],
        exit_process: Callable[[int], None] = os._exit,
    ) -> None:
        self._r = r
        self.service = service
        self.queue = queue
        self.cid = str(uuid.uuid4())
        self.processing = processing_key(service, self.cid)
        self._alive = alive_key(service, self.cid)
        self._on_handback = on_handback  # puts the job's status back to "waiting"
        self._exit = exit_process
        self._lock = threading.Lock()
        self._current: str | None = None
        self._handed_back = False
        self._stop = threading.Event()
        self._timer: threading.Timer | None = None

    # --- liveness ----------------------------------------------------------------------------

    def _beat(self) -> None:
        self._r.set(self._alive, "1", ex=ALIVE_TTL_SECONDS)
        # Again every time: if the key ever expired (Redis unreachable for a while) the reaper
        # has forgotten this consumer, and jobs taken afterwards must still be found.
        self._r.sadd(CONSUMERS, f"{self.service}:{self.cid}")

    def start(self) -> None:
        """Announce the consumer. Raises if Redis is unreachable: no job is taken before this."""
        self._beat()
        threading.Thread(target=self._keepalive, name="keepalive", daemon=True).start()

    def _keepalive(self) -> None:
        while not self._stop.wait(KEEPALIVE_SECONDS):
            try:
                self._beat()
            except redis.RedisError as exc:
                log.warning("keepalive not sent: %s", exc)

    # --- jobs --------------------------------------------------------------------------------

    def take(self, timeout: float) -> str | None:
        """The next job, already moved to this consumer's processing list; None on timeout."""
        payload = self._r.blmove(self.queue, self.processing, timeout, "LEFT", "RIGHT")
        if payload is not None:
            self._current = payload
        return payload

    @contextlib.contextmanager
    def finishing(self) -> Iterator[None]:
        """Write the final state of the current job inside this block; the job is then removed
        from the processing list. Raises HandedBack if the job was already given back."""
        with self._lock:
            if self._handed_back:
                raise HandedBack
            yield
            self._forget()

    def done(self) -> None:
        """Drop the current job (idempotent): after finishing(), or for a job that cannot be
        processed at all (malformed)."""
        with self._lock:
            if not self._handed_back:
                self._forget()

    def _forget(self) -> None:
        if self._current is not None:
            self._r.lrem(self.processing, 1, self._current)
            self._current = None

    def give_back(self) -> None:
        """Put the current job back at the front of the queue, unchanged (not started yet)."""
        with self._lock:
            self._give_back_locked()

    def _give_back_locked(self) -> None:
        payload = self._current
        if payload is None:
            return
        # Status first: once the job is in the queue another consumer may start it at once.
        self._on_handback(payload)
        self._r.lmove(self.processing, self.queue, "RIGHT", "LEFT")
        self._current = None

    # --- shutdown ----------------------------------------------------------------------------

    def shutdown(self, grace_seconds: float) -> None:
        """Called on SIGTERM. The job in progress may go on for grace_seconds; then it is handed
        back and the process exits (the container would be killed anyway)."""
        if self._timer is not None:
            return
        self._timer = threading.Timer(grace_seconds, self._hand_back_and_exit)
        self._timer.daemon = True
        self._timer.start()

    def _hand_back_and_exit(self) -> None:
        with self._lock:
            self._handed_back = True
            if self._current is not None:
                try:
                    self._give_back_locked()
                    log.warning("stop grace period over: job handed back to the queue")
                except (redis.RedisError, ValueError) as exc:  # the reaper will do it
                    log.warning("could not hand the job back: %s", exc)
            self._stop.set()
            # Exit while holding the lock: the main thread can no longer write a final state.
            self._exit(0)

    def close(self) -> None:
        """Normal end (no job in progress): stop the keepalive and cancel the shutdown timer."""
        if self._timer is not None:
            self._timer.cancel()
        self._stop.set()
