"""Sliding-window rate limiter: calls per minute per (agent, tool)."""
import collections
import threading
import time

WINDOW = 60.0


class RateLimiter:
    def __init__(self, clock=None):
        self.clock = clock or time.time
        self.hits: dict[tuple, collections.deque] = collections.defaultdict(collections.deque)
        self.lock = threading.Lock()

    def _prune(self, key, now):
        q = self.hits[key]
        while q and q[0] <= now - WINDOW:
            q.popleft()
        return q

    def count(self, agent: str, tool: str) -> int:
        with self.lock:
            return len(self._prune((agent, tool), self.clock()))

    def hit(self, agent: str, tool: str) -> None:
        with self.lock:
            now = self.clock()
            self._prune((agent, tool), now).append(now)
