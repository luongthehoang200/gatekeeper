"""In-memory sliding-window rate limiter.

Single-process only. With several gateway replicas this would move to Redis
(e.g. a sorted set per key) so every replica sees the same counts.
"""

import threading
from collections import defaultdict, deque

from .clock import Clock


class RateLimiter:
    def __init__(self, clock: Clock):
        self.clock = clock
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int) -> bool:
        """Record one request. Returns False if the key is over its limit."""
        now = self.clock.now()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True
