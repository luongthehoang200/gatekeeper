"""A single source of time for the whole app.

Every time-based decision (token expiry, TOTP, impossible travel, rate limits) reads
from here, so tests and the demo can move time forward deterministically.
"""

import time


class Clock:
    def __init__(self, start: float | None = None):
        self._offset = 0.0 if start is None else start - time.time()

    def now(self) -> float:
        return time.time() + self._offset

    def advance(self, seconds: float) -> None:
        self._offset += seconds
