"""In-memory sliding-window rate limiting.

Scope and limits are deliberately modest. This complements the M4 bounded
admission control (``max_concurrent_analyses`` / ``max_queued_analyses``):
those bound *expensive* work, these bound *request volume* so that login
guessing, upload flooding and analysis spam fail cheaply and early.

Limiters are per-process. With ``uvicorn --workers N`` each worker counts
independently, so the effective ceiling is roughly ``N x limit``. That is
documented in ``docs/security/RATE_LIMITING.md`` along with the trade-off for
not introducing Redis.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass

#: Cap on tracked keys so a flood of spoofed source addresses cannot grow the
#: process without bound. Oldest-touched keys are evicted first.
MAX_TRACKED_KEYS = 20_000


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    #: Whole seconds until the caller may retry (>= 1 when blocked).
    retry_after: int
    #: Unix timestamp at which the window frees up.
    reset_at: int

    @property
    def reset_after(self) -> int:
        return max(0, self.reset_at - int(time.time()))


class SlidingWindowLimiter:
    """Exact sliding window over a monotonic clock.

    A true sliding window is used rather than a fixed bucket so a caller
    cannot get 2x the allowance by straddling a minute boundary.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: "OrderedDict[str, deque[float]]" = OrderedDict()

    # ----------------------------------------------------------------- core

    def check(
        self,
        key: str,
        limit: int,
        window_seconds: int,
        *,
        cost: int = 1,
        now: float | None = None,
    ) -> RateLimitResult:
        """Record an attempt and report whether it is allowed.

        A blocked attempt is *not* recorded, so a client that keeps hammering
        does not push its own window forward indefinitely.
        """
        if limit <= 0:
            # A non-positive limit disables throttling for that bucket.
            return RateLimitResult(True, 0, 0, 0, int(time.time()))

        moment = time.monotonic() if now is None else now
        cutoff = moment - window_seconds

        with self._lock:
            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket
            else:
                self._hits.move_to_end(key)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) + cost > limit:
                oldest = bucket[0] if bucket else moment
                reset_at = int(time.time() + max(1.0, oldest + window_seconds - moment))
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    retry_after=max(1, int(oldest + window_seconds - moment) + 1),
                    reset_at=reset_at,
                )

            for _ in range(cost):
                bucket.append(moment)
            self._evict_locked()
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=max(0, limit - len(bucket)),
                retry_after=0,
                reset_at=int(time.time() + window_seconds),
            )

    def peek(self, key: str, limit: int, window_seconds: int) -> int:
        """Requests still available in the current window (for headers)."""
        if limit <= 0:
            return 0
        cutoff = time.monotonic() - window_seconds
        with self._lock:
            bucket = self._hits.get(key)
            if not bucket:
                return limit
            live = sum(1 for t in bucket if t > cutoff)
            return max(0, limit - live)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)

    def tracked_keys(self) -> int:
        with self._lock:
            return len(self._hits)

    def _evict_locked(self) -> None:
        while len(self._hits) > MAX_TRACKED_KEYS:
            self._hits.popitem(last=False)


rate_limiter = SlidingWindowLimiter()
