"""Bounded, per-client login failure tracking."""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock

_MAX_TRACKED_CLIENTS = 4096


@dataclass(frozen=True, slots=True)
class RateLimitPolicy:
    """Login failure window and temporary block duration."""

    max_attempts: int
    window_seconds: int
    block_seconds: int


class LoginRateLimiter:
    """Thread-safe failure limiter with bounded per-client memory."""

    def __init__(
        self, policy: RateLimitPolicy, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._policy = policy
        self._clock = clock
        self._lock = Lock()
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._blocked_until: dict[str, float] = {}

    def retry_after(self, client: str) -> int:
        """Return seconds remaining in a block, or zero when login is allowed."""
        with self._lock:
            return self._remaining(client, self._clock())

    def failed(self, client: str) -> int:
        """Record one failed login and return any newly active block duration."""
        with self._lock:
            now = self._clock()
            remaining = self._remaining(client, now)
            if remaining:
                return remaining
            attempts = self._failures.get(client)
            if attempts is None:
                if len(self._failures) >= _MAX_TRACKED_CLIENTS:
                    evicted, _ = self._failures.popitem(last=False)
                    self._blocked_until.pop(evicted, None)
                attempts = deque()
                self._failures[client] = attempts
            else:
                self._failures.move_to_end(client)
            attempts.append(now)
            if len(attempts) < self._policy.max_attempts:
                return 0
            blocked_until = now + self._policy.block_seconds
            self._blocked_until[client] = blocked_until
            return math.ceil(blocked_until - now)

    def succeeded(self, client: str) -> None:
        """Clear a client's failure window after a successful password."""
        with self._lock:
            self._failures.pop(client, None)
            self._blocked_until.pop(client, None)

    def _remaining(self, client: str, now: float) -> int:
        blocked_until = self._blocked_until.get(client)
        if blocked_until is not None:
            if blocked_until > now:
                self._failures.move_to_end(client)
                return max(1, math.ceil(blocked_until - now))
            self._blocked_until.pop(client, None)
            self._failures.pop(client, None)
        attempts = self._failures.get(client)
        if attempts is not None:
            while attempts and now - attempts[0] >= self._policy.window_seconds:
                attempts.popleft()
            if not attempts:
                self._failures.pop(client, None)
            else:
                self._failures.move_to_end(client)
        return 0
