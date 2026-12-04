"""Deterministic tests for per-client login throttling."""

from __future__ import annotations

import unittest

from password_gateway.rate_limit import LoginRateLimiter, RateLimitPolicy


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class LoginRateLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.limiter = LoginRateLimiter(
            RateLimitPolicy(max_attempts=2, window_seconds=10, block_seconds=30),
            self.clock,
        )

    def test_blocks_after_limit_and_resets_when_block_expires(self) -> None:
        self.assertEqual(self.limiter.failed("192.0.2.10"), 0)
        self.assertEqual(self.limiter.failed("192.0.2.10"), 30)
        self.assertEqual(self.limiter.retry_after("192.0.2.10"), 30)

        self.clock.now = 30.0

        self.assertEqual(self.limiter.retry_after("192.0.2.10"), 0)
        self.assertEqual(self.limiter.failed("192.0.2.10"), 0)

    def test_failure_window_expires_without_creating_a_block(self) -> None:
        self.assertEqual(self.limiter.failed("192.0.2.11"), 0)
        self.clock.now = 10.0

        self.assertEqual(self.limiter.retry_after("192.0.2.11"), 0)
        self.assertEqual(self.limiter.failed("192.0.2.11"), 0)

    def test_success_clears_only_that_clients_failures(self) -> None:
        self.limiter.failed("192.0.2.12")
        self.limiter.failed("192.0.2.13")
        self.limiter.succeeded("192.0.2.12")

        self.assertEqual(self.limiter.failed("192.0.2.12"), 0)
        self.assertEqual(self.limiter.failed("192.0.2.13"), 30)


if __name__ == "__main__":
    unittest.main()
