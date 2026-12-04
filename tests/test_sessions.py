"""Session signature, expiry, revocation, and cookie boundary tests."""

from __future__ import annotations

import unittest

from password_gateway.sessions import (
    SessionManager,
    clear_cookie_header,
    extract_session_cookie,
    set_cookie_header,
    strip_session_cookie,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class SessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.sessions = SessionManager(b"s" * 32, 60, self.clock)

    def test_signed_cookie_is_valid_until_its_expiry(self) -> None:
        cookie = self.sessions.issue()

        self.assertTrue(self.sessions.valid(cookie))
        self.clock.now = 1060.0
        self.assertFalse(self.sessions.valid(cookie))

    def test_tampering_and_logout_invalidate_a_session(self) -> None:
        cookie = self.sessions.issue()
        first, separator, signature = cookie.partition(".")
        changed_signature = ("A" if signature[0] != "A" else "B") + signature[1:]
        tampered = f"{first}{separator}{changed_signature}"
        self.assertFalse(self.sessions.valid(tampered))

        self.assertTrue(self.sessions.revoke(cookie))
        self.assertFalse(self.sessions.valid(cookie))

    def test_cookie_flags_include_secure_only_when_requested(self) -> None:
        clear = clear_cookie_header("password_gateway", False)
        secure = set_cookie_header("password_gateway", "signed", 60, True)

        self.assertIn("HttpOnly", clear)
        self.assertIn("SameSite=Strict", clear)
        self.assertNotIn("Secure", clear)
        self.assertIn("HttpOnly", secure)
        self.assertIn("SameSite=Strict", secure)
        self.assertIn("Secure", secure)

    def test_extracts_and_strips_only_the_gateway_cookie(self) -> None:
        header = "app=one; password_gateway=signed-token; theme=dark"

        self.assertEqual(
            extract_session_cookie(header, "password_gateway"), "signed-token"
        )
        self.assertEqual(
            strip_session_cookie(header, "password_gateway"), "app=one; theme=dark"
        )

    def test_duplicate_gateway_cookies_are_ambiguous(self) -> None:
        header = "password_gateway=first; password_gateway=second"

        self.assertIsNone(extract_session_cookie(header, "password_gateway"))
        self.assertIsNone(strip_session_cookie("password_gateway=only", "password_gateway"))


if __name__ == "__main__":
    unittest.main()
