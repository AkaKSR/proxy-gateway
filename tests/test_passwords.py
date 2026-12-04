"""Password hashing contract tests."""

from __future__ import annotations

import base64
import unittest

from password_gateway.passwords import (
    PBKDF2_ITERATIONS,
    PasswordError,
    hash_password,
    parse_password_hash,
    verify_password,
)


class PasswordHashTests(unittest.TestCase):
    def test_hash_contains_a_unique_salt_and_adaptive_digest(self) -> None:
        first = hash_password("한글 password")
        second = hash_password("한글 password")

        first_parts = first.split("$")
        second_parts = second.split("$")
        self.assertEqual(first_parts[0], "pbkdf2_sha256")
        self.assertEqual(int(first_parts[1]), PBKDF2_ITERATIONS)
        self.assertNotEqual(first_parts[2], second_parts[2])
        self.assertEqual(len(base64.urlsafe_b64decode(first_parts[2] + "==")), 16)
        self.assertEqual(len(base64.urlsafe_b64decode(first_parts[3] + "==")), 32)

    def test_hash_rejects_empty_or_overlong_password(self) -> None:
        with self.assertRaises(PasswordError):
            hash_password("")
        with self.assertRaises(PasswordError):
            hash_password("x" * 1025)

    def test_password_verification_distinguishes_correct_and_wrong_values(self) -> None:
        password_hash = hash_password("correct horse battery staple")

        self.assertTrue(verify_password("correct horse battery staple", password_hash))
        self.assertFalse(verify_password("wrong password", password_hash))

    def test_password_verification_rejects_malformed_stored_hash(self) -> None:
        with self.assertRaises(PasswordError):
            parse_password_hash("pbkdf2_sha256$999999999999$bad$bad")


if __name__ == "__main__":
    unittest.main()
