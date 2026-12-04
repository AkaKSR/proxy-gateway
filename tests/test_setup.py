"""Password setup tests for secret-free config persistence."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from password_gateway.config import load_config
from password_gateway.setup import SetupError, set_password


class PasswordSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.config_path = Path(self.temporary.name) / "config.json"
        self.config_path.write_text(
            json.dumps(
                {
                    "listeners": [
                        {
                            "listen": "127.0.0.1:18000",
                            "upstream": "http://127.0.0.1:18001",
                        }
                    ],
                    "password_hash": "",
                    "session_key": "",
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_password_setup_persists_hash_and_generated_session_key(self) -> None:
        password = "local-test-password"

        set_password(self.config_path, password, password)

        contents = self.config_path.read_text(encoding="utf-8")
        config = load_config(self.config_path, environ={})
        self.assertNotIn(password, contents)
        self.assertTrue(config.password_hash.startswith("pbkdf2_sha256$600000$"))
        self.assertEqual(len(config.session_key), 32)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.config_path.stat().st_mode), 0o600)

    def test_password_mismatch_leaves_config_unchanged(self) -> None:
        original = self.config_path.read_bytes()

        with self.assertRaisesRegex(SetupError, "do not match"):
            set_password(self.config_path, "first", "second")

        self.assertEqual(self.config_path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
