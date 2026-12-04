"""Configuration boundary tests for listener and secret handling."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from password_gateway.config import ConfigError, load_config


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.path = self.directory / "config.json"
        self.document = {
            "listeners": [
                {
                    "listen": "127.0.0.1:18000",
                    "upstream": "http://127.0.0.1:19000/app",
                }
            ],
            "password_hash": "pbkdf2_sha256$600000$"
            + base64.urlsafe_b64encode(b"s" * 16).decode().rstrip("=")
            + "$"
            + base64.urlsafe_b64encode(b"d" * 32).decode().rstrip("="),
            "session_key": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_document(self) -> None:
        self.path.write_text(json.dumps(self.document), encoding="utf-8")

    def test_loads_multiple_ipv4_ipv6_routes_and_upstream_prefix(self) -> None:
        self.document["listeners"] = [
            {
                "listen": "127.0.0.1:18000",
                "upstream": "http://127.0.0.1:19000/app",
            },
            {
                "listen": "[::1]:18001",
                "upstream": "https://app.example.test",
            },
        ]
        self.write_document()

        config = load_config(self.path, environ={})

        self.assertEqual(len(config.listeners), 2)
        self.assertEqual(config.listeners[0].upstream_prefix, "/app")
        self.assertEqual(config.listeners[0].upstream_port, 19000)
        self.assertEqual(config.listeners[1].listen_host, "::1")
        self.assertEqual(config.listeners[1].upstream_port, 443)

    def test_tls_listener_requires_pair_and_sets_secure_cookie(self) -> None:
        (self.directory / "cert.pem").write_text("test cert", encoding="utf-8")
        (self.directory / "key.pem").write_text("test key", encoding="utf-8")
        self.document["listeners"][0]["tls_cert"] = "cert.pem"
        self.document["listeners"][0]["tls_key"] = "key.pem"
        self.write_document()

        config = load_config(self.path, environ={})

        self.assertTrue(config.listeners[0].secure_cookie)
        self.assertEqual(
            config.listeners[0].tls_cert, self.directory.resolve() / "cert.pem"
        )

    def test_secure_cookie_can_be_forced_behind_tls_terminator(self) -> None:
        self.document["listeners"][0]["secure_cookie"] = True
        self.write_document()

        config = load_config(self.path, environ={})

        self.assertTrue(config.listeners[0].secure_cookie)

    def test_rejects_invalid_upstream_port(self) -> None:
        self.document["listeners"][0]["upstream"] = "http://127.0.0.1:0"
        self.write_document()

        with self.assertRaisesRegex(ConfigError, "upstream port"):
            load_config(self.path, environ={})

    def test_loads_public_url_with_ipv6_and_path_prefix(self) -> None:
        self.document["listeners"][0]["public_url"] = "https://[2001:db8::2]:18000/gateway/"
        self.write_document()

        config = load_config(self.path, environ={})

        self.assertEqual(config.listeners[0].public_url, "https://[2001:db8::2]:18000/gateway")

    def test_rejects_invalid_public_url(self) -> None:
        self.document["listeners"][0]["public_url"] = "ftp://gateway.example.test"
        self.write_document()

        with self.assertRaisesRegex(ConfigError, "public_url must be an http"):
            load_config(self.path, environ={})

    def test_rejects_duplicate_listener_addresses(self) -> None:
        self.document["listeners"].append(self.document["listeners"][0])
        self.write_document()

        with self.assertRaisesRegex(ConfigError, "addresses must be unique"):
            load_config(self.path, environ={})

    def test_environment_overrides_hash_and_session_key(self) -> None:
        self.write_document()
        env_key = base64.urlsafe_b64encode(b"x" * 32).decode().rstrip("=")

        config = load_config(
            self.path,
            environ={
                "PASSWORD_HASH": "pbkdf2_sha256$600000$"
                + base64.urlsafe_b64encode(b"e" * 16).decode().rstrip("=")
                + "$"
                + base64.urlsafe_b64encode(b"f" * 32).decode().rstrip("="),
                "SESSION_KEY": env_key,
            },
        )

        self.assertEqual(
            config.password_hash,
            "pbkdf2_sha256$600000$"
            + base64.urlsafe_b64encode(b"e" * 16).decode().rstrip("=")
            + "$"
            + base64.urlsafe_b64encode(b"f" * 32).decode().rstrip("="),
        )
        self.assertEqual(config.session_key, b"x" * 32)

    def test_rejects_malformed_session_key(self) -> None:
        self.document["session_key"] = "not base64!"
        self.write_document()

        with self.assertRaisesRegex(ConfigError, "base64url"):
            load_config(self.path, environ={})

    def test_rejects_unpaired_tls_certificate(self) -> None:
        (self.directory / "cert.pem").write_text("test cert", encoding="utf-8")
        self.document["listeners"][0]["tls_cert"] = "cert.pem"
        self.write_document()

        with self.assertRaisesRegex(ConfigError, "both tls_cert and tls_key"):
            load_config(self.path, environ={})


if __name__ == "__main__":
    unittest.main()
