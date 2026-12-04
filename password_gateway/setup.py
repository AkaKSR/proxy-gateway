"""Owner-only configuration updates for setting the gateway password."""

from __future__ import annotations

import base64
import json
import os
import secrets
import tempfile
from pathlib import Path

from password_gateway.config import ConfigError, JSONValue, load_config
from password_gateway.passwords import PasswordError, hash_password


class SetupError(Exception):
    """A password setup operation could not be completed."""


def set_password(config_path: Path, password: str, confirmation: str) -> None:
    """Hash a confirmed password and atomically save a protected config file."""
    if password != confirmation:
        raise SetupError("password entries do not match")
    if not password:
        raise PasswordError("password must not be empty")
    try:
        raw: JSONValue = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SetupError(f"cannot read config: {error}") from error
    if not isinstance(raw, dict) or not all(isinstance(key, str) for key in raw):
        raise SetupError("config must be a JSON object")
    key_text = raw.get("session_key")
    if not isinstance(key_text, str) or not key_text:
        key_text = (
            base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
        )
    raw["password_hash"] = hash_password(password)
    raw["session_key"] = key_text
    temporary_path: Path | None = None
    try:
        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{config_path.name}.", dir=config_path.resolve().parent
        )
        temporary_path = Path(temporary_name)
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as output:
            os.chmod(temporary_path, 0o600)
            output.write(json.dumps(raw, indent=2) + "\n")
            output.flush()
            os.fsync(output.fileno())
        load_config(temporary_path, environ={})
        os.replace(temporary_path, config_path)
        os.chmod(config_path, 0o600)
    except (OSError, ConfigError) as error:
        raise SetupError(f"cannot save config: {error}") from error
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
