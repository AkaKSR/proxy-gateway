"""Configuration parsing for gateway listeners and authentication settings."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TypeAlias
from urllib.parse import urlsplit

from password_gateway.passwords import PasswordError, parse_password_hash

JSONValue: TypeAlias = (
    str | int | float | bool | None | list["JSONValue"] | dict[str, "JSONValue"]
)
_COOKIE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ROOT_KEYS = {
    "listeners",
    "password_hash",
    "session_key",
    "cookie_name",
    "session_ttl_seconds",
    "max_login_attempts",
    "login_window_seconds",
    "login_block_seconds",
    "proxy_timeout_seconds",
    "max_login_body_bytes",
}
_LISTENER_KEYS = {
    "listen",
    "upstream",
    "public_url",
    "tls_cert",
    "tls_key",
    "secure_cookie",
}


class ConfigError(Exception):
    """A configuration value is malformed or unsafe to use."""


@dataclass(frozen=True, slots=True)
class ListenerConfig:
    """One public listener and the upstream application it protects."""

    listen_host: str
    listen_port: int
    upstream_scheme: str
    upstream_host: str
    upstream_port: int
    upstream_prefix: str
    public_url: str | None
    tls_cert: Path | None
    tls_key: Path | None
    secure_cookie: bool


@dataclass(frozen=True, slots=True)
class GatewayConfig:
    """Validated gateway configuration shared by all listeners."""

    listeners: tuple[ListenerConfig, ...]
    password_hash: str
    session_key: bytes
    cookie_name: str
    session_ttl_seconds: int
    max_login_attempts: int
    login_window_seconds: int
    login_block_seconds: int
    proxy_timeout_seconds: int
    max_login_body_bytes: int


def _mapping(value: JSONValue, field: str) -> dict[str, JSONValue]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ConfigError(f"{field} must be a JSON object")
    return value


def _string(value: JSONValue, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field} must be a non-empty string")
    return value.strip()


def _bounded_int(
    value: JSONValue, field: str, default: int, minimum: int, maximum: int
) -> int:
    if value is None:
        return default
    if type(value) is not int or not minimum <= value <= maximum:
        raise ConfigError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def _listen_address(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, separator, suffix = value[1:].partition("]:")
        if not separator:
            raise ConfigError("listen must be host:port; bracket IPv6 addresses")
        port_text = suffix
    else:
        host, separator, port_text = value.rpartition(":")
        if not separator or ":" in host:
            raise ConfigError("listen must be host:port; bracket IPv6 addresses")
    if not host or not port_text.isdecimal():
        raise ConfigError("listen must contain a host and numeric port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ConfigError("listen port must be from 1 to 65535")
    return host, port


def _upstream(value: str, field: str = "upstream") -> tuple[str, str, int, str]:
    try:
        parsed = urlsplit(value)
        parsed_port = parsed.port
    except ValueError as error:
        raise ConfigError(f"{field} URL has an invalid host or port") from error
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ConfigError(
            f"{field} must be an http(s) URL without credentials or query"
        )
    port = parsed_port if parsed_port is not None else (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ConfigError(f"{field} port must be from 1 to 65535")
    prefix = parsed.path.rstrip("/")
    return parsed.scheme, parsed.hostname, port, prefix


def _relative_file(
    value: JSONValue, field: str, config_dir: Path
) -> Path | None:
    if value is None or value == "":
        return None
    raw = _string(value, field)
    path = Path(raw)
    resolved = path if path.is_absolute() else config_dir / path
    if not resolved.is_file():
        raise ConfigError(f"{field} does not name an existing file")
    return resolved


def _listener(value: JSONValue, index: int, config_dir: Path) -> ListenerConfig:
    field = f"listeners[{index}]"
    raw = _mapping(value, field)
    unknown = set(raw) - _LISTENER_KEYS
    if unknown:
        raise ConfigError(f"{field} has unsupported fields: {', '.join(sorted(unknown))}")
    listen_host, listen_port = _listen_address(_string(raw.get("listen"), f"{field}.listen"))
    scheme, upstream_host, upstream_port, prefix = _upstream(
        _string(raw.get("upstream"), f"{field}.upstream")
    )
    public_url_value = raw.get("public_url")
    public_url = None
    if "public_url" in raw:
        public_url = _string(public_url_value, f"{field}.public_url").rstrip("/")
        _upstream(public_url, f"{field}.public_url")
    cert = _relative_file(raw.get("tls_cert"), f"{field}.tls_cert", config_dir)
    key = _relative_file(raw.get("tls_key"), f"{field}.tls_key", config_dir)
    if (cert is None) != (key is None):
        raise ConfigError(f"{field} must set both tls_cert and tls_key")
    secure = raw.get("secure_cookie", False)
    if not isinstance(secure, bool):
        raise ConfigError(f"{field}.secure_cookie must be a boolean")
    return ListenerConfig(
        listen_host,
        listen_port,
        scheme,
        upstream_host,
        upstream_port,
        prefix,
        public_url,
        cert,
        key,
        secure or cert is not None,
    )


def _session_key(value: str) -> bytes:
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError) as error:
        raise ConfigError("session_key must be base64url encoded") from error
    if len(decoded) < 32:
        raise ConfigError("session_key must contain at least 32 random bytes")
    return decoded


def load_config(
    path: Path, environ: Mapping[str, str] | None = None
) -> GatewayConfig:
    """Load and validate a JSON configuration plus supported secret overrides."""
    try:
        parsed: JSONValue = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ConfigError(f"cannot read config: {error}") from error
    root = _mapping(parsed, "config")
    unknown = set(root) - _ROOT_KEYS
    if unknown:
        raise ConfigError(f"config has unsupported fields: {', '.join(sorted(unknown))}")
    source = environ if environ is not None else os.environ
    password_hash = source.get("PASSWORD_HASH") or root.get("password_hash")
    if not isinstance(password_hash, str):
        raise ConfigError("set a PBKDF2 password hash in PASSWORD_HASH or config")
    try:
        parse_password_hash(password_hash)
    except PasswordError as error:
        raise ConfigError("password_hash must be a valid PBKDF2 record") from error
    key_value = source.get("SESSION_KEY") or root.get("session_key")
    if not isinstance(key_value, str) or not key_value:
        raise ConfigError("set SESSION_KEY or run the password setup command")
    listeners_value = root.get("listeners")
    if not isinstance(listeners_value, list) or not listeners_value:
        raise ConfigError("listeners must be a non-empty array")
    config_dir = path.resolve().parent
    listeners = tuple(
        _listener(item, index, config_dir) for index, item in enumerate(listeners_value)
    )
    binds = [(item.listen_host, item.listen_port) for item in listeners]
    if len(set(binds)) != len(binds):
        raise ConfigError("listener addresses must be unique")
    cookie_name = _string(root.get("cookie_name", "password_gateway"), "cookie_name")
    if not _COOKIE_NAME.fullmatch(cookie_name):
        raise ConfigError("cookie_name contains unsupported characters")
    return GatewayConfig(
        listeners=listeners,
        password_hash=password_hash,
        session_key=_session_key(key_value),
        cookie_name=cookie_name,
        session_ttl_seconds=_bounded_int(
            root.get("session_ttl_seconds"), "session_ttl_seconds", 28800, 60, 2592000
        ),
        max_login_attempts=_bounded_int(
            root.get("max_login_attempts"), "max_login_attempts", 5, 1, 20
        ),
        login_window_seconds=_bounded_int(
            root.get("login_window_seconds"), "login_window_seconds", 300, 10, 3600
        ),
        login_block_seconds=_bounded_int(
            root.get("login_block_seconds"), "login_block_seconds", 300, 10, 3600
        ),
        proxy_timeout_seconds=_bounded_int(
            root.get("proxy_timeout_seconds"), "proxy_timeout_seconds", 30, 1, 300
        ),
        max_login_body_bytes=_bounded_int(
            root.get("max_login_body_bytes"), "max_login_body_bytes", 8192, 1024, 65536
        ),
    )
