"""Signed, expiring gateway sessions and cookie-header helpers."""

from __future__ import annotations

import base64
import binascii
import hmac
import secrets
import time
from threading import Lock
from typing import Callable

_MAX_ACTIVE_SESSIONS = 10_000
_SIGNATURE_BYTES = 32


class SessionError(Exception):
    """A new session cannot be created safely."""


class SessionManager:
    """Issue HMAC-signed cookies backed by a bounded in-memory session table."""

    def __init__(
        self, key: bytes, ttl_seconds: int, clock: Callable[[], float] = time.time
    ) -> None:
        if len(key) < 32:
            raise SessionError("session signing key must contain at least 32 bytes")
        self._key = key
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = Lock()
        self._sessions: dict[str, int] = {}

    def issue(self) -> str:
        """Create a signed cookie value and register its expiry."""
        now = int(self._clock())
        self._purge_expired(now)
        with self._lock:
            if len(self._sessions) >= _MAX_ACTIVE_SESSIONS:
                raise SessionError("active session limit reached")
            session_id = secrets.token_urlsafe(32)
            expires_at = now + self._ttl
            payload = f"{session_id}.{expires_at}".encode("ascii")
            signature = hmac.digest(self._key, payload, "sha256")
            self._sessions[session_id] = expires_at
        return f"{_encode(payload)}.{_encode(signature)}"

    def valid(self, cookie_value: str | None) -> bool:
        """Accept only an unexpired, signed session still in the live table."""
        claims = self._claims(cookie_value)
        if claims is None:
            return False
        session_id, expires_at = claims
        now = int(self._clock())
        with self._lock:
            if expires_at <= now:
                self._sessions.pop(session_id, None)
                return False
            return self._sessions.get(session_id) == expires_at

    def revoke(self, cookie_value: str | None) -> bool:
        """Invalidate a signed session so its copied cookie stops working."""
        claims = self._claims(cookie_value)
        if claims is None:
            return False
        session_id, expires_at = claims
        with self._lock:
            if self._sessions.get(session_id) != expires_at:
                return False
            self._sessions.pop(session_id)
            return True

    def _claims(self, cookie_value: str | None) -> tuple[str, int] | None:
        if not cookie_value:
            return None
        parts = cookie_value.split(".")
        if len(parts) != 2:
            return None
        try:
            payload = _decode(parts[0])
            signature = _decode(parts[1])
            session_id, expiry_text = payload.decode("ascii").split(".", 1)
        except (UnicodeDecodeError, ValueError, binascii.Error):
            return None
        if not session_id or not expiry_text.isdecimal() or len(signature) != _SIGNATURE_BYTES:
            return None
        expected = hmac.digest(self._key, payload, "sha256")
        if not hmac.compare_digest(signature, expected):
            return None
        return session_id, int(expiry_text)

    def _purge_expired(self, now: int) -> None:
        with self._lock:
            expired = [
                session_id
                for session_id, expires_at in self._sessions.items()
                if expires_at <= now
            ]
            for session_id in expired:
                self._sessions.pop(session_id, None)


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode(value: str) -> bytes:
    return base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
    )


def extract_session_cookie(header: str | None, cookie_name: str) -> str | None:
    """Return one unambiguous gateway cookie value from a Cookie header."""
    if not header:
        return None
    values = []
    for part in header.split(";"):
        name, separator, value = part.strip().partition("=")
        if name == cookie_name:
            if not separator:
                return None
            values.append(value.strip())
    return values[0] if len(values) == 1 and values[0] else None


def strip_session_cookie(header: str | None, cookie_name: str) -> str | None:
    """Remove only the gateway cookie while preserving application cookies."""
    if not header:
        return None
    remaining = [
        part.strip()
        for part in header.split(";")
        if part.strip() and part.partition("=")[0].strip() != cookie_name
    ]
    return "; ".join(remaining) or None


def set_cookie_header(
    cookie_name: str, value: str, ttl_seconds: int, secure: bool
) -> str:
    """Build the browser session cookie with strict authentication flags."""
    header = (
        f"{cookie_name}={value}; Path=/; Max-Age={ttl_seconds}; "
        "HttpOnly; SameSite=Strict"
    )
    return f"{header}; Secure" if secure else header


def clear_cookie_header(cookie_name: str, secure: bool) -> str:
    """Expire the browser cookie while preserving its security attributes."""
    header = f"{cookie_name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
    return f"{header}; Secure" if secure else header
