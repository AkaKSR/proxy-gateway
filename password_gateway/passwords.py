"""Password hashing primitives used by the setup and authentication paths."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
from dataclasses import dataclass

PBKDF2_ITERATIONS = 600_000
_SALT_BYTES = 16
_DIGEST_BYTES = 32
_MAX_PASSWORD_BYTES = 1024
_MAX_ITERATIONS = 2_000_000


class PasswordError(Exception):
    """A password value is outside the accepted input range."""


@dataclass(frozen=True, slots=True)
class PasswordRecord:
    """Validated PBKDF2 parameters parsed from the stored record."""

    iterations: int
    salt: bytes
    digest: bytes


def _decode_component(value: str) -> bytes:
    try:
        return base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError) as error:
        raise PasswordError("password hash contains invalid Base64url data") from error


def parse_password_hash(value: str) -> PasswordRecord:
    """Parse a PBKDF2 record and reject unsafe cost or digest parameters."""
    parts = value.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256" or not parts[1].isdecimal():
        raise PasswordError("password hash must use the pbkdf2_sha256 record format")
    iterations = int(parts[1])
    if not PBKDF2_ITERATIONS <= iterations <= _MAX_ITERATIONS:
        raise PasswordError("password hash iteration count is outside supported bounds")
    salt = _decode_component(parts[2])
    digest = _decode_component(parts[3])
    if not 16 <= len(salt) <= 64 or len(digest) != _DIGEST_BYTES:
        raise PasswordError("password hash has invalid salt or digest length")
    return PasswordRecord(iterations, salt, digest)


def hash_password(password: str) -> str:
    """Return a salted PBKDF2-HMAC-SHA256 record without retaining the password."""
    encoded = password.encode("utf-8")
    if not encoded or len(encoded) > _MAX_PASSWORD_BYTES:
        raise PasswordError("password must contain 1 to 1024 UTF-8 bytes")
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", encoded, salt, PBKDF2_ITERATIONS, dklen=_DIGEST_BYTES
    )
    salt_text = base64.urlsafe_b64encode(salt).decode("ascii").rstrip("=")
    digest_text = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_text}${digest_text}"


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password with a constant-time digest comparison."""
    record = parse_password_hash(password_hash)
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        return False
    if not encoded or len(encoded) > _MAX_PASSWORD_BYTES:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", encoded, record.salt, record.iterations, dklen=_DIGEST_BYTES
    )
    return hmac.compare_digest(candidate, record.digest)
