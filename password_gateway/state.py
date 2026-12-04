"""Shared authentication state for all gateway listeners."""

from __future__ import annotations

from dataclasses import dataclass

from password_gateway.config import GatewayConfig
from password_gateway.rate_limit import LoginRateLimiter
from password_gateway.sessions import SessionManager


@dataclass(frozen=True, slots=True)
class GatewayState:
    """Single state owner shared by every listener thread."""

    config: GatewayConfig
    sessions: SessionManager
    login_limiter: LoginRateLimiter
