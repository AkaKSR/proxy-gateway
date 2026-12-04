"""Shared immutable settings for one reverse-proxy request."""

from __future__ import annotations

from dataclasses import dataclass

from password_gateway.config import ListenerConfig


@dataclass(frozen=True, slots=True)
class ProxyContext:
    """Listener-specific routing, timeout, and cookie boundary."""

    listener: ListenerConfig
    timeout_seconds: int
    cookie_name: str
