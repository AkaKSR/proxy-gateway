"""Rewrite upstream-owned response URLs at the authenticated proxy boundary."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from password_gateway.config import ListenerConfig


def _rewrite_url(value: str, listener: ListenerConfig) -> str:
    """Map an absolute upstream URL to its path on the public gateway."""
    try:
        upstream = urlsplit(value)
        host = upstream.hostname
        port = upstream.port
    except ValueError:
        return value
    if not upstream.scheme or not upstream.netloc or host is None:
        return value

    upstream_scheme = listener.upstream_scheme.lower()
    expected_port = listener.upstream_port
    actual_port = (
        port
        if port is not None
        else (443 if upstream.scheme.lower() == "https" else 80)
    )
    if (
        upstream.scheme.lower() != upstream_scheme
        or host.casefold() != listener.upstream_host.casefold()
        or actual_port != expected_port
    ):
        return value

    path = upstream.path or "/"
    prefix = listener.upstream_prefix
    if prefix:
        if path == prefix:
            path = "/"
        elif path.startswith(prefix + "/"):
            path = path[len(prefix) :]
        else:
            return value
    if listener.public_url is None:
        return urlunsplit(("", "", path, upstream.query, upstream.fragment))
    public = urlsplit(listener.public_url)
    public_prefix = public.path.rstrip("/")
    return urlunsplit(
        (
            public.scheme,
            public.netloc,
            public_prefix + path,
            upstream.query,
            upstream.fragment,
        )
    )


def _rewrite_refresh(value: str, listener: ListenerConfig) -> str:
    match = re.match(
        r"(?i)^(\s*\d+(?:\.\d+)?\s*;\s*url\s*=\s*)(['\"]?)(.*)$",
        value,
    )
    if match is None:
        return value
    prefix, quote, target = match.groups()
    suffix = quote if quote and target.endswith(quote) else ""
    if suffix:
        target = target[:-1]
    return prefix + quote + _rewrite_url(target, listener) + suffix


def rewrite_response_header(
    name: str, value: str, listener: ListenerConfig
) -> str:
    """Rewrite a response URL or remove a matching upstream cookie Domain."""
    match name.lower():
        case "location" | "content-location":
            return _rewrite_url(value, listener)
        case "refresh":
            return _rewrite_refresh(value, listener)
        case "set-cookie":
            attributes = value.split(";")
            kept = [attributes[0]]
            for attribute in attributes[1:]:
                key, separator, raw_value = attribute.strip().partition("=")
                domain = raw_value.strip().strip('"')
                if domain.startswith("."):
                    domain = domain[1:]
                if (
                    separator
                    and key.lower() == "domain"
                    and domain.casefold() == listener.upstream_host.casefold()
                ):
                    continue
                kept.append(attribute)
            return ";".join(kept)
        case _:
            return value
