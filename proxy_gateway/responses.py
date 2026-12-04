"""Small, no-store HTTP error responses shared by the gateway boundaries."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler


def send_plain_response(
    handler: BaseHTTPRequestHandler, status: int, message: str
) -> None:
    """Send a plain-text response without keeping the request connection alive."""
    body = (message + "\n").encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/plain; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)
    handler.close_connection = True
