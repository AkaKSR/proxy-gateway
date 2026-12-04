"""Authenticated WebSocket upgrade and bidirectional socket relay."""

from __future__ import annotations

import select
import socket
import ssl
from http.server import BaseHTTPRequestHandler

from password_gateway.http_proxy import _host_header, _upstream_target
from password_gateway.proxy_types import ProxyContext
from password_gateway.responses import send_plain_response
from password_gateway.sessions import strip_session_cookie

_HOP_HEADERS = {
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "content-length",
}
_HEADER_LIMIT = 65536


class WebSocketProxyError(Exception):
    """The client sent an invalid upgrade request."""


def _request_headers(
    handler: BaseHTTPRequestHandler, context: ProxyContext
) -> list[tuple[str, str]]:
    if handler.command != "GET":
        raise WebSocketProxyError("WebSocket upgrades require GET")
    if (handler.headers.get("Upgrade") or "").lower() != "websocket":
        raise WebSocketProxyError("unsupported upgrade protocol")
    connection_tokens = {
        token.strip().lower()
        for value in handler.headers.get_all("Connection") or []
        for token in value.split(",")
        if token.strip()
    }
    if "upgrade" not in connection_tokens:
        raise WebSocketProxyError("missing Connection: Upgrade")
    lengths = handler.headers.get_all("Content-Length") or []
    if len(lengths) > 1 or (lengths and lengths[0].strip() not in {"", "0"}):
        raise WebSocketProxyError("WebSocket upgrade cannot include a request body")
    if handler.headers.get("Transfer-Encoding"):
        raise WebSocketProxyError("WebSocket upgrade cannot use transfer encoding")
    excluded = _HOP_HEADERS | (connection_tokens - {"upgrade", "connection"})
    headers = [
        (name, value)
        for name, value in handler.headers.items()
        if name.lower() not in excluded
        and name.lower() not in {"host", "cookie", "connection", "upgrade"}
        and "\r" not in value
        and "\n" not in value
    ]
    hosts = handler.headers.get_all("Host") or []
    if len(hosts) > 1:
        raise WebSocketProxyError("multiple Host headers")
    headers.append(("Host", hosts[0] if hosts else _host_header(context)))
    cookies = handler.headers.get_all("Cookie") or []
    if cookies and "cookie" not in connection_tokens:
        cookie = strip_session_cookie("; ".join(cookies), context.cookie_name)
        if cookie:
            headers.append(("Cookie", cookie))
    return headers


def _read_handshake(upstream: socket.socket) -> tuple[bytes, bytes]:
    received = bytearray()
    while b"\r\n\r\n" not in received:
        chunk = upstream.recv(4096)
        if not chunk:
            raise OSError("upstream closed during WebSocket handshake")
        received.extend(chunk)
        if len(received) > _HEADER_LIMIT:
            raise OSError("upstream WebSocket headers exceeded the limit")
    boundary = received.index(b"\r\n\r\n") + 4
    return bytes(received[:boundary]), bytes(received[boundary:])


def _relay(client: socket.socket, upstream: socket.socket, buffered: bytes) -> None:
    if buffered:
        client.sendall(buffered)
    while True:
        readable = [
            endpoint
            for endpoint in (client, upstream)
            if isinstance(endpoint, ssl.SSLSocket) and endpoint.pending()
        ]
        if not readable:
            readable, _, _ = select.select([client, upstream], [], [], 30)
        if not readable:
            continue
        for source in readable:
            chunk = source.recv(65536)
            if not chunk:
                return
            destination = upstream if source is client else client
            destination.sendall(chunk)


def proxy_websocket(handler: BaseHTTPRequestHandler, context: ProxyContext) -> None:
    """Upgrade to the configured upstream, then relay WebSocket frames."""
    try:
        headers = _request_headers(handler, context)
    except WebSocketProxyError as error:
        send_plain_response(handler, 400, str(error))
        return
    listener = context.listener
    connection: socket.socket | ssl.SSLSocket | None = None
    try:
        connection = socket.create_connection(
            (listener.upstream_host, listener.upstream_port),
            timeout=context.timeout_seconds,
        )
        if listener.upstream_scheme == "https":
            secure = ssl.create_default_context().wrap_socket(
                connection, server_hostname=listener.upstream_host
            )
            connection = secure
        connection.settimeout(context.timeout_seconds)
        request_line = (
            f"{handler.command} {_upstream_target(context, handler.path)} "
            f"{handler.request_version}\r\n"
        )
        connection.sendall(request_line.encode("latin-1"))
        for name, value in headers:
            connection.sendall(f"{name}: {value}\r\n".encode("latin-1"))
        connection.sendall(b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        response_headers, buffered = _read_handshake(connection)
        handler._proxy_response_started = True
        handler.connection.sendall(response_headers)
        status_line = response_headers.split(b"\r\n", 1)[0].split()
        if len(status_line) < 2 or status_line[1] != b"101":
            if buffered:
                handler.connection.sendall(buffered)
            while chunk := connection.recv(65536):
                handler.connection.sendall(chunk)
            return
        handler.close_connection = True
        connection.settimeout(None)
        _relay(handler.connection, connection, buffered)
    except (OSError, ssl.SSLError, WebSocketProxyError):
        if not getattr(handler, "_proxy_response_started", False):
            send_plain_response(handler, 502, "Bad Gateway")
        else:
            handler.close_connection = True
    finally:
        if connection is not None:
            connection.close()
