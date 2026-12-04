"""HTTP reverse proxy with streaming request and response bodies."""

from __future__ import annotations

import http.client
import ssl
from http.server import BaseHTTPRequestHandler

from password_gateway.proxy_types import ProxyContext
from password_gateway.redirects import rewrite_response_header
from password_gateway.responses import send_plain_response
from password_gateway.sessions import strip_session_cookie

_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "trailer",
    "te",
    "transfer-encoding",
    "upgrade",
    "expect",
}
_CHUNK = 64 * 1024


class ProxyProtocolError(Exception):
    """The client sent malformed HTTP body framing."""


def _connection_tokens(handler: BaseHTTPRequestHandler) -> set[str]:
    values = handler.headers.get_all("Connection") or []
    return {
        token.strip().lower()
        for value in values
        for token in value.split(",")
        if token.strip()
    }


def _request_body(
    handler: BaseHTTPRequestHandler,
) -> tuple[str, int | None]:
    lengths = handler.headers.get_all("Content-Length") or []
    transfer = handler.headers.get_all("Transfer-Encoding") or []
    if len(lengths) > 1 or (lengths and transfer):
        raise ProxyProtocolError("ambiguous request body framing")
    if transfer:
        if len(transfer) != 1 or transfer[0].strip().lower() != "chunked":
            raise ProxyProtocolError("only chunked transfer encoding is supported")
        return "chunked", None
    if lengths:
        value = lengths[0].strip()
        if not value.isdecimal():
            raise ProxyProtocolError("invalid Content-Length")
        return "length", int(value)
    return "none", None


def _readline(handler: BaseHTTPRequestHandler, limit: int = 8192) -> bytes:
    line = handler.rfile.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\r\n"):
        raise ProxyProtocolError("invalid chunk framing")
    return line


def _forward_chunked(handler: BaseHTTPRequestHandler, connection: http.client.HTTPConnection) -> None:
    trailer_bytes = 0
    while True:
        line = _readline(handler)
        connection.send(line)
        size_text = line[0:-2].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError as error:
            raise ProxyProtocolError("invalid chunk size") from error
        if size < 0:
            raise ProxyProtocolError("invalid chunk size")
        if size == 0:
            while True:
                trailer = _readline(handler)
                trailer_bytes += len(trailer)
                if trailer_bytes > 65536:
                    raise ProxyProtocolError("request trailers are too large")
                connection.send(trailer)
                if trailer == b"\r\n":
                    return
        remaining = size
        while remaining:
            chunk = handler.rfile.read(min(_CHUNK, remaining))
            if not chunk:
                raise ProxyProtocolError("incomplete chunk body")
            connection.send(chunk)
            remaining -= len(chunk)
        if handler.rfile.read(2) != b"\r\n":
            raise ProxyProtocolError("invalid chunk terminator")
        connection.send(b"\r\n")


def _forward_length(
    handler: BaseHTTPRequestHandler,
    connection: http.client.HTTPConnection,
    length: int,
) -> None:
    remaining = length
    while remaining:
        chunk = handler.rfile.read(min(_CHUNK, remaining))
        if not chunk:
            raise ProxyProtocolError("incomplete request body")
        connection.send(chunk)
        remaining -= len(chunk)


def _upstream_target(context: ProxyContext, request_target: str) -> str:
    if context.listener.upstream_prefix and request_target.startswith("/"):
        return context.listener.upstream_prefix + request_target
    return request_target


def _host_header(context: ProxyContext) -> str:
    listener = context.listener
    host = f"[{listener.upstream_host}]" if ":" in listener.upstream_host else listener.upstream_host
    default_port = 443 if listener.upstream_scheme == "https" else 80
    return host if listener.upstream_port == default_port else f"{host}:{listener.upstream_port}"


def _request_headers(
    handler: BaseHTTPRequestHandler,
    context: ProxyContext,
    framing: str,
    length: int | None,
) -> list[tuple[str, str]]:
    nominated = _connection_tokens(handler)
    excluded = _HOP_HEADERS | nominated | {"host", "content-length", "cookie"}
    headers = [
        (name, value)
        for name, value in handler.headers.items()
        if name.lower() not in excluded and "\r" not in value and "\n" not in value
    ]
    host_values = handler.headers.get_all("Host") or []
    if len(host_values) > 1:
        raise ProxyProtocolError("multiple Host headers")
    headers.append(("Host", host_values[0] if host_values else _host_header(context)))
    cookie_values = handler.headers.get_all("Cookie") or []
    if cookie_values and "cookie" not in nominated:
        cookie = strip_session_cookie("; ".join(cookie_values), context.cookie_name)
        if cookie:
            headers.append(("Cookie", cookie))
    if framing == "length" and length is not None:
        headers.append(("Content-Length", str(length)))
    elif framing == "chunked":
        headers.append(("Transfer-Encoding", "chunked"))
        trailers = handler.headers.get_all("Trailer") or []
        headers.extend(("Trailer", value) for value in trailers)
    elif handler.command in {"POST", "PUT", "PATCH"}:
        headers.append(("Content-Length", "0"))
    headers.append(("Connection", "close"))
    return headers


def _write_response(
    handler: BaseHTTPRequestHandler,
    response: http.client.HTTPResponse,
    context: ProxyContext,
) -> None:
    status = response.status
    bodyless = (
        handler.command == "HEAD"
        or 100 <= status < 200
        or status in {204, 304}
    )
    transfer = (response.getheader("Transfer-Encoding") or "").strip().lower()
    if transfer and transfer != "chunked":
        raise http.client.HTTPException("upstream used unsupported transfer encoding")
    chunked = transfer == "chunked" and not bodyless
    headers = response.getheaders()
    lengths = [value.strip() for name, value in headers if name.lower() == "content-length"]
    if len(lengths) > 1:
        raise http.client.HTTPException("upstream returned duplicate Content-Length headers")
    connection_tokens = {
        token.strip().lower()
        for name, value in headers
        if name.lower() == "connection"
        for token in value.split(",")
        if token.strip()
    }
    excluded = _HOP_HEADERS | connection_tokens
    if chunked:
        excluded.add("content-length")
    if bodyless:
        excluded.update({"transfer-encoding", "trailer"})
    header_pairs = [
        (name, rewrite_response_header(name, value, context.listener))
        for name, value in headers
        if name.lower() not in excluded and "\r" not in value and "\n" not in value
    ]
    response_has_length = bool(lengths) and "content-length" not in excluded
    close_client = not bodyless and not chunked and not response_has_length
    if chunked:
        header_pairs.append(("Transfer-Encoding", "chunked"))
    if close_client:
        header_pairs.append(("Connection", "close"))
        handler.close_connection = True
    handler.send_response(status, response.reason)
    for name, value in header_pairs:
        handler.send_header(name, value)
    handler.end_headers()
    handler._proxy_response_started = True
    if bodyless:
        return
    while chunk := response.read1(_CHUNK):
        if chunked:
            handler.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
            handler.wfile.write(chunk)
            handler.wfile.write(b"\r\n")
        else:
            handler.wfile.write(chunk)
        handler.wfile.flush()
    if chunked:
        handler.wfile.write(b"0\r\n\r\n")
        handler.wfile.flush()


def proxy_http(handler: BaseHTTPRequestHandler, context: ProxyContext) -> None:
    """Forward one authenticated HTTP request and stream its response."""
    try:
        framing, length = _request_body(handler)
        headers = _request_headers(handler, context, framing, length)
    except ProxyProtocolError as error:
        send_plain_response(handler, 400, str(error))
        return
    listener = context.listener
    connection: http.client.HTTPConnection
    if listener.upstream_scheme == "https":
        connection = http.client.HTTPSConnection(
            listener.upstream_host,
            listener.upstream_port,
            timeout=context.timeout_seconds,
        )
    else:
        connection = http.client.HTTPConnection(
            listener.upstream_host,
            listener.upstream_port,
            timeout=context.timeout_seconds,
        )
    try:
        connection.putrequest(
            handler.command,
            _upstream_target(context, handler.path),
            skip_host=True,
            skip_accept_encoding=True,
        )
        for name, value in headers:
            connection.putheader(name, value)
        connection.endheaders()
        if framing == "length" and length:
            _forward_length(handler, connection, length)
        elif framing == "chunked":
            _forward_chunked(handler, connection)
        response = connection.getresponse()
        _write_response(handler, response, context)
        response.close()
    except ProxyProtocolError as error:
        if not getattr(handler, "_proxy_response_started", False):
            send_plain_response(handler, 400, str(error))
        else:
            handler.close_connection = True
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        if not getattr(handler, "_proxy_response_started", False):
            send_plain_response(handler, 502, "Bad Gateway")
        else:
            handler.close_connection = True
    finally:
        connection.close()
