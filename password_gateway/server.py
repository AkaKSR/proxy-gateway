"""Multi-listener HTTP and optional TLS server lifecycle."""

from __future__ import annotations

import signal
import socket
import ssl
import threading
from http.server import ThreadingHTTPServer
from threading import Event
from types import FrameType

from password_gateway.config import GatewayConfig, ListenerConfig
from password_gateway.handler import GatewayRequestHandler
from password_gateway.rate_limit import LoginRateLimiter, RateLimitPolicy
from password_gateway.sessions import SessionManager
from password_gateway.state import GatewayState


class GatewayHTTPServer(ThreadingHTTPServer):
    """Threaded listener whose handler shares gateway state."""

    allow_reuse_address = True
    daemon_threads = True


class GatewayIPv6HTTPServer(GatewayHTTPServer):
    """IPv6 variant of the threaded listener."""

    address_family = socket.AF_INET6


def _server_for(
    config: GatewayConfig, state: GatewayState, listener: ListenerConfig
) -> GatewayHTTPServer:
    server_type = (
        GatewayIPv6HTTPServer if ":" in listener.listen_host else GatewayHTTPServer
    )
    server = server_type(
        (listener.listen_host, listener.listen_port), GatewayRequestHandler
    )
    server.gateway_state = state
    server.listener = listener
    if listener.tls_cert is not None and listener.tls_key is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(listener.tls_cert), str(listener.tls_key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def run_server_group(config: GatewayConfig, shutdown: Event) -> None:
    """Bind every configured listener, serve until signaled, then close all."""
    state = GatewayState(
        config,
        SessionManager(config.session_key, config.session_ttl_seconds),
        LoginRateLimiter(
            RateLimitPolicy(
                config.max_login_attempts,
                config.login_window_seconds,
                config.login_block_seconds,
            )
        ),
    )
    servers: list[GatewayHTTPServer] = []
    threads: list[threading.Thread] = []
    started: list[GatewayHTTPServer] = []
    try:
        for listener in config.listeners:
            servers.append(_server_for(config, state, listener))
        for server in servers:
            thread = threading.Thread(
                target=server.serve_forever,
                name=f"password-gateway-{server.server_port}",
                daemon=True,
            )
            thread.start()
            threads.append(thread)
            started.append(server)
        addresses = ",".join(
            f"{listener.listen_host}:{listener.listen_port}"
            for listener in config.listeners
        )
        print(f"READY listeners={len(servers)} addresses={addresses}", flush=True)
        shutdown.wait()
    finally:
        for server in started:
            server.shutdown()
        for server in servers:
            server.server_close()
        for thread in threads:
            thread.join()


def shutdown_event() -> Event:
    """Create an event set by SIGINT or SIGTERM in the main thread."""
    event = Event()

    def stop(signum: int, frame: FrameType | None) -> None:
        event.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    return event
