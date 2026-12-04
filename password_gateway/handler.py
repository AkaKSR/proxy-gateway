"""Authentication boundary and page handlers for the gateway."""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from password_gateway.http_proxy import proxy_http
from password_gateway.passwords import verify_password
from password_gateway.proxy_types import ProxyContext
from password_gateway.responses import send_plain_response
from password_gateway.sessions import (
    SessionError,
    clear_cookie_header,
    extract_session_cookie,
    set_cookie_header,
)
from password_gateway.state import GatewayState
from password_gateway.websocket_proxy import proxy_websocket

_TEMPLATE_DIR = Path(__file__).parent / "templates"
_LOGOUT_PATH = "/__gateway/logout"


class GatewayRequestHandler(BaseHTTPRequestHandler):
    """Gate unauthenticated requests before selecting any upstream."""

    protocol_version = "HTTP/1.1"
    server_version = "PasswordGateway/1"
    sys_version = ""
    rbufsize = 0
    wbufsize = 0

    def log_message(self, format: str, *args: str) -> None:
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    def _state(self) -> GatewayState:
        return self.server.gateway_state

    def _cookie_value(self) -> str | None:
        return extract_session_cookie(
            self.headers.get("Cookie"), self._state().config.cookie_name
        )

    def _is_authenticated(self) -> bool:
        return self._state().sessions.valid(self._cookie_value())

    def _path(self) -> str:
        return urlsplit(self.path).path

    def _unauthenticated_login_route(self) -> bool:
        path = self._path()
        return (self.command == "GET" and path in {"/", "/login"}) or (
            self.command == "POST" and path == "/login"
        )

    def handle_expect_100(self) -> bool:
        if not self._is_authenticated() and not self._unauthenticated_login_route():
            send_plain_response(self, 404, "404 Not Found")
            return False
        if (
            not self._is_authenticated()
            and self.command == "POST"
            and self._state().login_limiter.retry_after(self.client_address[0])
        ):
            self.close_connection = True
            self._login_page(
                "로그인 시도가 많습니다. 잠시 후 다시 시도해 주세요.", status=429
            )
            return False
        return super().handle_expect_100()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        try:
            path = self._path()
        except ValueError:
            send_plain_response(self, 400, "400 Bad Request")
            return False
        if self._is_authenticated() or (
            (self.command == "GET" and path in {"/", "/login"})
            or (self.command == "POST" and path == "/login")
        ):
            return True
        send_plain_response(self, 404, "404 Not Found")
        return False

    def _dispatch(self) -> None:
        try:
            path = self._path()
        except ValueError:
            send_plain_response(self, 400, "400 Bad Request")
            return
        authenticated = self._is_authenticated()
        if not authenticated and self.command in {"GET", "HEAD"} and path in {"/", "/login"}:
            remaining = self._state().login_limiter.retry_after(self.client_address[0])
            if remaining:
                self._login_page(
                    f"로그인 시도가 많습니다. {remaining}초 후 다시 시도해 주세요.",
                    status=429,
                )
            else:
                self._login_page()
            return
        if not authenticated and self.command == "POST" and path == "/login":
            self._login()
            return
        if authenticated and path == _LOGOUT_PATH:
            if self.command == "GET":
                self._logout_page()
            elif self.command == "POST":
                self._logout()
            else:
                send_plain_response(self, 404, "404 Not Found")
            return
        state = self._state()
        context = ProxyContext(
            self.server.listener,
            state.config.proxy_timeout_seconds,
            state.config.cookie_name,
        )
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            proxy_websocket(self, context)
        else:
            proxy_http(self, context)

    def _login(self) -> None:
        state = self._state()
        client = self.client_address[0]
        remaining = state.login_limiter.retry_after(client)
        if remaining:
            self.close_connection = True
            self._login_page(
                f"로그인 시도가 많습니다. {remaining}초 후 다시 시도해 주세요.",
                status=429,
            )
            return
        if self.headers.get("Transfer-Encoding"):
            send_plain_response(self, 400, "400 Bad Request")
            return
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not lengths[0].isdecimal():
            send_plain_response(self, 400, "400 Bad Request")
            return
        length = int(lengths[0])
        if length > state.config.max_login_body_bytes:
            send_plain_response(self, 413, "413 Payload Too Large")
            return
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip()
        if content_type.lower() != "application/x-www-form-urlencoded":
            send_plain_response(self, 400, "400 Bad Request")
            return
        body = bytearray()
        while len(body) < length:
            chunk = self.rfile.read(length - len(body))
            if not chunk:
                send_plain_response(self, 400, "400 Bad Request")
                return
            body.extend(chunk)
        try:
            form = parse_qs(
                body.decode("utf-8"),
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=4,
            )
        except (UnicodeDecodeError, ValueError):
            self._login_page("입력 내용을 확인해 주세요.", status=400)
            return
        values = form.get("password", [])
        if len(values) != 1 or not verify_password(values[0], state.config.password_hash):
            remaining = state.login_limiter.failed(client)
            if remaining:
                self._login_page(
                    f"로그인 시도가 많습니다. {remaining}초 후 다시 시도해 주세요.",
                    status=429,
                )
            else:
                self._login_page("비밀번호가 올바르지 않습니다. 다시 입력해 주세요.", status=401)
            return
        state.login_limiter.succeeded(client)
        try:
            cookie = state.sessions.issue()
        except SessionError:
            send_plain_response(self, 503, "503 Service Unavailable")
            return
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header(
            "Set-Cookie",
            set_cookie_header(
                state.config.cookie_name,
                cookie,
                state.config.session_ttl_seconds,
                self.server.listener.secure_cookie,
            ),
        )
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _login_page(self, error: str | None = None, status: int = 200) -> None:
        document = (_TEMPLATE_DIR / "login.html").read_text(encoding="utf-8")
        stylesheet = (_TEMPLATE_DIR / "gateway.css").read_text(encoding="utf-8")
        error_block = ""
        error_attributes = 'aria-invalid="false"'
        if error is not None:
            error_block = (
                '<p id="password-error" class="error" role="alert">'
                f"{html.escape(error)}</p>"
            )
            error_attributes = (
                'aria-invalid="true" aria-describedby="password-error"'
            )
        body = (
            document.replace("{{STYLE}}", stylesheet)
            .replace("{{ERROR_BLOCK}}", error_block)
            .replace("{{ERROR_ATTRIBUTES}}", error_attributes)
        )
        self._send_html(body, status)

    def _logout_page(self) -> None:
        document = (_TEMPLATE_DIR / "logout.html").read_text(encoding="utf-8")
        stylesheet = (_TEMPLATE_DIR / "gateway.css").read_text(encoding="utf-8")
        self._send_html(document.replace("{{STYLE}}", stylesheet), 200)

    def _send_html(self, document: str, status: int) -> None:
        body = document.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _logout(self) -> None:
        state = self._state()
        state.sessions.revoke(self._cookie_value())
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header(
            "Set-Cookie",
            clear_cookie_header(
                state.config.cookie_name, self.server.listener.secure_cookie
            ),
        )
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
