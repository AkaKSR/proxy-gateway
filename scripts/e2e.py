"""Run real gateway E2E checks against the local mock application."""

from __future__ import annotations

import base64
import http.client
import json
import os
import selectors
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from mock_app import create_server  # noqa: E402
from password_gateway.passwords import hash_password  # noqa: E402
from password_gateway.setup import set_password  # noqa: E402

_TEST_PASSWORD = "local-test-password"
_EVIDENCE = Path.home() / ".dori" / "evidence" / "password-gateway-20261204" / "e2e"


class E2EFailure(Exception):
    """A named gateway scenario did not meet its observable result."""


def _require(condition: bool, label: str, report) -> None:
    if not condition:
        report(f"FAIL {label}")
        raise E2EFailure(label)
    report(f"PASS {label}")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _local_ipv4() -> str:
    """Choose an assigned non-loopback IPv4 address when one is available."""
    addresses = {
        result[4][0]
        for result in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    }
    return next(
        (address for address in sorted(addresses) if not address.startswith("127.")),
        "127.0.0.1",
    )


def _wait_ready(process: subprocess.Popen[str]) -> str:
    if process.stdout is None:
        raise E2EFailure("gateway stdout pipe was not created")
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout=10):
            raise E2EFailure("gateway did not emit its READY line")
    line = process.stdout.readline().strip()
    if not line.startswith("READY "):
        raise E2EFailure(f"gateway startup failed: {line or 'process exited'}")
    return line


def _request(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def _read_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise E2EFailure("WebSocket closed before a complete frame")
        result.extend(chunk)
    return bytes(result)


def _websocket_echo(port: int, cookie: str) -> bytes:
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    sock = socket.create_connection(("127.0.0.1", port), timeout=8)
    try:
        request = (
            f"GET /ws?room=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            f"Cookie: {cookie}; app_pref=dark\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        response = bytearray()
        while b"\r\n\r\n" not in response:
            response.extend(sock.recv(1))
            if len(response) > 8192:
                raise E2EFailure("WebSocket handshake headers exceeded the limit")
        if not response.startswith(b"HTTP/1.1 101"):
            raise E2EFailure(f"WebSocket handshake failed: {response.splitlines()[0]!r}")
        payload = b"gateway echo"
        mask = b"\x01\x02\x03\x04"
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        sock.sendall(bytes((0x81, 0x80 | len(payload))) + mask + masked)
        first, second = _read_exact(sock, 2)
        if second & 0x80:
            raise E2EFailure("server WebSocket frame was unexpectedly masked")
        length = second & 0x7F
        if length == 126:
            length = int.from_bytes(_read_exact(sock, 2), "big")
        elif length == 127:
            length = int.from_bytes(_read_exact(sock, 8), "big")
        if first & 0x0F != 1:
            raise E2EFailure("upstream did not echo a WebSocket text frame")
        return _read_exact(sock, length)
    finally:
        sock.close()


def run() -> int:
    _EVIDENCE.mkdir(parents=True, exist_ok=True)
    stamp = __import__("datetime").datetime.now().strftime("%Y%m%d-%H%M%S")
    transcript_path = _EVIDENCE / f"e2e-{stamp}.txt"
    access_log = _EVIDENCE / f"mock-access-{stamp}.jsonl"
    results: list[str] = []

    def report(line: str) -> None:
        print(line, flush=True)
        results.append(line)

    gateway: subprocess.Popen[str] | None = None
    mock = None
    mock_thread: threading.Thread | None = None
    exit_code = 1
    try:
        access_log.touch(mode=0o600, exist_ok=False)
        upstream_host = _local_ipv4()
        mock = create_server(upstream_host, 0, access_log)
        mock_thread = threading.Thread(target=mock.serve_forever, daemon=True)
        mock_thread.start()
        gateway_port = _free_port()
        with tempfile.TemporaryDirectory(prefix="password-gateway-e2e-") as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "listeners": [
                            {
                                "listen": f"127.0.0.1:{gateway_port}",
                                "upstream": f"http://{upstream_host}:{mock.server_port}",
                            }
                        ],
                        "password_hash": "",
                        "session_key": base64.urlsafe_b64encode(
                            secrets.token_bytes(32)
                        ).decode("ascii").rstrip("="),
                        "max_login_attempts": 5,
                    }
                ),
                encoding="utf-8",
            )
            set_password(config_path, _TEST_PASSWORD, _TEST_PASSWORD)
            gateway = subprocess.Popen(
                [
                    sys.executable,
                    str(ROOT / "gateway.py"),
                    "serve",
                    "--config",
                    str(config_path),
                ],
                cwd=ROOT,
                env=os.environ.copy(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            ready = _wait_ready(gateway)
            report(f"PASS local servers ready: {ready}; upstream={upstream_host}")
            if upstream_host == "127.0.0.1":
                report("INFO no assigned non-loopback IPv4 address; using loopback fallback")

            status, headers, body = _request(gateway_port, "GET", "/")
            _require(
                status == 200 and "비밀번호 확인".encode() in body,
                "E2E (a): unauthenticated GET / shows the Korean password page",
                report,
            )
            login_status, _, login_body = _request(gateway_port, "GET", "/login")
            _require(
                login_status == 200 and "name=\"password\"".encode() in login_body,
                "E2E (a): GET /login shows the labeled password form",
                report,
            )

            unauthenticated = [
                ("GET", "/api/echo?private=1", None, None),
                ("POST", "/api/echo", b"payload=blocked", {"Content-Type": "application/x-www-form-urlencoded"}),
                ("HEAD", "/api/echo", None, None),
                ("OPTIONS", "/api/echo", None, None),
                ("FROB", "/api/echo", None, None),
                ("POST", "/__gateway/logout", b"", {"Content-Length": "0"}),
            ]
            for method, path, data, request_headers in unauthenticated:
                code, response_headers, response_body = _request(
                    gateway_port, method, path, data, request_headers
                )
                _require(
                    code == 404
                    and response_headers.get("Content-Type", "").startswith("text/plain")
                    and (method == "HEAD" or response_body == b"404 Not Found\n"),
                    f"E2E (d): unauthenticated {method} {path} returns plain 404",
                    report,
                )
            _require(
                not mock.records,
                "E2E (d): mock access log remains empty for unauthenticated paths/methods",
                report,
            )

            wrong = urlencode({"password": "wrong-test-password"}).encode("ascii")
            status, _, body = _request(
                gateway_port,
                "POST",
                "/login",
                wrong,
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            _require(
                status == 401 and "비밀번호가 올바르지 않습니다".encode() in body,
                "E2E (b): wrong password displays its adjacent inline error",
                report,
            )
            _require(not mock.records, "E2E (b): wrong password is never forwarded", report)

            correct = urlencode({"password": _TEST_PASSWORD}).encode("ascii")
            status, login_headers, _ = _request(
                gateway_port,
                "POST",
                "/login",
                correct,
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            set_cookie = login_headers.get("Set-Cookie", "")
            morsel = SimpleCookie()
            morsel.load(set_cookie)
            cookie_value = morsel["password_gateway"].value if "password_gateway" in morsel else ""
            _require(
                status == 303
                and login_headers.get("Location") == "/"
                and bool(cookie_value)
                and morsel["password_gateway"]["httponly"]
                and morsel["password_gateway"]["samesite"].lower() == "strict"
                and not morsel["password_gateway"]["secure"],
                "E2E (c): correct password issues a protected session and redirects",
                report,
            )

            browser_cookie = f"password_gateway={cookie_value}; app_pref=dark"
            status, _, body = _request(
                gateway_port, "GET", "/", headers={"Cookie": browser_cookie}
            )
            _require(
                status == 200 and "보호된 앱 화면".encode() in body,
                "E2E (c): authenticated GET / returns mock app content",
                report,
            )
            _require(
                "password_gateway" not in mock.records[-1]["cookie_names"],
                "E2E (e): gateway cookie is stripped before upstream forwarding",
                report,
            )

            query = "/api/echo?value=a%2Fb&x=2"
            status, _, body = _request(
                gateway_port, "GET", query, headers={"Cookie": browser_cookie}
            )
            echoed = json.loads(body)
            _require(
                status == 200 and echoed["path"] == query,
                "E2E (e): query string reaches upstream unchanged",
                report,
            )
            post_body = b"payload=hello+world"
            status, _, body = _request(
                gateway_port,
                "POST",
                "/api/echo?post=1",
                post_body,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Cookie": browser_cookie,
                },
            )
            echoed = json.loads(body)
            _require(
                status == 200
                and echoed["path"] == "/api/echo?post=1"
                and echoed["body"] == post_body.decode("ascii"),
                "E2E (e): POST body and query reach upstream unchanged",
                report,
            )
            _require(
                "password_gateway" not in echoed["cookie_names"]
                and "app_pref" in echoed["cookie_names"],
                "E2E (e): application cookies remain while gateway cookie is removed",
                report,
            )
            status, redirect_headers, _ = _request(
                gateway_port,
                "GET",
                "/api/redirect?next=original",
                headers={"Cookie": browser_cookie},
            )
            _require(
                status == 302
                and redirect_headers.get("Location") == "/app?return=redirect",
                "E2E (e): upstream redirect status and Location remain unchanged",
                report,
            )
            status, absolute_headers, _ = _request(
                gateway_port,
                "GET",
                "/api/redirect-absolute",
                headers={"Cookie": browser_cookie},
            )
            expected_redirect = "/app/redirect-target?ok=1"
            report(
                f"INFO absolute redirect response: status={status}, "
                f"Location={absolute_headers.get('Location')!r}"
            )
            _require(
                status == 302
                and absolute_headers.get("Location") == expected_redirect,
                "E2E: absolute same-origin upstream Location is rewritten",
                report,
            )
            status, _, body = _request(
                gateway_port,
                "GET",
                expected_redirect,
                headers={"Cookie": browser_cookie},
            )
            report(f"INFO followed response: status={status}, body={body!r}")
            _require(
                status == 200 and body == b"redirect target reached\n",
                "E2E: following rewritten redirect reaches the upstream target",
                report,
            )

            status, sse_headers, sse_body = _request(
                gateway_port, "GET", "/api/sse", headers={"Cookie": browser_cookie}
            )
            _require(
                status == 200
                and sse_headers.get("Content-Type", "").startswith("text/event-stream")
                and b"data: first\n\n" in sse_body
                and b"data: second\n\n" in sse_body,
                "E2E (f): authenticated SSE events pass through",
                report,
            )
            websocket_body = _websocket_echo(gateway_port, browser_cookie)
            _require(
                websocket_body == b"gateway echo",
                "E2E (f): authenticated WebSocket upgrade and echo pass through",
                report,
            )

            status, logout_headers, _ = _request(
                gateway_port,
                "POST",
                "/__gateway/logout",
                b"",
                {"Cookie": f"password_gateway={cookie_value}"},
            )
            _require(
                status == 303
                and logout_headers.get("Location") == "/"
                and "Max-Age=0" in logout_headers.get("Set-Cookie", ""),
                "E2E (g): logout clears the session cookie",
                report,
            )
            requests_before = len(mock.records)
            status, _, body = _request(
                gateway_port,
                "GET",
                "/api/echo",
                headers={"Cookie": f"password_gateway={cookie_value}"},
            )
            _require(
                status == 404
                and body == b"404 Not Found\n"
                and len(mock.records) == requests_before,
                "E2E (g): revoked session returns 404 without upstream access",
                report,
            )
        exit_code = 0
    except E2EFailure as error:
        report(f"FAIL E2E: {error}")
    finally:
        if gateway is not None and gateway.poll() is None:
            gateway.terminate()
            try:
                gateway.wait(timeout=10)
            except subprocess.TimeoutExpired:
                gateway.kill()
                gateway.wait()
        if mock is not None:
            mock.shutdown()
            mock.server_close()
        if mock_thread is not None:
            mock_thread.join(timeout=10)
        gateway_stopped = gateway is None or gateway.poll() is not None
        mock_stopped = mock_thread is None or not mock_thread.is_alive()
        if gateway_stopped and mock_stopped:
            gateway_exit = gateway.returncode if gateway is not None else "not-started"
            mock_address = mock.server_address if mock is not None else "not-started"
            report(
                f"PASS cleanup: gateway_pid={gateway.pid if gateway is not None else 'none'} "
                f"exit={gateway_exit}; mock_addr={mock_address}; mock_thread_alive=False"
            )
        else:
            report("FAIL cleanup: a test process or mock thread remains active")
        transcript_path.write_text("\n".join(results) + "\n", encoding="utf-8")
        print(f"EVIDENCE transcript={transcript_path}", flush=True)
        print(f"EVIDENCE access_log={access_log}", flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(run())
