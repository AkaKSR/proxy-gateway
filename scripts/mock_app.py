"""Local-interface application fixture for gateway E2E and browser QA."""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import FrameType

_WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class MockHTTPServer(ThreadingHTTPServer):
    """HTTP fixture with a value-free access log."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host: str, port: int, access_log: Path | None = None) -> None:
        self.records: list[dict[str, str | list[str]]] = []
        self.records_lock = threading.Lock()
        self.access_log = access_log
        super().__init__((host, port), MockRequestHandler)

    def record(self, method: str, path: str, cookie_names: list[str]) -> None:
        row: dict[str, str | list[str]] = {
            "method": method,
            "path": path,
            "cookie_names": cookie_names,
        }
        with self.records_lock:
            self.records.append(row)
            if self.access_log is not None:
                with self.access_log.open("a", encoding="utf-8") as output:
                    output.write(json.dumps(row, ensure_ascii=False) + "\n")


class MockRequestHandler(BaseHTTPRequestHandler):
    """Mock application routes that expose proxy behavior without secrets."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: str) -> None:
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._unsupported
        raise AttributeError(name)

    def _cookie_names(self) -> list[str]:
        names = {
            part.strip().partition("=")[0]
            for part in (self.headers.get("Cookie") or "").split(";")
            if part.strip()
        }
        return sorted(names)

    def _record(self) -> None:
        self.server.record(self.command, self.path, self._cookie_names())

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _echo(self, body: bytes = b"") -> None:
        value = {
            "method": self.command,
            "path": self.path,
            "body": body.decode("utf-8", errors="replace"),
            "cookie_names": self._cookie_names(),
        }
        self._send(
            200,
            json.dumps(value).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def do_GET(self) -> None:
        self._record()
        if self.path == "/":
            page = (
                "<!doctype html><html lang='ko'><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>모의 앱</title><style>"
                "html{color-scheme:light dark}body{margin:0;font:17px/1.5 system-ui,sans-serif;"
                "background:Canvas;color:CanvasText}main{max-width:640px;margin:0 auto;padding:32px 16px}"
                "h1{font-size:24px;line-height:1.3}p{max-width:60ch}"
                "</style><main><h1>보호된 앱 화면</h1>"
                "<p>인증된 요청으로 mock upstream에 연결했습니다.</p></main></html>"
            ).encode("utf-8")
            self._send(200, page, "text/html; charset=utf-8")
        elif self.path.startswith("/api/echo"):
            self._echo()
        elif self.path == "/api/redirect-absolute":
            host, port = self.server.server_address[:2]
            authority_host = f"[{host}]" if ":" in host else host
            self.send_response(302)
            self.send_header(
                "Location",
                f"http://{authority_host}:{port}/app/redirect-target?ok=1",
            )
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/app/redirect-target?ok=1":
            self._send(200, b"redirect target reached\n", "text/plain; charset=utf-8")
        elif self.path.startswith("/api/redirect"):
            self.send_response(302)
            self.send_header("Location", "/app?return=redirect")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/api/sse"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            for event in (b"data: first\n\n", b"data: second\n\n"):
                self.wfile.write(f"{len(event):X}\r\n".encode("ascii"))
                self.wfile.write(event + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            self.close_connection = True
        elif self.path.startswith("/ws"):
            self._websocket()
        else:
            self._send(404, b"Mock app 404\n", "text/plain; charset=utf-8")

    def do_HEAD(self) -> None:
        self._record()
        self._send(200, b"", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        body = self._body()
        self._record()
        self._echo(body)

    def _read_exact(self, size: int) -> bytes:
        result = bytearray()
        while len(result) < size:
            chunk = self.rfile.read(size - len(result))
            if not chunk:
                raise OSError("WebSocket client closed during frame")
            result.extend(chunk)
        return bytes(result)

    def _websocket(self) -> None:
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self._send(400, b"Missing WebSocket key\n", "text/plain; charset=utf-8")
            return
        accept = base64.b64encode(
            hashlib.sha1((key + _WEBSOCKET_GUID).encode("ascii")).digest()
        ).decode("ascii")
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        first, second = self._read_exact(2)
        length = second & 0x7F
        if length == 126:
            length = int.from_bytes(self._read_exact(2), "big")
        elif length == 127:
            length = int.from_bytes(self._read_exact(8), "big")
        mask = self._read_exact(4) if second & 0x80 else b""
        payload = self._read_exact(length)
        if mask:
            payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        frame = bytes((0x80 | (first & 0x0F), len(payload))) + payload
        self.wfile.write(frame)
        self.wfile.flush()

    def _unsupported(self) -> None:
        self._record()
        self._echo()


def create_server(host: str, port: int, access_log: Path | None = None) -> MockHTTPServer:
    """Create a fixture server on loopback or an assigned local interface."""
    local_addresses = {
        result[4][0]
        for result in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    }
    if not ipaddress.ip_address(host).is_loopback and host not in local_addresses:
        raise ValueError("mock app must bind to an address assigned to this host")
    return MockHTTPServer(host, port, access_log)


def _listen_address(value: str) -> tuple[str, int]:
    host, separator, raw_port = value.rpartition(":")
    if not separator or not raw_port.isdecimal():
        raise argparse.ArgumentTypeError("listen must be HOST:PORT")
    port = int(raw_port)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be from 0 to 65535")
    return host, port


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", type=_listen_address, default=("127.0.0.1", 18338))
    parser.add_argument("--access-log", type=Path)
    args = parser.parse_args()
    host, port = args.listen
    server = create_server(host, port, args.access_log)
    shutdown = threading.Event()

    def stop(signum: int, frame: FrameType | None) -> None:
        shutdown.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(f"READY mock-app host={host} port={server.server_port}", flush=True)
    shutdown.wait()
    server.shutdown()
    server.server_close()
    thread.join()
    print("STOPPED mock-app", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
