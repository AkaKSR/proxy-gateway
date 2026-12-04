"""Command-line entry point for configuring and serving the gateway."""

from __future__ import annotations

import argparse
import getpass
import ssl
import sys
from collections.abc import Sequence
from pathlib import Path

from password_gateway.config import ConfigError, load_config
from password_gateway.passwords import PasswordError
from password_gateway.server import run_server_group, shutdown_event
from password_gateway.setup import SetupError, set_password


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="password-gateway")
    commands = parser.add_subparsers(dest="command", required=True)
    password = commands.add_parser("set-password", help="store a PBKDF2 password hash")
    password.add_argument("--config", type=Path, required=True)
    serve = commands.add_parser("serve", help="run configured gateway listeners")
    serve.add_argument("--config", type=Path, required=True)
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """Run one gateway command and return its process status."""
    args = _parser().parse_args(arguments)
    if args.command == "set-password":
        try:
            password = getpass.getpass("새 비밀번호: ")
            confirmation = getpass.getpass("비밀번호 확인: ")
            set_password(args.config, password, confirmation)
        except (ConfigError, PasswordError, SetupError) as error:
            print(f"오류: {error}", file=sys.stderr)
            return 2
        print("비밀번호 해시를 설정 파일에 저장했습니다.")
        return 0
    if args.command == "serve":
        try:
            config = load_config(args.config)
            run_server_group(config, shutdown_event())
        except (ConfigError, OSError, ssl.SSLError, ValueError) as error:
            print(f"gateway error: {error}", file=sys.stderr)
            return 2
        return 0
    return 2
