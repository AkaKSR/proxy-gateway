"""Response-header rewriting tests for the authenticated proxy boundary."""

from __future__ import annotations

import unittest
from dataclasses import replace

from password_gateway.config import ListenerConfig
from password_gateway.redirects import rewrite_response_header


def _listener() -> ListenerConfig:
    return ListenerConfig(
        "127.0.0.1",
        18000,
        "http",
        "example.test",
        8080,
        "",
        None,
        None,
        None,
        False,
    )


class ProxyRedirectTests(unittest.TestCase):
    def test_rewrites_location_and_content_location_for_same_origin(self) -> None:
        listener = _listener()
        for name in ("Location", "Content-Location"):
            with self.subTest(name=name):
                self.assertEqual(
                    rewrite_response_header(
                        name,
                        "http://example.test:8080/next?q=1#result",
                        listener,
                    ),
                    "/next?q=1#result",
                )

    def test_strips_upstream_prefix_only_at_a_path_boundary(self) -> None:
        listener = replace(_listener(), upstream_prefix="/app")

        self.assertEqual(
            rewrite_response_header(
                "Location", "http://example.test:8080/app/next?q=1", listener
            ),
            "/next?q=1",
        )
        self.assertEqual(
            rewrite_response_header(
                "Location", "http://example.test:8080/application/next", listener
            ),
            "http://example.test:8080/application/next",
        )

    def test_matches_case_insensitive_host_and_default_port(self) -> None:
        listener = replace(_listener(), upstream_port=80)

        self.assertEqual(
            rewrite_response_header(
                "Location", "HTTP://EXAMPLE.TEST:80/next", listener
            ),
            "/next",
        )
        explicit_invalid_port = "http://example.test:0/next"
        self.assertEqual(
            rewrite_response_header(
                "Location", explicit_invalid_port, listener
            ),
            explicit_invalid_port,
        )

    def test_matches_bracketed_ipv6_authority(self) -> None:
        listener = replace(
            _listener(), upstream_host="2001:db8::1", upstream_port=80
        )

        self.assertEqual(
            rewrite_response_header(
                "Location", "http://[2001:DB8::1]/next", listener
            ),
            "/next",
        )
        self.assertEqual(
            rewrite_response_header(
                "Location",
                "http://[2001:db8::1]:80/next",
                replace(
                    listener,
                    public_url="https://[2001:db8::2]:18000",
                ),
            ),
            "https://[2001:db8::2]:18000/next",
        )

    def test_leaves_foreign_origin_and_relative_locations_unchanged(self) -> None:
        listener = _listener()
        for value in (
            "https://example.test:8080/next",
            "http://other.test:8080/next",
            "/next?q=1",
            "../next",
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    rewrite_response_header("Location", value, listener), value
                )

    def test_rewrites_refresh_url_and_absolute_public_url(self) -> None:
        self.assertEqual(
            rewrite_response_header(
                "Refresh",
                '5; URL="http://example.test:8080/app/next?q=1"',
                replace(
                    _listener(),
                    upstream_prefix="/app",
                    public_url="https://111.111.111.11:18000/gateway",
                ),
            ),
            '5; URL="https://111.111.111.11:18000/gateway/next?q=1"',
        )

    def test_removes_only_cookie_domain_equal_to_upstream_host(self) -> None:
        listener = _listener()

        self.assertEqual(
            rewrite_response_header(
                "Set-Cookie",
                "app_session=x; Path=/; Domain=.EXAMPLE.TEST; HttpOnly",
                listener,
            ),
            "app_session=x; Path=/; HttpOnly",
        )
        foreign_cookie = "other=x; Domain=other.test; Path=/"
        self.assertEqual(
            rewrite_response_header("Set-Cookie", foreign_cookie, listener),
            foreign_cookie,
        )


if __name__ == "__main__":
    unittest.main()
