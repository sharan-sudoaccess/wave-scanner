"""Security misconfiguration checks."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.modules import Target
from wavescan.modules.misconfig import MisconfigurationModule

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=63072000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


@pytest.fixture
def run_misconfig(make_config: Callable[..., ScanConfig]):
    def go(url: str) -> list:
        config = make_config()
        with HttpClient(config) as client:
            return MisconfigurationModule(client).run(Target(url), config)

    return go


def types(findings) -> set[str]:
    return {f.details["type"] for f in findings}


def test_missing_headers_reported_once(mock_server: MockServer, run_misconfig) -> None:
    mock_server.route("/", MockResponse(200, "<p>hi</p>"))
    findings = run_misconfig(mock_server.url + "/")
    header_findings = [f for f in findings if f.details["type"] == "missing-security-headers"]
    assert len(header_findings) == 1
    assert set(header_findings[0].details["headers"]) == {h.lower() for h in SECURE_HEADERS}


def test_fully_secured_headers_no_header_finding(mock_server: MockServer, run_misconfig) -> None:
    mock_server.route("/", MockResponse(200, "<p>hi</p>", headers=SECURE_HEADERS))
    assert "missing-security-headers" not in types(run_misconfig(mock_server.url + "/"))


def test_git_config_exposed_is_high(mock_server: MockServer, run_misconfig) -> None:
    mock_server.route("/", MockResponse(200, "<p>hi</p>", headers=SECURE_HEADERS))
    mock_server.route("/.git/config", MockResponse(200, "[core]\n\trepositoryformatversion = 0\n"))
    findings = run_misconfig(mock_server.url + "/")
    git = [f for f in findings if f.details.get("path") == "/.git/config"]
    assert len(git) == 1 and git[0].severity.value == "high"


def test_sensitive_path_without_signature_not_reported(mock_server: MockServer, run_misconfig) -> None:
    """Catch-all 200 (SPA) at a sensitive path must NOT fire (no signature match)."""
    mock_server.route("/", MockResponse(200, "<p>hi</p>", headers=SECURE_HEADERS))
    mock_server.route("/.git/config", MockResponse(200, "<!doctype html><title>App</title>"))
    assert "exposed-sensitive-file" not in types(run_misconfig(mock_server.url + "/"))


def test_insecure_cookie_flagged(mock_server: MockServer, run_misconfig) -> None:
    mock_server.route("/", MockResponse(200, "<p>hi</p>", headers={**SECURE_HEADERS, "Set-Cookie": "sid=abc; Path=/"}))
    findings = run_misconfig(mock_server.url + "/")
    cookie = [f for f in findings if f.details["type"] == "insecure-cookie"]
    assert len(cookie) == 1 and set(cookie[0].details["missing_flags"]) == {"secure", "httponly"}


def test_secure_cookie_not_flagged(mock_server: MockServer, run_misconfig) -> None:
    headers = {**SECURE_HEADERS, "Set-Cookie": "sid=abc; Path=/; Secure; HttpOnly"}
    mock_server.route("/", MockResponse(200, "<p>hi</p>", headers=headers))
    assert "insecure-cookie" not in types(run_misconfig(mock_server.url + "/"))


def test_permissive_cors_with_credentials_is_medium(mock_server: MockServer, run_misconfig) -> None:
    headers = {**SECURE_HEADERS, "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
    mock_server.route("/", MockResponse(200, "<p>hi</p>", headers=headers))
    cors = [f for f in run_misconfig(mock_server.url + "/") if f.details["type"] == "permissive-cors"]
    assert len(cors) == 1 and cors[0].severity.value == "medium"
