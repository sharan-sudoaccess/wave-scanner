"""Subdomain + endpoint discovery: scope-bound resolve and soft-404 handling."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.core.scope import ScopePolicy
from wavescan.modules import Target
from wavescan.modules.finder import FinderModule


@pytest.fixture
def run_finder(make_config: Callable[..., ScanConfig]):
    def go(url: str, **cfg) -> list:
        config = make_config(**cfg)
        with HttpClient(config) as client:
            return FinderModule(client).run(Target(url), config)

    return go


def endpoints(findings) -> dict[str, dict]:
    return {f.url.rsplit("/", 1)[-1]: f for f in findings if f.details["type"] == "endpoint"}


# --- endpoint discovery -----------------------------------------------------

def test_discovers_real_paths_and_skips_missing(mock_server: MockServer, run_finder) -> None:
    mock_server.route("/admin", MockResponse(403, "forbidden"))
    mock_server.route("/api", MockResponse(200, "API root"))
    # "/missing" is unrouted -> 404, and differs from nothing to report.
    findings = run_finder(mock_server.url + "/", path_wordlist=("admin", "api", "missing"))
    found = endpoints(findings)
    assert set(found) == {"admin", "api"}
    assert found["admin"].details["protected"] and found["admin"].severity.value == "low"
    assert found["api"].details["status"] == 200


def test_catch_all_identical_body_not_flagged(mock_server: MockServer, run_finder) -> None:
    """When every path (incl. the random soft-404 probe) returns identical content,
    nothing is 'discovered'."""
    same = MockResponse(200, "<p>same everywhere</p>")
    mock_server.route("/admin", same)
    mock_server.route("/wave-nonexistent-a8f3e9c1b2d4", same)  # the soft-404 probe path
    findings = run_finder(mock_server.url + "/", path_wordlist=("admin",))
    assert endpoints(findings) == {}


def test_server_error_not_flagged(mock_server: MockServer, run_finder) -> None:
    mock_server.route("/boom", MockResponse(500, "error"))
    assert endpoints(run_finder(mock_server.url + "/", path_wordlist=("boom",))) == {}


# --- subdomain discovery via scope policy -----------------------------------

def _resolver(table: dict[str, list[str]]):
    def resolve(host: str) -> list[str]:
        if host in table:
            return table[host]
        raise OSError("NXDOMAIN")

    return resolve


def test_subdomain_discovery_in_scope(make_config: Callable[..., ScanConfig]) -> None:
    # Exercise subdomain discovery directly: the fake host app.test.local has no
    # HTTP server, so running full endpoint discovery would make real failing
    # DNS/HTTP calls. Subdomain discovery is DNS-only via the scope policy.
    resolver = _resolver({"api.test.local": ["93.184.216.34"], "admin.test.local": ["93.184.216.35"]})
    scope = ScopePolicy(["*.test.local", "127.0.0.1"], allow_private=True, resolver=resolver)
    config = make_config(scope=scope, subdomain_wordlist=("api", "admin", "nope"))
    with HttpClient(config) as client:
        findings = FinderModule(client)._find_subdomains(Target("http://app.test.local/"), config)
    subs = {f.details["host"] for f in findings if f.details["type"] == "subdomain"}
    assert subs == {"api.test.local", "admin.test.local"}


def test_no_subdomains_when_scope_is_exact_host(make_config: Callable[..., ScanConfig]) -> None:
    scope = ScopePolicy(["app.test.local", "127.0.0.1"], allow_private=True, resolver=_resolver({}))
    config = make_config(scope=scope, subdomain_wordlist=("api", "admin"))
    with HttpClient(config) as client:
        findings = FinderModule(client)._find_subdomains(Target("http://app.test.local/"), config)
    assert [f for f in findings if f.details["type"] == "subdomain"] == []
