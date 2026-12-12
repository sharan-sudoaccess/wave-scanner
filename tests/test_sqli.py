"""SQL injection: boolean + time-based differential, no error-string matching."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer, RecordedRequest
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.modules import Target
from wavescan.modules.sqli import SqlInjectionModule

_ROWS = "<table><tr><td>alice</td></tr><tr><td>bob</td></tr></table>"
_COND = re.compile(r"AND\s+'?([^'=\s]+)'?\s*=\s*'?([^'=\s;-]+)'?", re.IGNORECASE)
_SLEEP = re.compile(r"(?:SLEEP|PG_SLEEP)\((\d+)\)", re.IGNORECASE)
_WAITFOR = re.compile(r"WAITFOR DELAY '0:0:(\d+)'", re.IGNORECASE)


def vuln_boolean(r: RecordedRequest) -> MockResponse:
    """Simulates WHERE name LIKE '%{q}%' where an injected AND x=y is evaluated."""
    q = r.param("q")
    cond = True
    m = _COND.search(q)
    if m:
        cond = m.group(1).strip() == m.group(2).strip()
    return MockResponse(200, f"<h1>Results</h1>{_ROWS if cond else '<p>no results</p>'}")


def safe_literal(r: RecordedRequest) -> MockResponse:
    """Parameterised query: the whole value is one literal; injection does nothing."""
    q = r.param("q")
    return MockResponse(200, f"<h1>Results</h1>{_ROWS if q == 'alice' else '<p>no results</p>'}")


def vuln_time(r: RecordedRequest) -> MockResponse:
    """Blind: boolean not observable, but a conditional delay executes."""
    q = r.param("q")
    d = 0.0
    if (m := _SLEEP.search(q)) or (m := _WAITFOR.search(q)):
        d = float(m.group(1))
    return MockResponse(200, "<p>constant page</p>", delay=d)


@pytest.fixture
def run_sqli(make_config: Callable[..., ScanConfig]):
    def go(url: str, **cfg) -> list:
        config = make_config(sqli_delay=cfg.pop("sqli_delay", 1.0), **cfg)
        with HttpClient(config) as client:
            return SqlInjectionModule(client).run(Target(url), config)

    return go


def test_boolean_injection_confirmed(mock_server: MockServer, run_sqli) -> None:
    mock_server.route("/search", vuln_boolean)
    findings = run_sqli(mock_server.url + "/search?q=alice")
    assert len(findings) == 1
    f = findings[0]
    assert f.vuln_class == "sql-injection" and f.severity.value == "critical"
    assert f.status == "confirmed" and f.details["technique"] == "boolean-based"


def test_literal_context_does_not_fire(mock_server: MockServer, run_sqli) -> None:
    """The v1-style trap: a parameterised endpoint where input is a plain literal.
    The always-true payload differs from the baseline, so nothing is reported."""
    mock_server.route("/search", safe_literal)
    assert run_sqli(mock_server.url + "/search?q=alice") == []


def test_static_page_does_not_fire(mock_server: MockServer, run_sqli) -> None:
    mock_server.route("/search", MockResponse(200, "<p>always the same</p>"))
    assert run_sqli(mock_server.url + "/search?q=alice") == []


@pytest.mark.slow
def test_time_based_injection_confirmed(mock_server: MockServer, run_sqli) -> None:
    mock_server.route("/item", vuln_time)
    findings = run_sqli(mock_server.url + "/item?q=1", sqli_delay=1.0)
    assert len(findings) == 1
    assert findings[0].details["technique"] == "time-based"
    assert findings[0].severity.value == "critical"


def test_no_parameters(mock_server: MockServer, run_sqli) -> None:
    mock_server.route("/", MockResponse(200, "<p>home</p>"))
    assert run_sqli(mock_server.url + "/") == []
