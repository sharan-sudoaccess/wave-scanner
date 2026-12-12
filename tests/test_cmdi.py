"""Command injection: benign output- and time-based confirmation, no false positives."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer, RecordedRequest
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.modules import Target
from wavescan.modules.cmdi import CommandInjectionModule

_ARITH = re.compile(r"echo (wci\w+)\$\(\((\d+)\*(\d+)\)\)")
_SLEEP = re.compile(r"sleep (\d+)")
_PING = re.compile(r"ping -n (\d+)")


def shell_exec(val: str) -> MockResponse:
    """Mock a server that passes `val` to a shell: runs echo-arithmetic and sleep."""
    out = ""
    m = _ARITH.search(val)
    if m:
        out = m.group(1) + str(int(m.group(2)) * int(m.group(3)))
    delay = 0.0
    s = _SLEEP.search(val)
    if s:
        delay = float(s.group(1))
    p = _PING.search(val)
    if p:
        delay = float(p.group(1)) - 1  # ping -n N pauses ~N-1s
    return MockResponse(200, f"<pre>exec: {val}</pre>{out}", delay=delay)


@pytest.fixture
def run_cmdi(make_config: Callable[..., ScanConfig]):
    def go(url: str, **cfg) -> list:
        config = make_config(cmdi_delay=cfg.pop("cmdi_delay", 1.0), **cfg)
        with HttpClient(config) as client:
            return CommandInjectionModule(client).run(Target(url), config)

    return go


def test_output_based_confirmed(mock_server: MockServer, run_cmdi) -> None:
    mock_server.route("/ping", lambda r: shell_exec(r.param("host")))
    findings = run_cmdi(mock_server.url + "/ping?host=1.1.1.1")
    assert len(findings) == 1
    f = findings[0]
    assert f.severity.value == "critical" and f.status == "confirmed"
    assert f.details["technique"] == "output-based"


@pytest.mark.slow
def test_time_based_confirmed(mock_server: MockServer, run_cmdi) -> None:
    """Endpoint that only reacts to sleep (no arithmetic echo) -> time-based path."""
    def only_sleep(r: RecordedRequest) -> MockResponse:
        val = r.param("host")
        s = _SLEEP.search(val)
        return MockResponse(200, "<p>ok</p>", delay=float(s.group(1)) if s else 0.0)

    mock_server.route("/p", only_sleep)
    findings = run_cmdi(mock_server.url + "/p?host=x", cmdi_delay=1.0)
    assert len(findings) == 1
    assert findings[0].details["technique"] == "time-based"
    assert findings[0].severity.value == "critical"


def test_reflection_without_execution_does_not_fire(mock_server: MockServer, run_cmdi) -> None:
    """Payload is echoed literally but never executed -> no finding (reflection != RCE)."""
    mock_server.route("/e", lambda r: MockResponse(200, f"<p>you said: {r.param('host')}</p>"))
    assert run_cmdi(mock_server.url + "/e?host=x") == []


@pytest.mark.slow
def test_slow_but_safe_endpoint_does_not_fire(mock_server: MockServer, run_cmdi) -> None:
    """Constant latency that ignores the payload: the differential sees no change."""
    mock_server.route("/slow", MockResponse(200, "<p>always slow</p>", delay=0.3))
    assert run_cmdi(mock_server.url + "/slow?host=x", cmdi_delay=1.0) == []


def test_no_parameters(mock_server: MockServer, run_cmdi) -> None:
    mock_server.route("/", MockResponse(200, "<p>home</p>"))
    assert run_cmdi(mock_server.url + "/") == []
