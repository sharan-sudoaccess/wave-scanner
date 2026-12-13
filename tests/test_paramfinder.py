"""Hidden-parameter discovery: reflection and behavioral differential, with the
no-false-positive guarantees that matter most (ignored params, dynamic pages)."""

from __future__ import annotations

import secrets
from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer, RecordedRequest
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.modules import Target, available_modules
from wavescan.modules.paramfinder import ParameterFinderModule


@pytest.fixture
def run_paramfinder(make_config: Callable[..., ScanConfig]):
    def go(url: str, **cfg) -> list:
        config = make_config(**cfg)
        with HttpClient(config) as client:
            return ParameterFinderModule(client).run(Target(url), config)

    return go


def by_param(findings) -> dict[str, object]:
    return {f.parameter: f for f in findings}


# --- reflection -------------------------------------------------------------

def test_reflected_parameter_is_discovered(mock_server: MockServer, run_paramfinder) -> None:
    """Only the parameter whose value is echoed back is reported, and as reflected."""

    def handler(req: RecordedRequest) -> MockResponse:
        v = req.param("redirect")
        return MockResponse(200, f"<html>go to {v} now</html>" if v else "<html>home</html>")

    mock_server.route("/app", handler)
    findings = run_paramfinder(
        mock_server.url + "/app", param_wordlist=("redirect", "debug", "foo", "bar", "id")
    )
    found = by_param(findings)
    assert set(found) == {"redirect"}
    f = found["redirect"]
    assert f.details["type"] == "reflected-parameter"
    assert f.severity.value == "low" and f.confidence >= 0.8
    assert f.status == "confirmed"


def test_reflection_survives_an_unstable_baseline(mock_server: MockServer, run_paramfinder) -> None:
    """A page whose length changes every load must not spawn behavioral findings,
    yet a genuinely reflected parameter is still caught."""

    def handler(req: RecordedRequest) -> MockResponse:
        body = "<p>" + "z" * secrets.randbelow(500) + "</p>"  # random size -> unstable
        cb = req.param("cb")
        if cb:
            body += f"<cb>{cb}</cb>"
        return MockResponse(200, body)

    mock_server.route("/n", handler)
    findings = run_paramfinder(mock_server.url + "/n", param_wordlist=("cb", "debug", "page", "q"))
    found = by_param(findings)
    assert set(found) == {"cb"}  # reflection yes; noise did NOT manufacture behavioral hits
    assert found["cb"].details["type"] == "reflected-parameter"


# --- behavioral -------------------------------------------------------------

def test_behavioral_parameter_via_length_change(mock_server: MockServer, run_paramfinder) -> None:
    """A parameter that changes the body without reflecting its value is found
    behaviorally, flagged for manual review (body-only signal)."""

    def handler(req: RecordedRequest) -> MockResponse:
        return MockResponse(200, "DEBUG: " + "x" * 800) if req.param("debug") else MockResponse(200, "ok")

    mock_server.route("/app", handler)
    findings = run_paramfinder(mock_server.url + "/app", param_wordlist=("debug", "foo", "bar", "id", "page"))
    found = by_param(findings)
    assert set(found) == {"debug"}
    f = found["debug"]
    assert f.details["type"] == "behavioral-parameter" and f.details["status_change"] is False
    assert f.severity.value == "info"
    assert f.needs_manual_review  # 0.65 < 0.7: not asserted as certain


def test_behavioral_parameter_via_status_change(mock_server: MockServer, run_paramfinder) -> None:
    def handler(req: RecordedRequest) -> MockResponse:
        return MockResponse(403, "forbidden") if req.param("admin") else MockResponse(200, "ok")

    mock_server.route("/app", handler)
    findings = run_paramfinder(mock_server.url + "/app", param_wordlist=("admin", "foo", "bar", "id"))
    found = by_param(findings)
    assert set(found) == {"admin"}
    f = found["admin"]
    assert f.details["status_change"] is True
    assert f.severity.value == "low" and f.confidence >= 0.8 and f.status == "confirmed"


# --- no false positives -----------------------------------------------------

def test_ignored_parameters_are_not_reported(mock_server: MockServer, run_paramfinder) -> None:
    """A page that ignores every parameter yields nothing — including the random
    control parameters used for calibration."""
    mock_server.route("/app", MockResponse(200, "static page, same for everyone"))
    findings = run_paramfinder(
        mock_server.url + "/app", param_wordlist=("debug", "admin", "redirect", "id", "page", "q")
    )
    assert findings == []


def test_parameters_already_in_the_url_are_skipped(mock_server: MockServer, run_paramfinder) -> None:
    """``q`` is present in the target URL, so it is never a 'hidden' candidate,
    even though the endpoint reflects it; ``debug`` (truly hidden) still is."""

    def handler(req: RecordedRequest) -> MockResponse:
        return MockResponse(200, f"q={req.param('q')} debug={req.param('debug')}")

    mock_server.route("/search", handler)
    findings = run_paramfinder(mock_server.url + "/search?q=hello", param_wordlist=("q", "debug", "id"))
    found = by_param(findings)
    assert "q" not in found
    assert "debug" in found and found["debug"].details["type"] == "reflected-parameter"


# --- registry ---------------------------------------------------------------

def test_module_is_registered_and_implemented() -> None:
    modules = available_modules()
    assert "paramfinder" in modules
    assert modules["paramfinder"].implemented
