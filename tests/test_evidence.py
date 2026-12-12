"""Finding model invariants, deduplication, and baseline capture."""

from __future__ import annotations

from typing import Any

import pytest

from tests.mockserver import MockResponse, MockServer, RecordedRequest
from wavescan.core.baseline import capture_baseline
from wavescan.core.evidence import Finding, Severity, deduplicate, endpoint_key
from wavescan.core.http import HttpClient


def make_finding(**overrides: Any) -> Finding:
    params: dict[str, Any] = {
        "vuln_class": "xss-reflected",
        "severity": "high",
        "confidence": 0.95,
        "url": "https://example.com/search?q=1",
        "parameter": "q",
        "payload": "<x>",
        "evidence": "reflected unencoded in HTML body: <x>",
        "reproduction_steps": ["GET https://example.com/search?q=<x>"],
        "module": "xss",
    }
    params.update(overrides)
    return Finding(**params)


class TestFinding:
    def test_requires_evidence(self) -> None:
        with pytest.raises(ValueError, match="evidence"):
            make_finding(evidence="   ")

    def test_requires_reproduction_steps(self) -> None:
        with pytest.raises(ValueError, match="reproduction"):
            make_finding(reproduction_steps=[])

    @pytest.mark.parametrize("confidence", [-0.1, 1.01])
    def test_confidence_bounds(self, confidence: float) -> None:
        with pytest.raises(ValueError):
            make_finding(confidence=confidence)

    def test_low_confidence_flagged_for_review(self) -> None:
        assert make_finding(confidence=0.5).status == "needs manual review"
        assert make_finding(confidence=0.9).status == "confirmed"

    def test_severity_coerced_and_serialised(self) -> None:
        f = make_finding(severity="critical")
        assert f.severity is Severity.CRITICAL
        assert f.to_dict()["severity"] == "critical"

    def test_id_stable_across_payloads_and_param_values(self) -> None:
        a = make_finding(payload="<x>", url="https://example.com/search?q=1")
        b = make_finding(payload="<svg>", url="https://EXAMPLE.com:443/search?q=2")
        c = make_finding(parameter="other")
        assert a.id == b.id
        assert a.id != c.id


def test_endpoint_key_normalises() -> None:
    assert endpoint_key("HTTPS://Example.com:443/a?x=1#f") == "https://example.com/a"
    assert endpoint_key("http://example.com:8080") == "http://example.com:8080/"


def test_deduplicate_keeps_highest_confidence_and_sorts() -> None:
    weak = make_finding(confidence=0.6, payload="a")
    strong = make_finding(confidence=0.9, payload="b")
    info = make_finding(vuln_class="missing-header", severity="info", parameter=None)
    result = deduplicate([weak, info, strong])
    assert result == [strong, info]


def test_baseline_stable_endpoint(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/static", MockResponse(body="same"))
    baseline = capture_baseline(client, "GET", mock_server.url + "/static", samples=3)
    assert baseline.stable and baseline.status == 200
    assert len(mock_server.requests) == 3


def test_baseline_detects_dynamic_endpoint(client: HttpClient, mock_server: MockServer) -> None:
    counter = iter(range(100))

    def dynamic(_: RecordedRequest) -> MockResponse:
        return MockResponse(body=f"csrf={next(counter)}")

    mock_server.route("/dynamic", dynamic)
    baseline = capture_baseline(client, "GET", mock_server.url + "/dynamic", samples=3)
    assert not baseline.stable
    assert baseline.length_range == (6, 6)
