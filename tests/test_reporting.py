"""JSON, HTML and console report generation."""

from __future__ import annotations

import io
import json
from typing import Any

from wavescan.core.evidence import Finding
from wavescan.reporting import console
from wavescan.reporting.html_report import build_html, write_html_report
from wavescan.reporting.json_report import build_report, write_json_report

XSS_PAYLOAD = "<script>alert(1)</script>"


def finding(**over: Any) -> Finding:
    params: dict[str, Any] = {
        "vuln_class": "xss-reflected", "severity": "high", "confidence": 0.9,
        "url": "https://example.com/s?q=1", "parameter": "q", "payload": "safe",
        "evidence": "reflected unencoded", "reproduction_steps": ["GET https://example.com/s?q=1"],
        "module": "xss",
    }
    params.update(over)
    return Finding(**params)


def make_report(findings: list[Finding]) -> dict:
    return build_report(findings, targets=["https://example.com/"], scope=("example.com",), modules=["xss", "sqli"])


# --- JSON -------------------------------------------------------------------

def test_json_report_roundtrips(tmp_path) -> None:
    report = make_report([finding()])
    path = write_json_report(report, tmp_path)
    loaded = json.loads(path.read_text())
    assert loaded["summary"]["total"] == 1
    assert loaded["findings"][0]["vuln_class"] == "xss-reflected"


# --- HTML -------------------------------------------------------------------

def test_html_is_document_and_sorted(tmp_path) -> None:
    report = make_report([
        finding(severity="low", vuln_class="low-thing", url="https://example.com/a"),
        finding(severity="critical", vuln_class="crit-thing", url="https://example.com/b"),
    ])
    html = build_html(report)
    assert html.startswith("<!DOCTYPE html>")
    # critical card appears before the low card (findings are severity-sorted)
    assert html.index("crit-thing") < html.index("low-thing")
    path = write_html_report(report, tmp_path)
    assert path.suffix == ".html" and path.read_text().startswith("<!DOCTYPE html>")


def test_html_escapes_payloads() -> None:
    """A captured XSS payload must never render as live markup in the report."""
    report = make_report([finding(payload=XSS_PAYLOAD, evidence=f"reflected: {XSS_PAYLOAD}")])
    html = build_html(report)
    assert XSS_PAYLOAD not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_html_handles_no_findings() -> None:
    html = build_html(make_report([]))
    assert "No findings" in html


# --- console ----------------------------------------------------------------

def test_console_plain_has_no_ansi() -> None:
    out = console.render(make_report([finding(severity="critical")]), color=False)
    assert "\033[" not in out
    assert "critical" in out and "xss-reflected" in out
    assert "1 finding(s)" in out


def test_console_color_has_ansi() -> None:
    out = console.render(make_report([finding(severity="critical")]), color=True)
    assert "\033[" in out


def test_console_truncates_long_url() -> None:
    long_url = "https://example.com/" + "a" * 200
    out = console.render(make_report([finding(url=long_url)]), color=False)
    assert "…" in out
    assert long_url not in out


def test_console_respects_no_color_env(monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    stream = io.StringIO()
    stream.isatty = lambda: True  # type: ignore[method-assign]
    console.print_report(make_report([finding()]), stream=stream)
    assert "\033[" not in stream.getvalue()


def test_console_no_findings_line() -> None:
    out = console.render(make_report([]), color=False)
    assert "no findings" in out and "0 finding(s)" in out
