"""XSS module: context-aware confirmation, encoding regression, stored."""

from __future__ import annotations

import html
from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer, RecordedRequest
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.modules import Target
from wavescan.modules.xss import Context, XssModule, assess, classify_context


@pytest.fixture
def run_xss(client: HttpClient, make_config: Callable[..., ScanConfig]) -> Callable[[Target], list]:
    module = XssModule(client)
    config = make_config()
    return lambda target: module.run(target, config)


def q(req: RecordedRequest, name: str) -> str:
    return req.param(name)


# --- context classifier (pure) ---------------------------------------------

@pytest.mark.parametrize("body,needle,expected", [
    ("<p>HERE</p>", "HERE", Context.HTML_TEXT),
    ('<input value="HERE">', "HERE", Context.ATTR_DOUBLE),
    ("<input value='HERE'>", "HERE", Context.ATTR_SINGLE),
    ("<input value=HERE>", "HERE", Context.ATTR_UNQUOTED),
    ("<script>var x='HERE';</script>", "HERE", Context.SCRIPT),
    ("<style>.a{color:HERE}</style>", "HERE", Context.STYLE),
    ("<!-- HERE -->", "HERE", Context.COMMENT),
    ("<script>x</script><p>HERE</p>", "HERE", Context.HTML_TEXT),
])
def test_classify_context(body: str, needle: str, expected: str) -> None:
    assert classify_context(body, body.index(needle)) == expected


def test_assess_safe_context_returns_none() -> None:
    assert assess(Context.HTML_TEXT, set()) is None  # nothing survived
    assert assess(Context.ATTR_DOUBLE, {"<"}) is None  # wrong char for context


# --- end-to-end against the mock server -------------------------------------

def test_reflected_html_text_fires_confirmed(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/s", lambda r: MockResponse(body=f"<p>results for {q(r, 'q')}</p>"))
    findings = run_xss(Target(mock_server.url + "/s?q=hello"))
    assert len(findings) == 1
    f = findings[0]
    assert f.vuln_class == "xss-reflected" and f.parameter == "q"
    assert f.status == "confirmed" and f.confidence >= 0.9
    assert f.details["context"] == Context.HTML_TEXT


def test_reflection_in_non_html_response_not_reported(mock_server: MockServer, run_xss) -> None:
    """FP fix: a raw reflection in a text/plain response is not executable XSS."""
    mock_server.route("/p", lambda r: MockResponse(
        body=f"echo: {q(r, 'q')}",
        headers={"Content-Type": "text/plain; charset=utf-8"},
    ))
    assert run_xss(Target(mock_server.url + "/p?q=hello")) == []


def test_same_reflection_in_html_response_still_reported(mock_server: MockServer, run_xss) -> None:
    """Control for the FP fix: the identical reflection in text/html still fires."""
    mock_server.route("/h", lambda r: MockResponse(
        body=f"echo: {q(r, 'q')}",
        headers={"Content-Type": "text/html; charset=utf-8"},
    ))
    findings = run_xss(Target(mock_server.url + "/h?q=hello"))
    assert len(findings) == 1
    assert findings[0].vuln_class == "xss-reflected"
    assert findings[0].details["context"] == Context.HTML_TEXT


def test_html_encoded_reflection_does_not_fire(mock_server: MockServer, run_xss) -> None:
    """Regression: a properly-encoded reflection is reflected but NOT exploitable."""
    mock_server.route("/s", lambda r: MockResponse(body=f"<p>results for {html.escape(q(r, 'q'))}</p>"))
    assert run_xss(Target(mock_server.url + "/s?q=hello")) == []


def test_not_reflected_does_not_fire(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/s", MockResponse(body="<p>static page</p>"))
    assert run_xss(Target(mock_server.url + "/s?q=hello")) == []


def test_double_quoted_attribute_fires(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/s", lambda r: MockResponse(body=f'<input name="x" value="{q(r, "q")}">'))
    findings = run_xss(Target(mock_server.url + "/s?q=hi"))
    assert len(findings) == 1
    assert findings[0].details["context"] == Context.ATTR_DOUBLE
    assert findings[0].status == "confirmed"


def test_attribute_safe_when_quote_encoded(mock_server: MockServer, run_xss) -> None:
    """Quotes encoded but <,> left raw: inside a quoted attribute this is not a breakout."""
    def handler(r: RecordedRequest) -> MockResponse:
        return MockResponse(body=f'<input value="{q(r, "q").replace(chr(34), "&quot;")}">')
    mock_server.route("/s", handler)
    assert run_xss(Target(mock_server.url + "/s?q=hi")) == []


def test_script_context_fires(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/s", lambda r: MockResponse(body=f"<script>var t='{q(r, 'q')}';</script>"))
    findings = run_xss(Target(mock_server.url + "/s?q=hi"))
    assert any(f.details["context"] == Context.SCRIPT for f in findings)


def test_post_body_parameter_fires(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/c", lambda r: MockResponse(body=f"<p>{r.body.decode()}</p>"))
    # The mock echoes the raw body; the injected comment param lands in HTML text.
    findings = run_xss(Target(mock_server.url + "/c", method="POST", data={"comment": "x"}))
    assert len(findings) == 1 and findings[0].parameter == "comment"


def test_no_parameters_returns_empty(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/", MockResponse(body="<p>home</p>"))
    assert run_xss(Target(mock_server.url + "/")) == []


def test_stored_xss_detected(mock_server: MockServer, run_xss) -> None:
    store: dict[str, str] = {}

    def handler(r: RecordedRequest) -> MockResponse:
        if "q" in r.query and r.param("q"):
            store["last"] = r.param("q")  # "save" the submitted value
        return MockResponse(body=f"<div>latest comment: {store.get('last', '')}</div>")

    mock_server.route("/guestbook", handler)
    findings = run_xss(Target(mock_server.url + "/guestbook?q=hello"))
    assert any(f.vuln_class == "xss-stored" and f.status == "confirmed" for f in findings)


def test_one_finding_per_parameter_not_per_metachar(mock_server: MockServer, run_xss) -> None:
    mock_server.route("/s", lambda r: MockResponse(body=f"<p>{q(r, 'q')}</p>"))
    findings = run_xss(Target(mock_server.url + "/s?q=1"))
    assert len(findings) == 1  # the 4 probe chars collapse into a single finding
