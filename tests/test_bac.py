"""Broken Access Control / IDOR: two-session differential.

Includes the regression for the v1 bug: a plain 200 (or a 200 "access denied"
page) must NOT be reported as IDOR.
"""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from tests.mockserver import MockResponse, MockServer, RecordedRequest
from wavescan.core.config import BacOptions, ScanConfig
from wavescan.core.evidence import Finding
from wavescan.core.http import HttpClient
from wavescan.modules import Target
from wavescan.modules.bac import BrokenAccessControlModule, extract_sensitive, redact

EMAIL = re.compile(r"[\w.+-]+@corp\.test")
RECORDS = {"1001": "alice@corp.test", "1002": "bob@corp.test"}
OWNER = {"1001": "alice", "1002": "bob"}


def session_of(req: RecordedRequest) -> str | None:
    for part in req.headers.get("cookie", "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == "session":
            return value
    return None


def page(email: str) -> MockResponse:
    return MockResponse(200, f"<html><body><h2>Account</h2><p>Owner email: {email}</p></body></html>")


# --- deliberately (in)secure endpoints --------------------------------------

def missing_auth(r: RecordedRequest) -> MockResponse:
    """No authentication at all: anyone can read any record."""
    rec = RECORDS.get(r.param("id"))
    return page(rec) if rec else MockResponse(404, "nope")


def proper_authz(r: RecordedRequest) -> MockResponse:
    """Correct: must be logged in AND own the record."""
    s, rid = session_of(r), r.param("id")
    if s is None:
        return MockResponse(401, "<p>Please log in</p>")
    if rid not in RECORDS:
        return MockResponse(404, "nope")
    if OWNER[rid] != s:
        return MockResponse(403, "<p>Forbidden</p>")
    return page(RECORDS[rid])


def horizontal_idor(r: RecordedRequest) -> MockResponse:
    """Checks you are logged in, but NOT that the record is yours."""
    s, rid = session_of(r), r.param("id")
    if s is None:
        return MockResponse(401, "<p>Please log in</p>")
    return page(RECORDS[rid]) if rid in RECORDS else MockResponse(404, "nope")


def own_data(r: RecordedRequest) -> MockResponse:
    """/me style: returns the CALLER's own data (different per session)."""
    s = session_of(r)
    return page(f"{s}@corp.test") if s else MockResponse(401, "nope")


def denied_as_200(r: RecordedRequest) -> MockResponse:
    """Access denied, but served as 200 with no sensitive content (the v1 trap)."""
    s, rid = session_of(r), r.param("id")
    if rid not in RECORDS:
        return MockResponse(404, "nope")
    if s is None or OWNER[rid] != s:
        return MockResponse(200, "<html><body><p>Access Denied. Please sign in to continue.</p></body></html>")
    return page(RECORDS[rid])


def footer_leak(r: RecordedRequest) -> MockResponse:
    """Access-denied page, but a support email in the footer matches the pattern."""
    s, rid = session_of(r), r.param("id")
    footer = "<footer>Questions? support@corp.test</footer>"
    if rid not in RECORDS:
        return MockResponse(404, "nope")
    if s is None or OWNER[rid] != s:
        return MockResponse(200, f"<p>Access Denied; you lack permission for this record.</p>{footer}")
    return MockResponse(200, f"<p>Owner email: {RECORDS[rid]}</p>{footer}")


@pytest.fixture
def run_bac(make_config: Callable[..., ScanConfig]):
    def go(url: str, *, cookies: dict, bac: BacOptions) -> list[Finding]:
        config = make_config(cookies=cookies, bac=bac)
        with HttpClient(config) as client:
            return BrokenAccessControlModule(client).run(Target(url), config)

    return go


ALICE = {"session": "alice"}
PATTERNS = BacOptions(sensitive_patterns=(EMAIL,))


# --- pure helpers -----------------------------------------------------------

def test_extract_uses_capture_group() -> None:
    assert extract_sensitive("id=42 id=42 id=7", (re.compile(r"id=(\d+)"),)) == {"42", "7"}


def test_redact_masks_middle() -> None:
    assert redact("alice@corp.test").startswith("al")
    assert redact("alice@corp.test").endswith("st")
    assert "*" in redact("alice@corp.test")
    assert "alice" not in redact("alice@corp.test")


# --- confirmed findings -----------------------------------------------------

def test_missing_authentication_is_critical(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", missing_auth)
    findings = run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=PATTERNS)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity.value == "critical" and f.status == "confirmed"
    assert f.details["type"] == "missing-authentication"


def test_horizontal_idor_needs_second_user(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", horizontal_idor)
    url = mock_server.url + "/api?id=1001"  # alice's record
    # Unauthenticated second session: endpoint requires login -> 401 -> no finding.
    assert run_bac(url, cookies=ALICE, bac=PATTERNS) == []
    # Second *user* (bob) can read alice's record -> horizontal IDOR, HIGH.
    bac = BacOptions(sensitive_patterns=(EMAIL,), second_cookies={"session": "bob"})
    findings = run_bac(url, cookies=ALICE, bac=bac)
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert findings[0].details["type"] == "horizontal-idor"


# --- must NOT fire (regressions for the v1 bug) -----------------------------

def test_proper_authz_does_not_fire(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", proper_authz)
    # Unauthenticated -> 401.
    assert run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=PATTERNS) == []
    # Second user bob -> 403 on alice's record.
    bac = BacOptions(sensitive_patterns=(EMAIL,), second_cookies={"session": "bob"})
    assert run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=bac) == []


def test_access_denied_rendered_as_200_does_not_fire(mock_server: MockServer, run_bac) -> None:
    """The exact v1 trap: unauthorized session gets HTTP 200, but no sensitive data."""
    mock_server.route("/api", denied_as_200)
    assert run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=PATTERNS) == []


def test_own_data_endpoint_does_not_fire(mock_server: MockServer, run_bac) -> None:
    """/me returns each caller's own data; values differ, so nothing leaks."""
    mock_server.route("/me", own_data)
    bac = BacOptions(sensitive_patterns=(EMAIL,), second_cookies={"session": "bob"})
    assert run_bac(mock_server.url + "/me", cookies=ALICE, bac=bac) == []


def test_no_sensitive_data_skips(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/public", MockResponse(200, "<p>Welcome to the public homepage</p>"))
    assert run_bac(mock_server.url + "/public", cookies=ALICE, bac=PATTERNS) == []


# --- preconditions ----------------------------------------------------------

def test_requires_sensitive_pattern(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", missing_auth)
    assert run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=BacOptions()) == []


def test_requires_authorized_session(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", missing_auth)
    assert run_bac(mock_server.url + "/api?id=1001", cookies={}, bac=PATTERNS) == []


def test_identical_second_credentials_skipped(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", missing_auth)
    bac = BacOptions(sensitive_patterns=(EMAIL,), second_cookies=dict(ALICE))
    assert run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=bac) == []


# --- boilerplate handling ---------------------------------------------------

def test_boilerplate_without_control_is_not_confirmed(mock_server: MockServer, run_bac) -> None:
    """A footer email that matches the pattern must not become a confirmed finding."""
    mock_server.route("/api", footer_leak)
    findings = run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=PATTERNS)
    assert all(f.status != "confirmed" for f in findings)  # at most flagged for manual review


def test_boilerplate_excluded_with_control_url(mock_server: MockServer, run_bac) -> None:
    mock_server.route("/api", footer_leak)
    mock_server.route("/home", MockResponse(200, "<p>Home</p><footer>Questions? support@corp.test</footer>"))
    bac = BacOptions(sensitive_patterns=(EMAIL,), control_url=mock_server.url + "/home")
    assert run_bac(mock_server.url + "/api?id=1001", cookies=ALICE, bac=bac) == []
