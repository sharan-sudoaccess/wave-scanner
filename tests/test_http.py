"""HTTP client: scope on every hop, rate limiting, timing, body cap."""

from __future__ import annotations

import time

import pytest

from tests.mockserver import MockResponse, MockServer
from wavescan.core.http import HttpClient, RateLimiter, RequestFailed
from wavescan.core.scope import ScopeError, ScopePolicy


def test_basic_get_snapshot(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/hello", MockResponse(200, "héllo", {"X-Test": "1"}))
    resp = client.get(mock_server.url + "/hello", params={"q": "a b"})
    assert resp.status == 200
    assert resp.text == "héllo"
    assert resp.header("x-test") == "1"
    assert resp.length == len("héllo".encode())
    assert mock_server.requests[0].param("q") == "a b"


def test_user_agent_and_primary_credentials_sent(make_config, mock_server: MockServer) -> None:
    mock_server.route("/", MockResponse())
    cfg = make_config(headers={"Authorization": "Bearer primary"}, cookies={"sid": "abc"})
    with HttpClient(cfg) as http:
        http.get(mock_server.url + "/")
    sent = mock_server.requests[0].headers
    assert sent["user-agent"].startswith("WAVE/")
    assert sent["authorization"] == "Bearer primary"
    assert "sid=abc" in sent["cookie"]


def test_new_session_does_not_inherit_credentials(make_config, mock_server: MockServer) -> None:
    mock_server.route("/", MockResponse())
    cfg = make_config(headers={"Authorization": "Bearer primary"}, cookies={"sid": "abc"})
    with HttpClient(cfg) as http, http.new_session(cookies={"sid": "other"}) as other:
        other.get(mock_server.url + "/")
    sent = mock_server.requests[0].headers
    assert "authorization" not in sent
    assert sent["cookie"] == "sid=other"


def test_out_of_scope_url_sends_nothing(mock_server: MockServer, make_config) -> None:
    cfg = make_config(scope=ScopePolicy(["127.0.0.1"]))  # allow_private False
    with HttpClient(cfg) as http, pytest.raises(ScopeError):
        http.get(mock_server.url + "/")
    assert mock_server.requests == []


def test_in_scope_redirect_followed(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/a", MockResponse(302, headers={"Location": "/b"}))
    mock_server.route("/b", MockResponse(200, "final"))
    resp = client.get(mock_server.url + "/a")
    assert resp.status == 200 and resp.text == "final"
    assert resp.redirect_chain == (mock_server.url + "/a",)


def test_redirect_out_of_scope_not_followed(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/a", MockResponse(302, headers={"Location": "http://evil.example/steal"}))
    resp = client.get(mock_server.url + "/a")
    assert resp.status == 302
    assert resp.blocked_redirect == "http://evil.example/steal"
    assert [r.path for r in mock_server.requests] == ["/a"]


def test_post_302_becomes_get(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/form", MockResponse(302, headers={"Location": "/done"}))
    mock_server.route("/done", MockResponse(200, "ok"))
    resp = client.post(mock_server.url + "/form", data={"x": "1"})
    assert resp.method == "GET"
    assert [r.method for r in mock_server.requests] == ["POST", "GET"]


def test_redirect_loop_fails(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/loop", MockResponse(302, headers={"Location": "/loop"}))
    with pytest.raises(RequestFailed):
        client.get(mock_server.url + "/loop")


def test_timing_reflects_server_delay(client: HttpClient, mock_server: MockServer) -> None:
    mock_server.route("/slow", MockResponse(delay=0.3))
    mock_server.route("/fast", MockResponse())
    assert client.get(mock_server.url + "/slow").elapsed >= 0.3
    assert client.get(mock_server.url + "/fast").elapsed < 0.3


def test_read_timeout_is_not_retried(make_config, mock_server: MockServer) -> None:
    mock_server.route("/sleep", MockResponse(delay=1.0))
    with HttpClient(make_config(timeout=0.3)) as http, pytest.raises(RequestFailed) as info:
        http.get(mock_server.url + "/sleep")
    assert info.value.timed_out
    assert len(mock_server.requests) == 1


def test_body_cap(make_config, mock_server: MockServer) -> None:
    mock_server.route("/big", MockResponse(body=b"A" * 10_000))
    with HttpClient(make_config(max_body_bytes=1000)) as http:
        resp = http.get(mock_server.url + "/big")
    assert resp.length == 1000 and resp.truncated


def test_rate_limiter_enforces_interval_with_fake_clock() -> None:
    now = [0.0]
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(0.5, clock=lambda: now[0], sleep=sleep)
    for _ in range(3):
        limiter.acquire()
    assert sleeps == [0.5, 0.5]


def test_rate_limit_is_shared_across_sessions(make_config, mock_server: MockServer) -> None:
    mock_server.route("/", MockResponse())
    cfg = make_config(rate_limit=20.0)  # 50 ms between requests
    with HttpClient(cfg) as primary, primary.new_session() as secondary:
        start = time.monotonic()
        for _ in range(3):
            primary.get(mock_server.url + "/")
            secondary.get(mock_server.url + "/")
        duration = time.monotonic() - start
    assert duration >= 5 * 0.05 * 0.9  # 6 requests -> at least 5 intervals
