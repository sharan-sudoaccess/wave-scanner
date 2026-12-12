"""Shared HTTP client: scope enforcement, rate limiting, retries, timing.

Design notes
------------
* **Every hop is scope-checked.** Redirects are followed manually (requests'
  automatic following is disabled) so a 302 to an out-of-scope host is never
  requested. A blocked redirect is not an error: the 3xx response is returned
  with ``blocked_redirect`` set, so a module's baseline does not crash.
* **One rate limiter per scan**, shared by every session created with
  :meth:`HttpClient.new_session`. A second IDOR session does not double the
  load on the target.
* **Timing excludes rate-limit waits.** ``elapsed`` runs from the moment the
  request is sent until the (capped) body is fully read. Time-based SQLi and
  command-injection checks depend on this being clean.
* **Read timeouts are never retried.** A sleep payload that trips the timeout
  must surface as a timeout, not be silently re-sent (which would double the
  delay and the load). Only connection errors and 502/503/504 on idempotent
  methods are retried.
* ``trust_env`` is off: no implicit proxies from the environment and, more
  importantly, no ``~/.netrc`` credentials sent to targets. Use ``--proxy``
  explicitly (for example, to route through Burp).
* Modules receive an immutable :class:`HttpResponse` snapshot rather than a
  ``requests.Response``, which keeps detection logic independent of the
  transport and easy to unit-test.
"""

from __future__ import annotations

import codecs
import contextlib
import hashlib
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Any, Self
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import MaxRetryError
from urllib3.exceptions import TimeoutError as Urllib3TimeoutError
from urllib3.util.retry import Retry

from wavescan.core.config import ScanConfig
from wavescan.core.log import get_logger
from wavescan.core.scope import ScopeError

log = get_logger("http")

_CHARSET_RE = re.compile(r"charset=[\"']?([\w.:-]+)", re.IGNORECASE)
_IDEMPOTENT = frozenset({"GET", "HEAD", "OPTIONS"})


class RequestFailed(Exception):
    """A request could not be completed (connection error, timeout…)."""

    def __init__(self, method: str, url: str, cause: BaseException) -> None:
        super().__init__(f"{method} {url} failed: {cause}")
        self.method = method
        self.url = url
        self.cause = cause

    @property
    def timed_out(self) -> bool:
        """True for connect/read timeouts.

        With read retries disabled, urllib3 reports a read timeout as
        ``MaxRetryError(reason=ReadTimeoutError)``, which requests re-raises as
        a plain ``ConnectionError``. So the wrapped reason is checked too.
        Time-based detection depends on this classification being right.
        """
        if isinstance(self.cause, requests.Timeout):
            return True
        inner = self.cause.args[0] if self.cause.args else None
        return isinstance(inner, MaxRetryError) and isinstance(inner.reason, Urllib3TimeoutError)


@dataclass(frozen=True)
class HttpResponse:
    """Immutable snapshot of a completed HTTP exchange."""

    method: str
    url: str
    status: int
    headers: Mapping[str, str]  # keys lower-cased
    body: bytes
    elapsed: float  # seconds, send -> body read, excluding rate-limit waits
    redirect_chain: tuple[str, ...] = ()
    truncated: bool = False
    blocked_redirect: str | None = None

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)

    @property
    def length(self) -> int:
        return len(self.body)

    @cached_property
    def body_hash(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    @cached_property
    def text(self) -> str:
        encoding = "utf-8"
        match = _CHARSET_RE.search(self.header("content-type", "") or "")
        if match:
            with contextlib.suppress(LookupError):
                encoding = codecs.lookup(match.group(1)).name
        return self.body.decode(encoding, errors="replace")


class RateLimiter:
    """Enforces a minimum interval between requests across threads."""

    def __init__(
        self,
        min_interval: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.min_interval = min_interval
        self._clock = clock
        self._sleep = sleep
        self._next_slot = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        # Holding the lock while sleeping is deliberate: callers queue up, so
        # the limit holds globally rather than per thread.
        with self._lock:
            now = self._clock()
            wait = self._next_slot - now
            if wait > 0:
                self._sleep(wait)
                now = self._clock()
            self._next_slot = now + self.min_interval


class HttpClient:
    """Scope-enforcing, rate-limited HTTP client wrapping a ``requests.Session``.

    Args:
        config: scan configuration.
        headers / cookies: extra session credentials.
        limiter: share an existing limiter (used by :meth:`new_session`).
        use_config_credentials: include ``config.headers`` / ``config.cookies``.
    """

    def __init__(
        self,
        config: ScanConfig,
        *,
        headers: Mapping[str, str] | None = None,
        cookies: Mapping[str, str] | None = None,
        limiter: RateLimiter | None = None,
        use_config_credentials: bool = True,
    ) -> None:
        self.config = config
        self.scope = config.scope
        self._limiter = limiter or RateLimiter(config.min_interval)
        self._session = self._build_session(
            {**(config.headers if use_config_credentials else {}), **(headers or {})},
            {**(config.cookies if use_config_credentials else {}), **(cookies or {})},
        )

    def _build_session(self, headers: Mapping[str, str], cookies: Mapping[str, str]) -> requests.Session:
        cfg = self.config
        session = requests.Session()
        session.trust_env = False
        session.verify = cfg.verify_tls
        if cfg.proxy:
            session.proxies = {"http": cfg.proxy, "https": cfg.proxy}
        retry = Retry(
            total=cfg.max_retries,
            connect=cfg.max_retries,
            read=0,
            status=cfg.max_retries,
            other=0,
            backoff_factor=0.5,
            status_forcelist=(502, 503, 504),
            allowed_methods=_IDEMPOTENT,
            raise_on_status=False,
            respect_retry_after_header=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.update({"User-Agent": cfg.user_agent, **headers})
        session.cookies.update(dict(cookies))
        return session

    def new_session(
        self,
        *,
        headers: Mapping[str, str] | None = None,
        cookies: Mapping[str, str] | None = None,
    ) -> HttpClient:
        """A fresh, independent session (own cookie jar) sharing this client's
        scope and rate limiter. It does **not** inherit the primary credentials."""
        return HttpClient(
            self.config,
            headers=headers,
            cookies=cookies,
            limiter=self._limiter,
            use_config_credentials=False,
        )

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("POST", url, **kwargs)

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | str | bytes | None = None,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
        allow_redirects: bool = True,
        timeout: float | None = None,
    ) -> HttpResponse:
        """Send a request, enforcing scope on the initial URL and every redirect.

        Raises:
            ScopeError: the initial URL is out of scope.
            RequestFailed: transport-level failure (including timeouts).
        """
        method = method.upper()
        self.scope.check_url(url)
        timeout = timeout or self.config.timeout
        chain: list[str] = []
        elapsed = 0.0

        for _ in range(self.config.max_redirects + 1):
            resp, hop_elapsed, body, truncated = self._send(method, url, params, data, json, headers, timeout)
            elapsed += hop_elapsed
            location = resp.headers.get("location")

            if not (allow_redirects and resp.is_redirect and location):
                return self._snapshot(method, resp, body, elapsed, chain, truncated)

            next_url = urljoin(resp.url, location)
            try:
                self.scope.check_url(next_url)
            except ScopeError as exc:
                log.warning("not following redirect %s -> %s (%s)", resp.url, next_url, exc)
                return self._snapshot(method, resp, body, elapsed, chain, truncated, blocked=next_url)

            chain.append(resp.url)
            # Browser semantics: 303 always becomes GET, 301/302 turn POST into GET.
            if (resp.status_code == 303 and method != "HEAD") or (
                resp.status_code in (301, 302) and method == "POST"
            ):
                method, data, json = "GET", None, None
            url, params = next_url, None  # the Location already carries its query

        raise RequestFailed(method, url, requests.TooManyRedirects(f"more than {self.config.max_redirects} redirects"))

    def _send(
        self,
        method: str,
        url: str,
        params: Mapping[str, Any] | None,
        data: Any,
        json: Any,
        headers: Mapping[str, str] | None,
        timeout: float,
    ) -> tuple[requests.Response, float, bytes, bool]:
        self._limiter.acquire()
        start = time.perf_counter()
        try:
            resp = self._session.request(
                method,
                url,
                params=params,
                data=data,
                json=json,
                headers=dict(headers) if headers else None,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
            body, truncated = self._read_capped(resp)
        except requests.RequestException as exc:
            raise RequestFailed(method, url, exc) from exc
        elapsed = time.perf_counter() - start
        log.debug("%s %s -> %s (%d bytes, %.3fs)", method, resp.url, resp.status_code, len(body), elapsed)
        return resp, elapsed, body, truncated

    def _read_capped(self, resp: requests.Response) -> tuple[bytes, bool]:
        limit = self.config.max_body_bytes
        chunks: list[bytes] = []
        total = 0
        truncated = False
        try:
            for chunk in resp.iter_content(chunk_size=65536):
                total += len(chunk)
                if total > limit:
                    chunks.append(chunk[: len(chunk) - (total - limit)])
                    truncated = True
                    break
                chunks.append(chunk)
        finally:
            resp.close()
        return b"".join(chunks), truncated

    @staticmethod
    def _snapshot(
        method: str,
        resp: requests.Response,
        body: bytes,
        elapsed: float,
        chain: list[str],
        truncated: bool,
        blocked: str | None = None,
    ) -> HttpResponse:
        return HttpResponse(
            method=method,
            url=resp.url,
            status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            body=body,
            elapsed=elapsed,
            redirect_chain=tuple(chain),
            truncated=truncated,
            blocked_redirect=blocked,
        )
