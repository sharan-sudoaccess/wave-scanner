"""Subdomain and API/endpoint discovery.

Discovery is *informational*: findings here are hosts and paths that exist, to
feed further testing — not vulnerabilities in themselves (severity INFO/LOW).

Accuracy measures
------------------
* **Subdomains** are confirmed by DNS resolution *through the scope policy*
  (:meth:`ScopePolicy.discover_host`), so a candidate is only probed when the
  allowlist already admits it (e.g. a ``*.example.com`` scope). Nothing
  out-of-scope is ever resolved or requested. If no wildcard scope covers the
  target, subdomain enumeration is skipped.
* **Endpoints** are confirmed against a **soft-404 baseline**: a random path is
  requested first to learn how the app answers for things that do not exist. A
  candidate counts as "found" only when its response *differs* from that
  baseline (different status, or a 200 whose body differs). This defeats
  catch-all-200 apps and SPA fallbacks, which otherwise make every path look
  real.

Requests run concurrently over a small pool of independent sessions (each from
:meth:`HttpClient.new_session`), all sharing the one global rate limiter, so
concurrency overlaps network waits without exceeding the configured rate.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from urllib.parse import urljoin, urlsplit

from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding, Severity
from wavescan.core.http import HttpClient, HttpResponse, RequestFailed
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule

DEFAULT_SUBDOMAINS = (
    "www", "mail", "webmail", "api", "api-dev", "dev", "staging", "stage", "test", "uat",
    "admin", "portal", "vpn", "remote", "git", "gitlab", "jenkins", "ci", "db", "jira",
    "app", "apps", "beta", "demo", "internal", "intranet", "assets", "cdn", "static", "auth",
)
DEFAULT_PATHS = (
    "admin", "administrator", "login", "logout", "dashboard", "config", "config.php",
    "backup", "backup.zip", "db.sql", "api", "api/v1", "api/v2", "swagger", "swagger.json",
    "openapi.json", "graphql", "actuator", "actuator/health", "metrics", "debug", "test",
    "robots.txt", "sitemap.xml", "server-status", ".well-known/security.txt", "status",
)
# Paths worth flagging above plain INFO when found.
_NOTEWORTHY = {"admin", "administrator", "config", "config.php", "backup", "backup.zip",
               "db.sql", "actuator", "debug", "graphql", "server-status"}


@register
class FinderModule(BaseModule):
    """Concurrent subdomain and endpoint discovery with dedupe and resolve/404 checks."""

    name = "finder"
    description = "Subdomain & API/endpoint discovery (concurrent, resolve- and 404-checked)"
    vuln_class = "discovery"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        findings = self._find_subdomains(target, config)
        findings += self._find_endpoints(target, config)
        return findings

    # -- subdomains ----------------------------------------------------------

    def _find_subdomains(self, target: Target, config: ScanConfig) -> list[Finding]:
        host = urlsplit(target.url).hostname or ""
        labels = host.split(".")
        if len(labels) < 2 or host.replace(".", "").isdigit():
            return []  # IP literal or bare host: nothing to enumerate under
        base_domain = ".".join(labels[-2:])
        words = config.subdomain_wordlist or DEFAULT_SUBDOMAINS
        candidates = [f"{w}.{base_domain}" for w in words if f"{w}.{base_domain}" != host]

        found: list[tuple[str, tuple[str, ...]]] = []
        for candidate in candidates:
            addresses = config.scope.discover_host(candidate)
            if addresses:
                found.append((candidate, addresses))
        if not found:
            self.log.info("no in-scope subdomains discovered under %s (needs a wildcard scope)", base_domain)
        return [
            Finding(
                vuln_class=self.vuln_class, severity=Severity.INFO, confidence=0.9,
                url=f"http://{name}/", parameter=None, payload=None,
                evidence=f"Subdomain {name!r} resolves (in scope) to {', '.join(addr)}.",
                reproduction_steps=[f"Resolve {name} (DNS A/AAAA) -> {', '.join(addr)}."],
                module=self.name, method="DNS",
                details={"type": "subdomain", "host": name, "addresses": list(addr)},
            )
            for name, addr in found
        ]

    # -- endpoints -----------------------------------------------------------

    def _find_endpoints(self, target: Target, config: ScanConfig) -> list[Finding]:
        baseline = self._soft_404(target.url)
        words = config.path_wordlist or DEFAULT_PATHS
        base = target.url if target.url.endswith("/") else target.url + "/"
        urls = list(dict.fromkeys(urljoin(base, w) for w in words))

        results = self._fetch_all(urls, config.finder_workers)
        findings: list[Finding] = []
        for url, resp in results:
            if resp is None or not self._looks_real(resp, baseline):
                continue
            word = url.removeprefix(base)
            noteworthy = any(word.strip("/").startswith(n) for n in _NOTEWORTHY)
            protected = resp.status in (401, 403)
            severity = Severity.LOW if (noteworthy or protected) else Severity.INFO
            state = "exists but is access-protected" if protected else "is reachable"
            findings.append(Finding(
                vuln_class=self.vuln_class, severity=severity, confidence=0.85,
                url=url, parameter=None, payload=None,
                evidence=f"Endpoint {word!r} {state}: HTTP {resp.status}, {resp.length} bytes "
                         f"(soft-404 baseline was HTTP {baseline[0]}).",
                reproduction_steps=[f"GET {url} -> HTTP {resp.status} ({resp.length} bytes)."],
                module=self.name, method="GET",
                details={"type": "endpoint", "status": resp.status, "protected": protected},
            ))
        return findings

    def _soft_404(self, url: str) -> tuple[int, str]:
        """(status, body_hash) for a path that should not exist."""
        base = url if url.endswith("/") else url + "/"
        probe = urljoin(base, "wave-nonexistent-a8f3e9c1b2d4")
        try:
            resp = self.client.get(probe)
            return resp.status, resp.body_hash
        except RequestFailed:
            return 404, ""

    @staticmethod
    def _looks_real(resp: HttpResponse, baseline: tuple[int, str]) -> bool:
        base_status, base_hash = baseline
        if resp.status in (404, 410) or resp.status >= 500:
            return False
        if resp.status == base_status and resp.body_hash == base_hash:
            return False  # identical to the soft-404 response
        return resp.status < 400 or resp.status in (401, 403)

    def _fetch_all(self, urls: list[str], workers: int) -> list[tuple[str, HttpResponse | None]]:
        pool: Queue[HttpClient] = Queue()
        extra = [self.client.new_session() for _ in range(max(0, min(workers, len(urls)) - 1))]
        for session in (self.client, *extra):
            pool.put(session)

        def fetch(url: str) -> tuple[str, HttpResponse | None]:
            session = pool.get()
            try:
                return url, session.get(url)
            except RequestFailed as exc:
                self.log.debug("endpoint probe failed (%s): %s", url, exc)
                return url, None
            finally:
                pool.put(session)

        try:
            with ThreadPoolExecutor(max_workers=max(1, min(workers, len(urls) or 1))) as pool_exec:
                return list(pool_exec.map(fetch, urls))
        finally:
            for session in extra:
                session.close()
