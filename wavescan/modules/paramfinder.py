"""Hidden / unlinked request-parameter discovery.

Many endpoints accept parameters that are never shown in any link or form —
``?debug=1``, ``?admin=true``, a hidden ``redirect=`` sink, an undocumented API
field. Finding them expands the attack surface the *other* modules can then
test. Discovery here is **informational** (severity INFO/LOW): a discovered
parameter is an input worth testing, not a vulnerability in itself.

How it stays evidence-based (no "any change is a parameter" guessing)
--------------------------------------------------------------------
Two independent, confirmed signals, each calibrated so that a parameter the app
ignores is never reported:

* **Reflection pass.** Each candidate gets a *unique* random canary as its
  value and candidates are sent in chunks. If a canary appears in the response,
  that exact parameter is reflected — the unique token attributes the reflection
  with no guesswork. Every hit is then re-sent on its own with a fresh canary to
  rule out any batch interaction before it is reported.

* **Behavioral pass (bucketed differential).** For the rest, a *baseline* of the
  untouched request is captured and a handful of random **control** parameters
  (which certainly do not exist) are sent to measure the app's natural noise —
  the length jitter and body-similarity floor for inputs it ignores. Candidates
  are sent in buckets; a bucket whose response stays inside that noise band is
  discarded wholesale, and one that breaks out is binary-split to isolate the
  responsible parameter. Each suspect is then confirmed by sending it **alone,
  twice, with two different values**, and is reported only if it deviates from
  the baseline both times (and further than the controls did). On a page whose
  own baseline is unstable, only *status-code* changes are trusted, so dynamic
  content never manufactures a finding.

All values are benign random tokens; no payloads are ever sent.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Iterator
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from wavescan.core.baseline import Baseline, capture_baseline
from wavescan.core.compare import similarity
from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding, Severity
from wavescan.core.http import HttpResponse, RequestFailed
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule

# A curated list of commonly-accepted-but-often-hidden parameter names. Supply a
# bigger one with --param-wordlist for deeper discovery.
DEFAULT_PARAMS = (
    "id", "page", "p", "q", "query", "search", "s", "keyword", "lang", "locale",
    "debug", "test", "admin", "dev", "user", "username", "user_id", "uid", "account", "email",
    "name", "file", "filename", "path", "dir", "folder", "url", "uri", "redirect", "redirect_url",
    "return", "return_url", "next", "callback", "jsonp", "cb", "format", "type", "mode", "action",
    "cmd", "command", "token", "access_token", "api_key", "apikey", "key", "auth", "session", "sid",
    "sort", "order", "orderby", "filter", "category", "cat", "tag", "limit", "offset", "start",
    "count", "per_page", "show", "preview", "draft", "status", "state", "enable", "enabled", "active",
    "theme", "view", "template", "tpl", "include", "load", "module", "do", "op", "method",
    "func", "ref", "source", "src", "dest", "target", "host", "port", "domain", "code",
    "verify", "confirm", "hash", "sig", "signature", "nonce", "csrf", "fields", "expand", "embed",
    "all", "force", "cache", "nocache", "override", "raw", "pretty", "verbose", "json", "xml",
)

_CHUNK = 40  # candidate parameters tested per reflection / behavioral request
_SIM_MARGIN = 0.05  # a candidate must be this much less similar than the controls
_CONTROLS = 3  # random non-existent parameters used to calibrate the noise band


def _chunks(seq: list[str], size: int) -> Iterator[list[str]]:
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


def _canary() -> str:
    """A searchable, benign, unique token used as a parameter value."""
    return "wvp" + secrets.token_hex(5)


def _value() -> str:
    """A benign non-reflecting value for behavioral probing (a random number)."""
    return str(secrets.randbelow(900_000) + 100_000)


def _example_url(target: Target, location: str, name: str, value: str) -> str:
    """A copy-pasteable URL demonstrating the discovered query parameter."""
    if location == "data":
        return target.url
    parts = urlsplit(target.url)
    pairs = [*parse_qsl(parts.query, keep_blank_values=True), (name, value)]
    return urlunsplit(parts._replace(query=urlencode(pairs)))


@register
class ParameterFinderModule(BaseModule):
    """Discover hidden request parameters via reflection and a bucketed differential."""

    name = "paramfinder"
    description = "Hidden parameter discovery (reflection + bucketed response differential)"
    vuln_class = "hidden-parameter"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        location = "data" if target.method.upper() == "POST" else "query"
        existing = {n for n, _ in target.query_params()} | set(target.data)
        words = [w for w in (config.param_wordlist or DEFAULT_PARAMS) if w and w not in existing]
        words = list(dict.fromkeys(words))
        if not words:
            return []

        try:
            if location == "data" and target.data:
                baseline = capture_baseline(self.client, target.method, target.url, data=target.data)
            else:
                baseline = capture_baseline(self.client, target.method, target.url)
        except RequestFailed as exc:
            self.log.info("paramfinder: baseline request failed, skipping (%s)", exc)
            return []

        reflected = self._reflection_pass(target, location, words)
        remaining = [w for w in words if w not in {name for name, _, _ in reflected}]
        behavioral = self._behavioral_pass(target, location, remaining, baseline)

        return [*self._reflected_findings(target, location, reflected),
                *self._behavioral_findings(target, location, baseline, behavioral)]

    # -- probing -------------------------------------------------------------

    def _probe(self, target: Target, location: str, extra: dict[str, str]) -> HttpResponse | None:
        try:
            if location == "data":
                return self.client.request(target.method, target.url, data={**target.data, **extra})
            return self.client.request(target.method, target.url, params=extra)
        except RequestFailed as exc:
            self.log.debug("paramfinder probe failed: %s", exc)
            return None

    # -- reflection ----------------------------------------------------------

    def _reflection_pass(
        self, target: Target, location: str, words: list[str]
    ) -> list[tuple[str, str, HttpResponse]]:
        hits: dict[str, str] = {}
        for chunk in _chunks(words, _CHUNK):
            tokens = {name: _canary() for name in chunk}
            resp = self._probe(target, location, tokens)
            if resp is None:
                continue
            text = resp.text
            for name, token in tokens.items():
                if token in text:
                    hits[name] = token

        confirmed: list[tuple[str, str, HttpResponse]] = []
        for name in hits:  # re-confirm each alone with a fresh token
            token = _canary()
            resp = self._probe(target, location, {name: token})
            if resp is not None and token in resp.text:
                confirmed.append((name, token, resp))
        return confirmed

    # -- behavioral ----------------------------------------------------------

    def _behavioral_pass(
        self, target: Target, location: str, words: list[str], baseline: Baseline
    ) -> list[tuple[str, HttpResponse]]:
        if not words:
            return []
        base_text = baseline.sample.text
        base_len = baseline.sample.length
        base_status = baseline.status

        control = self._probe(target, location, {_canary(): _value() for _ in range(_CONTROLS)})
        len_jitter = max(baseline.lengths) - min(baseline.lengths)
        ctrl_delta = abs(control.length - base_len) if control else 0
        ctrl_sim = similarity(control.text, base_text) if control else 1.0
        noise_len = max(len_jitter, ctrl_delta) + max(24, base_len // 50)
        sim_floor = min(1.0, ctrl_sim) - _SIM_MARGIN
        # Only trust length/body signals when the page is stable; otherwise a
        # dynamic baseline would manufacture findings, so require a status change.
        trust_body = baseline.stable and ctrl_sim >= 0.98

        def deviates(resp: HttpResponse) -> bool:
            if resp.status != base_status:
                return True
            if not trust_body:
                return False
            if abs(resp.length - base_len) > noise_len:
                return True
            return similarity(resp.text, base_text) < sim_floor

        # Bucketed binary search: discard inert buckets, split suspicious ones.
        suspects: list[str] = []
        stack: list[list[str]] = [words]
        while stack:
            bucket = stack.pop()
            if not bucket:
                continue
            resp = self._probe(target, location, {n: _value() for n in bucket})
            if resp is None or not deviates(resp):
                continue
            if len(bucket) == 1:
                suspects.append(bucket[0])
                continue
            mid = len(bucket) // 2
            stack.append(bucket[mid:])
            stack.append(bucket[:mid])

        # Confirm each suspect alone, twice, with different values.
        confirmed: list[tuple[str, HttpResponse]] = []
        for name in suspects:
            r1 = self._probe(target, location, {name: _value()})
            r2 = self._probe(target, location, {name: _value()})
            if r1 is not None and r2 is not None and deviates(r1) and deviates(r2):
                confirmed.append((name, r1))
        return confirmed

    # -- findings ------------------------------------------------------------

    def _reflected_findings(
        self, target: Target, location: str, reflected: Iterable[tuple[str, str, HttpResponse]]
    ) -> list[Finding]:
        where = "POST body" if location == "data" else "query string"
        findings: list[Finding] = []
        for name, token, _ in reflected:
            findings.append(Finding(
                vuln_class=self.vuln_class, severity=Severity.LOW, confidence=0.85,
                url=_example_url(target, location, name, token), parameter=name, payload=token,
                evidence=f"Hidden parameter {name!r} is not in the original request, but when supplied in the "
                         f"{where} its value is reflected in the response (token {token!r} echoed back) — a "
                         f"candidate injection sink worth testing with the xss/sqli modules.",
                reproduction_steps=[
                    f"Send {target.method} {target.url} with {where} parameter {name}={token}.",
                    f"Observe {token!r} reflected in the response body.",
                ],
                module=self.name, method=target.method,
                details={"type": "reflected-parameter", "location": location, "parameter": name},
            ))
        return findings

    def _behavioral_findings(
        self, target: Target, location: str, baseline: Baseline, behavioral: Iterable[tuple[str, HttpResponse]]
    ) -> list[Finding]:
        where = "POST body" if location == "data" else "query string"
        base_status = baseline.status
        base_len = baseline.sample.length
        findings: list[Finding] = []
        for name, resp in behavioral:
            status_change = resp.status != base_status
            severity = Severity.LOW if status_change else Severity.INFO
            confidence = 0.8 if status_change else 0.65  # body-only changes are flagged for manual review
            change = (f"status {base_status} -> {resp.status}" if status_change
                      else f"response length {base_len} -> {resp.length} bytes")
            findings.append(Finding(
                vuln_class=self.vuln_class, severity=severity, confidence=confidence,
                url=_example_url(target, location, name, _value()), parameter=name, payload=None,
                evidence=f"Hidden parameter {name!r} is not in the original request, but supplying it in the "
                         f"{where} changes the response ({change}) consistently across two different values, "
                         f"while random control parameters did not — the app processes this parameter.",
                reproduction_steps=[
                    f"Baseline: {target.method} {target.url} -> HTTP {base_status}, {base_len} bytes.",
                    f"Send the same request with {where} parameter {name}=<value> -> {change}.",
                ],
                module=self.name, method=target.method,
                details={"type": "behavioral-parameter", "location": location, "parameter": name,
                         "status_change": status_change},
            ))
        return findings
