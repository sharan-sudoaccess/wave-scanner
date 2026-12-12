"""Broken Access Control / IDOR detection via a two-session differential.

This is the module v1 got catastrophically wrong (it flagged any HTTP 200 as a
"potential IDOR"). The redesign makes a false positive structurally hard: a
finding requires *positive proof* that a less-privileged session obtained the
very data that identifies the authorized user's protected object.

How it works
------------
Two sessions, same resource:

* **Authorized session** — the primary credentials (``--cookie`` / ``--header``).
  This defines what *legitimate* access looks like.
* **Less-privileged session** — either a *second user's* credentials (horizontal
  IDOR) or *no* credentials (missing authentication). Built with
  :meth:`HttpClient.new_session`, so it never inherits the authorized session's
  credentials, and it shares the scope policy and global rate limiter.

The test:

1. **Establish the protected baseline.** Fetch the resource twice as the
   authorized user and extract the sensitive values that appear in *both*
   samples (the intersection drops per-request nonces/CSRF tokens that happen to
   match a pattern). If the authorized user sees no sensitive data here, there
   is nothing to leak — the endpoint is skipped, not reported.
2. **Attempt with the less-privileged session.** A ``401``/``403`` means access
   control is working: no finding.
3. **Confirm the leak.** A finding is raised only when a sensitive value from
   the authorized response is **also present** in the less-privileged response.
   A plain ``200``, a login page, or an "access denied" body rendered as ``200``
   contains no such value, so none of them fire. A ``/me``-style endpoint that
   returns each caller's *own* data yields *different* values per session, so it
   does not fire either.
4. **Exclude boilerplate.** An optional control URL (expected to be public /
   contain no protected data) is fetched with the less-privileged session; any
   value present there is treated as site boilerplate and removed from the leak
   set. Without a control URL, confirmation leans on body similarity, and
   weaker signals are reported as *needs manual review* rather than asserted.

Severity: an **unauthenticated** leak is CRITICAL (anyone can read the data); a
leak to **another authenticated user** is HIGH.

Reported evidence redacts the leaked values (first/last two characters only), so
reports and tickets do not themselves become a dump of the exposed data.
"""

from __future__ import annotations

import re

from wavescan.core.compare import similarity
from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding, Severity
from wavescan.core.http import RequestFailed
from wavescan.core.scope import ScopeError
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule

_DENIED_STATUS = frozenset({401, 403})
_CONFIRM_SIMILARITY = 0.6


def extract_sensitive(text: str, patterns: tuple[re.Pattern[str], ...]) -> set[str]:
    """Return the distinct sensitive values matched in ``text``.

    If a pattern defines a capture group, group 1 is the value; otherwise the
    whole match is used. Lets operators pin the exact datum, e.g.
    ``account_id=(\\d+)``.
    """
    values: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            if value and value.strip():
                values.add(value)
    return values


def redact(value: str) -> str:
    """Mask the middle of a value so evidence proves presence without leaking it."""
    v = value.strip()
    if len(v) <= 4:
        return (v[0] + "*" * (len(v) - 1)) if v else ""
    return f"{v[:2]}{'*' * (len(v) - 4)}{v[-2:]}"


@register
class BrokenAccessControlModule(BaseModule):
    """Authorized-vs-unauthorized differential for BAC / IDOR."""

    name = "bac"
    description = "Broken Access Control / IDOR via two-session content differential"
    vuln_class = "broken-access-control"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        opts = config.bac
        if not opts.configured:
            self.log.info("skipping %s: BAC needs --sensitive-pattern to identify protected data", target.url)
            return []
        if not (config.headers or config.cookies):
            self.log.info("skipping %s: BAC needs an authorized session (--cookie/--header)", target.url)
            return []
        if opts.second_is_authenticated and (
            dict(opts.second_headers) == config.headers and dict(opts.second_cookies) == config.cookies
        ):
            self.log.warning("skipping %s: second-session credentials match the authorized session", target.url)
            return []

        baseline = self._protected_baseline(target, opts.sensitive_patterns)
        if baseline is None:
            return []
        sensitive, auth_text, auth_status, auth_len = baseline

        label = "second-user" if opts.second_is_authenticated else "unauthenticated"
        probe = self._attempt_less_privileged(target, opts, label)
        if probe is None:
            return []
        unauth_text, unauth_status, boilerplate = probe

        leaked = {v for v in sensitive if v in unauth_text} - boilerplate
        if not leaked:
            self.log.info("access control OK at %s: %s session did not obtain the authorized data", target.url, label)
            return []

        sim = similarity(auth_text, unauth_text)
        confidence = self._score(
            full_leak=leaked >= sensitive,
            similarity_ratio=sim,
            controlled=opts.control_url is not None,
            unauth_status=unauth_status,
        )
        severity = Severity.CRITICAL if label == "unauthenticated" else Severity.HIGH
        return [self._build(
            target, opts, label, leaked, sim, confidence, severity,
            auth_status, auth_len, unauth_status, len(unauth_text),
        )]

    # -- steps ---------------------------------------------------------------

    def _protected_baseline(
        self, target: Target, patterns: tuple[re.Pattern[str], ...]
    ) -> tuple[set[str], str, int, int] | None:
        """Sensitive values the authorized session sees in two consecutive fetches,
        with the authorized response text/status/length for later comparison."""
        try:
            first = self.client.request(target.method, target.url, data=target.data or None)
            second = self.client.request(target.method, target.url, data=target.data or None)
        except RequestFailed as exc:
            self.log.warning("authorized request failed for %s: %s", target.url, exc)
            return None
        if first.status in _DENIED_STATUS or first.status >= 500:
            self.log.info(
                "authorized session could not access %s (HTTP %s); check credentials", target.url, first.status
            )
            return None
        stable = extract_sensitive(first.text, patterns) & extract_sensitive(second.text, patterns)
        if not stable:
            self.log.info("authorized session sees no stable sensitive data at %s; nothing to assess", target.url)
            return None
        return stable, first.text, first.status, first.length

    def _attempt_less_privileged(
        self, target: Target, opts, label: str
    ) -> tuple[str, int, set[str]] | None:
        """Request the resource (and optional control URL) with the weaker session."""
        session = self.client.new_session(
            headers=dict(opts.second_headers) or None,
            cookies=dict(opts.second_cookies) or None,
        )
        try:
            try:
                resp = session.request(target.method, target.url, data=target.data or None)
            except RequestFailed as exc:
                self.log.warning("%s request failed for %s: %s", label, target.url, exc)
                return None
            if resp.status in _DENIED_STATUS:
                self.log.info("access control OK at %s: %s session got HTTP %s", target.url, label, resp.status)
                return None

            boilerplate: set[str] = set()
            if opts.control_url:
                try:
                    control = session.get(opts.control_url)
                    boilerplate = extract_sensitive(control.text, opts.sensitive_patterns)
                except (RequestFailed, ScopeError) as exc:
                    self.log.warning("control URL %s could not be fetched: %s", opts.control_url, exc)
            return resp.text, resp.status, boilerplate
        finally:
            session.close()

    @staticmethod
    def _score(*, full_leak: bool, similarity_ratio: float, controlled: bool, unauth_status: int) -> float:
        """Confidence for a confirmed leak.

        Without a control URL, a *partial* leak is ambiguous: the leaked value(s)
        could be site boilerplate (e.g. a support email in the footer) that the
        pattern also matched, while the object-specific datum did not leak. Such
        cases are reported as *needs manual review* (< 0.7), never asserted.
        A *full* leak reproduced in a highly similar response is a genuine
        access-control failure and is confirmed.
        """
        if unauth_status >= 400:
            return 0.6  # leaked via an error/redirect response: verify manually
        if controlled:  # boilerplate actively excluded -> presence is conclusive
            return 0.95 if full_leak else 0.9
        if full_leak and similarity_ratio >= _CONFIRM_SIMILARITY:
            return 0.95
        return 0.65  # partial leak, or no control URL and low similarity -> review

    def _build(
        self, target: Target, opts, label: str, leaked: set[str], sim: float, confidence: float,
        severity: Severity, auth_status: int, auth_len: int, unauth_status: int, unauth_len: int,
    ) -> Finding:
        kind = "missing-authentication" if label == "unauthenticated" else "horizontal-idor"
        redacted = ", ".join(sorted(redact(v) for v in leaked))
        patterns = ", ".join(f"/{p.pattern}/" for p in opts.sensitive_patterns)
        controlled = opts.control_url is not None
        evidence = (
            f"The {label} session retrieved object-specific data belonging to the authorized session at "
            f"{target.url}. Authorized: HTTP {auth_status}, {auth_len} B (matched sensitive pattern). "
            f"{label.capitalize()}: HTTP {unauth_status}, {unauth_len} B, body similarity {sim:.0%}. "
            f"Value(s) present in BOTH responses (redacted): {redacted}."
            + ("" if controlled else " No control URL was supplied, so site boilerplate was not excluded.")
        )
        repro = [
            (f"As the authorized user, {target.method} {target.url} -> HTTP {auth_status}; "
             f"the response contains data matching {patterns}."),
            (f"As the {label} session (no credentials shared with the authorized user), "
             f"{target.method} {target.url} -> HTTP {unauth_status}."),
            (f"Confirm the {label} response contains the same object-specific value(s) ({redacted}) "
             "that identify the authorized user's data."),
        ]
        if controlled:
            repro.append(f"Control: those value(s) are absent from {opts.control_url}, ruling out boilerplate.")
        return Finding(
            vuln_class=self.vuln_class,
            severity=severity,
            confidence=confidence,
            url=target.url,
            parameter=None,
            payload=None,
            evidence=evidence,
            reproduction_steps=repro,
            module=self.name,
            method=target.method,
            details={
                "type": kind,
                "second_session": label,
                "authorized_status": auth_status,
                "unauthorized_status": unauth_status,
                "body_similarity": round(sim, 3),
                "leaked_value_count": len(leaked),
                "boilerplate_control": controlled,
            },
        )
