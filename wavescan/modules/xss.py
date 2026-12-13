"""Reflected and stored XSS detection with context-aware confirmation.

Methodology (why this avoids the false positives of naive scanners)
-------------------------------------------------------------------
Naive XSS checks fire a canned script string and grep the response for it. That
is both inaccurate (a reflection inside an HTML-encoded sink is *not*
exploitable) and needlessly weaponised. This module does neither:

1. **Baseline.** Fetch the unmodified request first; the probe marker is random
   and provably absent from the baseline, so any reflection is a real change.
2. **Probe, don't exploit.** Inject a unique random marker followed by the bare
   metacharacters ``< > " '``. These are the characters an attacker would need
   to *break out* of a context; they are not themselves an attack.
3. **Locate the exact reflection.** Find the marker in the response and read the
   characters immediately after it to see which metacharacters came back raw
   versus HTML-encoded (``&lt;`` etc.). This checks the *exact* reflected bytes,
   not a loose substring match.
4. **Classify the context.** Determine whether the reflection lands in HTML
   text, an attribute value (and its quoting), a ``<script>`` block, a comment
   or ``<style>``. Executability depends on which metacharacter survived *in
   that specific context* (a raw ``"`` matters in a double-quoted attribute; a
   raw ``<`` matters in HTML text or script).
5. **Score and gate.** Only contexts where a context-breaking character survived
   unencoded become findings. Clear cases are reported confirmed; weaker ones
   (comment, style, quote-only in script) are flagged *needs manual review*
   rather than asserted. The whole HTML-context analysis is gated on the
   response Content-Type being HTML: a reflection in a text/plain or
   application/json body is not parsed as markup by a browser, so it is never
   reported as an HTML-context finding.
6. **Stored.** After injecting, re-request the clean target URL. If the random
   marker persists there unencoded, the input was stored and rendered server
   side — reported as stored XSS. (Limitation: only same-URL persistence is
   checked; a marker shown on a *different* page is not detected.)

This module never emits a working exploit. Evidence records which characters
were reflected raw and in which context; confirming execution with a
context-appropriate payload is left to the analyst, as noted in each finding's
reproduction steps.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from wavescan.core.baseline import capture_baseline
from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding, Severity
from wavescan.core.http import HttpResponse, RequestFailed
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule, Location, inject_parameter, testable_parameters

# Bare metacharacters used as a breakout probe. Not an exploit: these are the
# characters whose survival (raw vs HTML-encoded) decides exploitability.
PROBE_METACHARS = '<>"\''
_WINDOW = 24  # chars read after the marker to inspect which metachars survived

# HTML-context XSS analysis is only meaningful for responses a browser parses as
# markup. A reflection in text/plain or application/json is not executable XSS.
_HTML_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})


def _is_html_response(resp: HttpResponse) -> bool:
    """True only when the response declares an HTML content type.

    The context classifier and ``assess`` reason about HTML (tags, attributes,
    ``<script>`` …). In a non-HTML response a surviving ``<`` cannot inject an
    element, so a reflection there is not an HTML-context finding. Gating on the
    declared Content-Type stops those false positives.
    """
    media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    return media_type in _HTML_CONTENT_TYPES


class Context:
    """HTML context a reflection lands in."""

    HTML_TEXT = "HTML text"
    ATTR_DOUBLE = "double-quoted attribute"
    ATTR_SINGLE = "single-quoted attribute"
    ATTR_UNQUOTED = "unquoted attribute"
    SCRIPT = "<script> block"
    STYLE = "<style> block"
    COMMENT = "HTML comment"


@dataclass(frozen=True)
class Assessment:
    """Result of judging one reflection point."""

    severity: Severity
    confidence: float
    rationale: str


def classify_context(body: str, index: int) -> str:
    """Classify the HTML context of the reflection at ``body[index]``.

    Heuristic but robust for server-rendered HTML: it looks at the markup
    *before* the reflection. Documented limitation: it does not run a full HTML
    parser, so deeply malformed markup can be misclassified (which only changes
    the reported context/confidence, never whether raw characters survived).
    """
    before = body[:index]

    if before.rfind("<!--") > before.rfind("-->"):
        return Context.COMMENT
    if _inside_block(before, "script"):
        return Context.SCRIPT
    if _inside_block(before, "style"):
        return Context.STYLE

    last_open = before.rfind("<")
    if last_open > before.rfind(">"):
        return _attribute_context(before[last_open:])
    return Context.HTML_TEXT


def _inside_block(before: str, tag: str) -> bool:
    return before.rfind(f"<{tag}") > before.rfind(f"</{tag}")


def _attribute_context(tag_fragment: str) -> str:
    """Decide attribute quoting from the open tag fragment up to the reflection."""
    if tag_fragment.count('"') % 2 == 1:
        return Context.ATTR_DOUBLE
    if tag_fragment.count("'") % 2 == 1:
        return Context.ATTR_SINGLE
    return Context.ATTR_UNQUOTED


def assess(context: str, survived: set[str]) -> Assessment | None:
    """Return an :class:`Assessment` if ``survived`` metachars make ``context``
    exploitable, else ``None`` (reflected but safely encoded)."""
    has = survived.__contains__
    if context in (Context.HTML_TEXT, Context.SCRIPT) and has("<"):
        where = "inject a new element" if context == Context.HTML_TEXT else "close the script element"
        return Assessment(Severity.HIGH, 0.9, f"raw '<' in {context} lets an attacker {where}")
    if context == Context.ATTR_DOUBLE and has('"'):
        return Assessment(Severity.HIGH, 0.9, "raw '\"' breaks out of the double-quoted attribute value")
    if context == Context.ATTR_SINGLE and has("'"):
        return Assessment(Severity.HIGH, 0.9, "raw \"'\" breaks out of the single-quoted attribute value")
    if context == Context.ATTR_UNQUOTED and has("<"):
        return Assessment(Severity.HIGH, 0.75, "raw '<' in an unquoted attribute allows markup injection")
    if context == Context.SCRIPT and (has('"') or has("'")):
        return Assessment(Severity.MEDIUM, 0.6, "raw quote may break out of a JavaScript string literal")
    if context == Context.STYLE and has("<"):
        return Assessment(Severity.MEDIUM, 0.6, "raw '<' in a <style> block may allow injection depending on the sink")
    if context == Context.COMMENT and survived & {">", "<"}:
        return Assessment(Severity.MEDIUM, 0.5,
                          "metacharacters survive inside an HTML comment; breakout needs manual check")
    return None


def _survived_after_marker(body: str, marker: str) -> list[tuple[int, set[str]]]:
    """For each occurrence of ``marker``, which probe metachars follow it raw.

    Reads a short window after the marker and keeps the metacharacters that
    appear literally (an HTML-encoded ``&lt;`` contains no ``<``), stopping at
    the first encoded entity so characters past an encoded one do not count.
    """
    results: list[tuple[int, set[str]]] = []
    start = 0
    while (idx := body.find(marker, start)) != -1:
        window = body[idx + len(marker) : idx + len(marker) + _WINDOW]
        amp = window.find("&")
        raw = window if amp == -1 else window[:amp]
        results.append((idx, {c for c in PROBE_METACHARS if c in raw}))
        start = idx + len(marker)
    return results


@register
class XssModule(BaseModule):
    """Context-aware reflected and stored XSS scanner."""

    name = "xss"
    description = "Reflected & stored XSS via context-aware reflection analysis"
    vuln_class = "xss"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        params = testable_parameters(target)
        if not params:
            self.log.info("no parameters to test on %s", target.url)
            return []

        try:
            baseline = capture_baseline(self.client, target.method, target.url, data=target.data or None)
        except RequestFailed as exc:
            self.log.warning("baseline failed for %s: %s", target.url, exc)
            return []

        findings: list[Finding] = []
        for location, name in params:
            finding = self._test_parameter(target, baseline.sample.text, location, name)
            findings.extend(finding)
        return findings

    def _test_parameter(self, target: Target, baseline_body: str, location: Location, name: str) -> list[Finding]:
        marker = "wv" + secrets.token_hex(6)
        if marker in baseline_body:  # astronomically unlikely; fail safe
            return []
        probe = marker + PROBE_METACHARS
        url, data = inject_parameter(target, location, name, probe)

        try:
            resp = self.client.request(target.method, url, data=data or None)
        except RequestFailed as exc:
            self.log.warning("probe failed for %s=%s: %s", name, location, exc)
            return []

        findings: list[Finding] = []
        reflected = self._best(resp.text, marker) if _is_html_response(resp) else None
        if reflected is not None:
            idx, context, assessment = reflected
            findings.append(self._finding(
                "xss-reflected", target, location, name, url, data, probe,
                context, resp.text, idx, assessment, stored=False,
            ))

        stored = self._check_stored(target, marker, location, name)
        if stored is not None:
            idx, context, assessment, body = stored
            findings.append(self._finding(
                "xss-stored", target, location, name, url, data, probe,
                context, body, idx, assessment, stored=True,
            ))
        return findings


    def _best(self, body: str, marker: str) -> tuple[int, str, Assessment] | None:
        """Highest-confidence executable reflection point, if any."""
        best: tuple[int, str, Assessment] | None = None
        for idx, survived in _survived_after_marker(body, marker):
            if not survived:
                continue
            context = classify_context(body, idx)
            assessment = assess(context, survived)
            if assessment is not None and (best is None or assessment.confidence > best[2].confidence):
                best = (idx, context, assessment)
        return best

    def _check_stored(
        self, target: Target, marker: str, location: Location, name: str
    ) -> tuple[int, str, Assessment, str] | None:
        """View the page *without re-submitting* the tested parameter; report if
        the random marker persisted raw (proving it was stored server-side)."""
        view_url = target.url
        if location == "query":
            parts = urlsplit(target.url)
            kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
            view_url = urlunsplit(parts._replace(query=urlencode(kept)))
        try:
            resp = self.client.get(view_url)
        except RequestFailed:
            return None
        if not _is_html_response(resp):
            return None
        best = self._best(resp.text, marker)
        if best is None:
            return None
        idx, context, assessment = best
        return idx, context, assessment, resp.text

    def _finding(
        self, vuln_class: str, target: Target, location: Location, name: str,
        url: str, data: dict[str, str] | None, probe: str, context: str, body: str, idx: int,
        assessment: Assessment, *, stored: bool,
    ) -> Finding:
        snippet = body[max(0, idx - 20) : idx + len(probe) + 20]
        survived = _reflected_meta(body, idx, len(probe))
        repro = [
            f"{target.method} {url}" + (f"  (body: {urlencode(data)})" if data else ""),
            (f"In the response, locate the probe token '{probe}'. It is reflected within the {context}; "
             f"the metacharacter(s) {_fmt(survived)} are returned unencoded."),
            ("Confirm execution by replacing the metacharacters with a context-appropriate payload "
             "(not shipped with this tool) and observing it run in a browser."),
        ]
        if stored:
            repro.insert(1, f"Re-request the clean URL {target.url}; the random token persists, "
                            "proving server-side storage.")
        return Finding(
            vuln_class=vuln_class,
            severity=assessment.severity,
            confidence=assessment.confidence,
            url=url,
            parameter=name,
            payload=probe,
            evidence=(
                f"Parameter '{name}' ({location}) is reflected without encoding in {context}: "
                f"{assessment.rationale}. Reflected snippet: {snippet!r}"
            ),
            reproduction_steps=repro,
            module=self.name,
            method=target.method,
            details={"context": context, "location": location, "stored": stored},
        )


def _reflected_meta(body: str, idx: int, probe_len: int) -> set[str]:
    window = body[idx:idx + probe_len + _WINDOW]
    amp = window.find("&")
    raw = window if amp == -1 else window[:amp]
    return {c for c in PROBE_METACHARS if c in raw}


def _fmt(chars: set[str]) -> str:
    return " ".join(repr(c) for c in sorted(chars)) or "(none)"
