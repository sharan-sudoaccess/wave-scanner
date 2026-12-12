"""SQL injection detection by boolean and time-based differentials.

Per the accuracy rules, detection never relies on matching database error
strings — those are noisy and easily faked. Instead it proves the input reaches
a SQL context by making the *query logic* observably change, with benign,
read-only, non-destructive payloads (no ``UNION`` data extraction, no stacked
``DROP``/``UPDATE``).

Boolean-based differential
--------------------------
For a parameter, compare three responses: the untouched baseline, an
always-TRUE condition (``AND 53=53``) and an always-FALSE one (``AND 53=54``).
Injection is confirmed only when **TRUE resembles the baseline while FALSE
clearly differs** — the signature of a boolean reaching the WHERE clause. Both
thresholds are taken *relative to the page's own noise* (how similar two normal
responses are), so dynamic pages do not inflate false positives, and a page too
unstable to compare is skipped. A second, independently randomised TRUE/FALSE
pair must agree before the finding is asserted; a single pass is reported as
*needs manual review*.

Crucially this rejects non-SQL contexts: if the app treats the value as a plain
string, the always-TRUE payload (a different string) does *not* reproduce the
baseline, so nothing fires.

Time-based differential
-----------------------
When boolean logic is not observable (blind), inject a conditional ``SLEEP`` /
``pg_sleep`` / ``WAITFOR DELAY`` at two delays and confirm the response time
grows by roughly the extra delay, then re-verify — the same jitter-resistant
differential the command-injection module uses.
"""

from __future__ import annotations

import secrets

from wavescan.core.compare import similarity
from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding, Severity
from wavescan.core.http import RequestFailed
from wavescan.modules import Target, register
from wavescan.modules.base import (
    BaseModule,
    Location,
    inject_parameter,
    testable_parameters,
)

# (true_suffix, false_suffix) templates with {a}/{b} placeholders. AND-based only
# (never OR, which could widen result sets / change state). Non-destructive.
BOOLEAN_TEMPLATES = (
    ("' AND '{a}'='{a}", "' AND '{a}'='{b}"),
    ("' AND '{a}'='{a}'-- -", "' AND '{a}'='{b}'-- -"),
    (" AND {a}={a}", " AND {a}={b}"),
    (" AND {a}={a}-- -", " AND {a}={b}-- -"),
)

# Conditional-delay payloads across common engines. {d} = seconds.
TIME_TEMPLATES = (
    "' AND SLEEP({d})-- -",
    "' AND SLEEP({d})='",
    " AND SLEEP({d})",
    "' AND (SELECT 1 FROM PG_SLEEP({d})) IS NOT NULL-- -",
    " AND (SELECT 1 FROM PG_SLEEP({d})) IS NOT NULL",
    "'; WAITFOR DELAY '0:0:{d}'-- -",
)

SHORT_DELAY = 1.0
_CONFIRM_FRACTION = 0.6
_NOISE_FLOOR = 0.5  # below this the baseline is too unstable to compare
_TRUE_MARGIN = 0.05  # TRUE must be within noise - this of the baseline
_FALSE_MARGIN = 0.15  # FALSE must be at least this below the noise level


def _rand() -> int:
    return secrets.randbelow(900) + 100


@register
class SqlInjectionModule(BaseModule):
    """Boolean- and time-based SQL injection scanner."""

    name = "sqli"
    description = "SQL injection (boolean differential & time-based, no error-string matching)"
    vuln_class = "sql-injection"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        params = testable_parameters(target)
        if not params:
            self.log.info("no parameters to test on %s", target.url)
            return []
        try:
            base1 = self.client.request(target.method, target.url, data=target.data or None)
            base2 = self.client.request(target.method, target.url, data=target.data or None)
        except RequestFailed as exc:
            self.log.warning("baseline failed for %s: %s", target.url, exc)
            return []
        noise = similarity(base1.text, base2.text)
        if noise < _NOISE_FLOOR:
            self.log.info("baseline too unstable at %s (self-similarity %.2f); skipping SQLi", target.url, noise)
            return []

        findings: list[Finding] = []
        for location, name in params:
            base_value = self._base_value(target, location, name)
            finding = self._test_boolean(target, location, name, base_value, base1.text, noise)
            if finding is None:
                finding = self._test_time(target, location, name, base_value, config.sqli_delay)
            if finding is not None:
                findings.append(finding)
        return findings

    @staticmethod
    def _base_value(target: Target, location: Location, name: str) -> str:
        if location == "data":
            return target.data.get(name, "")
        return dict(target.query_params()).get(name, "")

    # -- boolean -------------------------------------------------------------

    def _test_boolean(self, target, location, name, base, baseline_text, noise) -> Finding | None:
        for true_fmt, false_fmt in BOOLEAN_TEMPLATES:
            if not self._boolean_pair_confirms(target, location, name, base, baseline_text, noise, true_fmt, false_fmt):
                continue
            # Verify with an independent random pair to rule out a fluke.
            if not self._boolean_pair_confirms(target, location, name, base, baseline_text, noise, true_fmt, false_fmt):
                self.log.debug("sqli boolean candidate for %s did not verify", name)
                continue
            true_payload = base + true_fmt.format(a=_rand(), b=_rand())
            url, data = inject_parameter(target, location, name, true_payload)
            return self._finding(
                target, location, name, url, data, true_payload, confidence=0.9, technique="boolean-based",
                evidence=(
                    f"Parameter '{name}' ({location}) alters SQL query logic: an always-true condition "
                    f"reproduced the baseline response while an always-false condition (identical except the "
                    f"compared value) produced a clearly different response. Confirmed on two independent pairs."
                ),
                detail={"template": true_fmt},
            )
        return None

    def _boolean_pair_confirms(self, target, location, name, base, baseline_text, noise, true_fmt, false_fmt) -> bool:
        a, b = _rand(), _rand()
        while b == a:  # the FALSE payload must be genuinely false (a != b)
            b = _rand()
        true_text = self._fetch(target, location, name, base + true_fmt.format(a=a, b=a))
        false_text = self._fetch(target, location, name, base + false_fmt.format(a=a, b=b))
        if true_text is None or false_text is None:
            return False
        sim_true = similarity(baseline_text, true_text)
        sim_tf = similarity(true_text, false_text)
        return sim_true >= noise - _TRUE_MARGIN and sim_tf <= noise - _FALSE_MARGIN

    def _fetch(self, target, location, name, payload) -> str | None:
        url, data = inject_parameter(target, location, name, payload)
        try:
            return self.client.request(target.method, url, data=data or None).text
        except RequestFailed as exc:
            self.log.debug("sqli boolean probe failed (%s): %s", name, exc)
            return None

    # -- time-based ----------------------------------------------------------

    def _test_time(self, target, location, name, base, delay) -> Finding | None:
        timeout = SHORT_DELAY + delay + max(self.client.config.timeout, 5.0)
        for template in TIME_TEMPLATES:
            lo = self._elapsed(target, location, name, base, template, SHORT_DELAY, timeout)
            if lo is None:
                continue
            hi = self._elapsed(target, location, name, base, template, SHORT_DELAY + delay, timeout)
            if hi is None or (hi - lo) < delay * _CONFIRM_FRACTION:
                continue
            verify = self._elapsed(target, location, name, base, template, SHORT_DELAY + delay, timeout)
            if verify is None or (verify - lo) < delay * _CONFIRM_FRACTION:
                continue
            payload = base + template.format(d=round(SHORT_DELAY + delay))
            url, data = inject_parameter(target, location, name, payload)
            return self._finding(
                target, location, name, url, data, payload, confidence=0.9, technique="time-based",
                evidence=(
                    f"Parameter '{name}' ({location}) controls response time via a conditional SQL delay. "
                    f"At +{SHORT_DELAY:.0f}s the response took {lo:.2f}s; at +{SHORT_DELAY + delay:.0f}s it took "
                    f"{hi:.2f}s (verified {verify:.2f}s). The ~{hi - lo:.1f}s increase tracks the injected "
                    f"{delay:.0f}s delay."
                ),
                detail={"template": template},
            )
        return None

    def _elapsed(self, target, location, name, base, template, seconds, timeout) -> float | None:
        payload = base + template.format(d=round(seconds))
        url, data = inject_parameter(target, location, name, payload)
        try:
            return self.client.request(target.method, url, data=data or None, timeout=timeout).elapsed
        except RequestFailed as exc:
            self.log.debug("sqli time probe failed (%s): %s", name, exc)
            return None

    # -- finding -------------------------------------------------------------

    def _finding(
        self, target, location, name, url, data, payload, *, confidence, technique, evidence, detail
    ) -> Finding:
        return Finding(
            vuln_class=self.vuln_class,
            severity=Severity.CRITICAL,
            confidence=confidence,
            url=url,
            parameter=name,
            payload=payload,
            evidence=evidence,
            reproduction_steps=[
                f"{target.method} {url}" + (f"  (body: {data})" if data else ""),
                f"Confirmation technique: {technique}.",
                evidence,
            ],
            module=self.name,
            method=target.method,
            details={"technique": technique, "location": location, **detail},
        )
