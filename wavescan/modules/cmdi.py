"""OS command injection detection with benign, measurable confirmation.

Safety first
------------
This module never runs a destructive, data-stealing or network-egress command.
It confirms injection in two harmless ways only:

* **Output-based.** Inject a shell *arithmetic* expression (``$((p*q))``) behind
  a random marker. If the response contains ``marker`` immediately followed by
  the **computed product** — a value never sent in the request — the shell
  evaluated it. Plain reflection shows the literal ``$((p*q))`` expression, not
  its result, so reflection cannot cause a false positive.
* **Time-based.** Inject a ``sleep`` (or, for Windows, a loopback ``ping``)
  that pauses the response. Confirmation is a *differential*: the payload is
  sent at two delays and injection is accepted only when the measured response
  time grows by roughly the extra delay, then re-verified once. This rules out a
  merely slow or jittery endpoint — an always-slow server shows no *difference*
  between the two delays.

Neither probe is an exploit. A confirmed finding is nonetheless CRITICAL: it
proves arbitrary command execution is possible.
"""

from __future__ import annotations

import secrets

from wavescan.core.baseline import capture_baseline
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

# Separators that break out of the original command context. ``{c}`` is the
# benign command to run. Kept small and ordered by prevalence.
SEPARATORS = ("; {c}", "| {c}", "|| {c}", "& {c}", "$({c})", "`{c}`", "\n{c}")

SHORT_DELAY = 1.0  # low delay in the time-based differential
_CONFIRM_FRACTION = 0.6  # measured delta must be >= injected delta * this


def _sleep_cmd(seconds: float) -> str:
    return f"sleep {round(seconds)}"


def _ping_cmd(seconds: float) -> str:
    # ping -n N sends N echoes ~1s apart, pausing ~N-1s. Loopback: no egress.
    return f"ping -n {round(seconds) + 1} 127.0.0.1"


_TIME_COMMANDS = (_sleep_cmd, _ping_cmd)


@register
class CommandInjectionModule(BaseModule):
    """Output- and time-based OS command injection scanner."""

    name = "cmdi"
    description = "OS command injection (server-side arithmetic output & time-delay differential)"
    vuln_class = "command-injection"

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
            base_value = self._base_value(target, location, name)
            finding = self._test_output(target, location, name, base_value)
            if finding is None:
                finding = self._test_time(target, location, name, base_value, baseline, config.cmdi_delay)
            if finding is not None:
                findings.append(finding)
        return findings

    @staticmethod
    def _base_value(target: Target, location: Location, name: str) -> str:
        if location == "data":
            return target.data.get(name, "")
        return dict(target.query_params()).get(name, "")

    # -- output-based --------------------------------------------------------

    def _test_output(self, target: Target, location: Location, name: str, base: str) -> Finding | None:
        marker = "wci" + secrets.token_hex(4)
        p, q = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
        expected = f"{marker}{p * q}"  # marker + the product the SHELL must compute
        command = f"echo {marker}$(({p}*{q}))"

        for sep in SEPARATORS:
            payload = base + sep.format(c=command)
            url, data = inject_parameter(target, location, name, payload)
            try:
                resp = self.client.request(target.method, url, data=data or None)
            except RequestFailed as exc:
                self.log.debug("cmdi output probe failed (%s): %s", name, exc)
                continue
            if expected in resp.text:
                return self._finding(
                    target, location, name, url, data, payload, confidence=0.95,
                    technique="output-based",
                    evidence=(
                        f"Parameter '{name}' ({location}) executed a shell command: the injected "
                        f"arithmetic {p}*{q} was evaluated server-side and returned as {expected!r} "
                        f"(the product {p * q} was never sent in the request)."
                    ),
                    detail={"separator": sep.format(c="<cmd>")},
                )
        return None

    # -- time-based ----------------------------------------------------------

    def _test_time(
        self, target: Target, location: Location, name: str, base: str, baseline, delay: float
    ) -> Finding | None:
        timeout = SHORT_DELAY + delay + max(self.client.config.timeout, 5.0)
        for sep in SEPARATORS:
            for build in _TIME_COMMANDS:
                lo = self._elapsed(target, location, name, base, sep, build, SHORT_DELAY, timeout)
                if lo is None:
                    continue
                hi = self._elapsed(target, location, name, base, sep, build, SHORT_DELAY + delay, timeout)
                if hi is None:
                    continue
                if (hi - lo) < delay * _CONFIRM_FRACTION:
                    continue
                verify = self._elapsed(target, location, name, base, sep, build, SHORT_DELAY + delay, timeout)
                if verify is None or (verify - lo) < delay * _CONFIRM_FRACTION:
                    continue  # one-off spike, not a controllable delay
                payload = base + sep.format(c=build(SHORT_DELAY + delay))
                url, data = inject_parameter(target, location, name, payload)
                return self._finding(
                    target, location, name, url, data, payload, confidence=0.9,
                    technique="time-based",
                    evidence=(
                        f"Parameter '{name}' ({location}) controls the response time via an injected "
                        f"delay command. Baseline ~{baseline.median_time:.2f}s; at +{SHORT_DELAY:.0f}s the "
                        f"response took {lo:.2f}s, at +{SHORT_DELAY + delay:.0f}s it took {hi:.2f}s "
                        f"(verified {verify:.2f}s). The ~{hi - lo:.1f}s increase tracks the injected "
                        f"{delay:.0f}s delay, proving command execution."
                    ),
                    detail={"separator": sep.format(c="<cmd>"), "injected_delay_s": delay},
                )
        return None

    def _elapsed(self, target, location, name, base, sep, build, seconds, timeout) -> float | None:
        payload = base + sep.format(c=build(seconds))
        url, data = inject_parameter(target, location, name, payload)
        try:
            return self.client.request(target.method, url, data=data or None, timeout=timeout).elapsed
        except RequestFailed as exc:
            self.log.debug("cmdi time probe failed (%s): %s", name, exc)
            return None

    # -- finding -------------------------------------------------------------

    def _finding(
        self, target: Target, location: Location, name: str, url: str, data: dict[str, str],
        payload: str, *, confidence: float, technique: str, evidence: str, detail: dict,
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
