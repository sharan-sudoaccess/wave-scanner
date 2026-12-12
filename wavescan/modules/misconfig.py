"""Security misconfiguration checks.

Two kinds of check, both evidence-based:

* **Response hygiene** on the target itself — missing security headers (reported
  once, aggregated, as a single LOW finding rather than one-per-header noise),
  cookies issued without ``Secure``/``HttpOnly``, and an overly permissive CORS
  policy.
* **Exposed sensitive files** — a curated list of paths (``/.git/config``,
  ``/.env`` …). A path is reported only when it returns 2xx **and** the body
  matches a content signature for that file type. This is what stops the v1
  "any 200 is a finding" pattern: a catch-all 200 page or an SPA fallback does
  not match ``[core]`` or an env-var assignment, so it is not reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin

from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding, Severity
from wavescan.core.http import HttpResponse, RequestFailed
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule

# name -> short reason shown in evidence. Defence-in-depth headers.
SECURITY_HEADERS = {
    "content-security-policy": "no CSP: no defence against injected scripts/framing",
    "strict-transport-security": "no HSTS: connections can be downgraded to HTTP",
    "x-content-type-options": "missing 'nosniff': MIME-sniffing allowed",
    "x-frame-options": "no anti-framing header (clickjacking); also set via CSP frame-ancestors",
    "referrer-policy": "no Referrer-Policy: full URLs may leak to third parties",
}


@dataclass(frozen=True)
class SensitiveFile:
    path: str
    signature: re.Pattern[str]
    severity: Severity
    description: str


SENSITIVE_FILES = (
    SensitiveFile("/.git/config", re.compile(r"\[core\]", re.IGNORECASE), Severity.HIGH,
                  "Git repository config exposed (source code likely downloadable)"),
    SensitiveFile("/.env", re.compile(r"(?m)^[A-Z][A-Z0-9_]*\s*="), Severity.HIGH,
                  "Environment file exposed (likely contains secrets/credentials)"),
    SensitiveFile("/.svn/entries", re.compile(r"(?m)^\d+\b"), Severity.MEDIUM,
                  "Subversion metadata exposed"),
    SensitiveFile("/server-status", re.compile(r"Apache Server Status", re.IGNORECASE), Severity.MEDIUM,
                  "Apache mod_status exposed (internal request data)"),
    SensitiveFile("/phpinfo.php", re.compile(r"phpinfo\(\)|<title>PHP \d", re.IGNORECASE), Severity.MEDIUM,
                  "phpinfo() exposed (environment and configuration disclosure)"),
    SensitiveFile("/.DS_Store", re.compile(r"Bud1"), Severity.LOW,
                  "macOS .DS_Store exposed (directory structure disclosure)"),
)

_DIR_LISTING = re.compile(r"<title>\s*Index of /|Directory listing for", re.IGNORECASE)


@register
class MisconfigurationModule(BaseModule):
    """Missing headers, exposed files, weak cookie/CORS settings."""

    name = "misconfig"
    description = "Security misconfiguration: headers, exposed files, cookie/CORS hygiene"
    vuln_class = "security-misconfiguration"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        try:
            resp = self.client.get(target.url)
        except RequestFailed as exc:
            self.log.warning("misconfig baseline failed for %s: %s", target.url, exc)
            return []

        findings: list[Finding] = []
        findings += self._check_headers(target, resp)
        findings += self._check_cookies(target, resp)
        findings += self._check_cors(target, resp)
        findings += self._check_dir_listing(target, resp)
        findings += self._check_sensitive_files(target)
        return findings

    def _check_headers(self, target: Target, resp: HttpResponse) -> list[Finding]:
        missing = {h: why for h, why in SECURITY_HEADERS.items() if resp.header(h) is None}
        # nosniff present but wrong value is still a gap.
        xcto = resp.header("x-content-type-options")
        if xcto is not None and xcto.strip().lower() != "nosniff":
            missing["x-content-type-options"] = f"X-Content-Type-Options is {xcto!r}, not 'nosniff'"
        if not missing:
            return []
        listed = "; ".join(f"{h} ({why})" for h, why in missing.items())
        return [Finding(
            vuln_class=self.vuln_class, severity=Severity.LOW, confidence=0.95,
            url=resp.url, parameter=None, payload=None,
            evidence=f"Response is missing/weak on {len(missing)} security header(s): {listed}.",
            reproduction_steps=[
                f"GET {target.url}",
                f"Inspect response headers; the following are absent or weak: {', '.join(missing)}.",
            ],
            module=self.name, method="GET",
            details={"type": "missing-security-headers", "headers": sorted(missing)},
        )]

    def _check_cookies(self, target: Target, resp: HttpResponse) -> list[Finding]:
        set_cookie = resp.header("set-cookie")
        if not set_cookie:
            return []
        lowered = set_cookie.lower()
        gaps = [flag for flag in ("secure", "httponly") if flag not in lowered]
        if not gaps:
            return []
        name = set_cookie.split("=", 1)[0].strip()
        return [Finding(
            vuln_class=self.vuln_class, severity=Severity.LOW, confidence=0.9,
            url=resp.url, parameter=None, payload=None,
            evidence=f"Cookie {name!r} is set without the {', '.join(g.capitalize() for g in gaps)} flag(s).",
            reproduction_steps=[
                f"GET {target.url}",
                f"Observe the Set-Cookie header for {name!r} lacks: {', '.join(gaps)}.",
            ],
            module=self.name, method="GET",
            details={"type": "insecure-cookie", "cookie": name, "missing_flags": gaps},
        )]

    def _check_cors(self, target: Target, resp: HttpResponse) -> list[Finding]:
        acao = resp.header("access-control-allow-origin")
        acac = (resp.header("access-control-allow-credentials") or "").strip().lower()
        if acao != "*":
            return []
        # ACAO '*' with credentials is rejected by browsers, but is a clear policy smell.
        severity = Severity.MEDIUM if acac == "true" else Severity.LOW
        extra = " together with Allow-Credentials: true (misconfigured, high-risk intent)" if acac == "true" else ""
        return [Finding(
            vuln_class=self.vuln_class, severity=severity, confidence=0.85,
            url=resp.url, parameter=None, payload=None,
            evidence=f"Permissive CORS policy: Access-Control-Allow-Origin is '*'{extra}.",
            reproduction_steps=[f"GET {target.url}", "Observe Access-Control-Allow-Origin: * in the response."],
            module=self.name, method="GET",
            details={"type": "permissive-cors", "allow_credentials": acac == "true"},
        )]

    def _check_dir_listing(self, target: Target, resp: HttpResponse) -> list[Finding]:
        if resp.status != 200 or not _DIR_LISTING.search(resp.text):
            return []
        return [Finding(
            vuln_class=self.vuln_class, severity=Severity.LOW, confidence=0.9,
            url=resp.url, parameter=None, payload=None,
            evidence="Automatic directory listing is enabled (file/directory names are disclosed).",
            reproduction_steps=[f"GET {target.url}", "Response body is an 'Index of /' directory listing."],
            module=self.name, method="GET",
            details={"type": "directory-listing"},
        )]

    def _check_sensitive_files(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for entry in SENSITIVE_FILES:
            url = urljoin(target.url, entry.path)
            try:
                resp = self.client.get(url)
            except RequestFailed as exc:
                self.log.debug("sensitive-file probe failed (%s): %s", entry.path, exc)
                continue
            if 200 <= resp.status < 300 and entry.signature.search(resp.text):
                findings.append(Finding(
                    vuln_class=self.vuln_class, severity=entry.severity, confidence=0.9,
                    url=url, parameter=None, payload=None,
                    evidence=(
                        f"{entry.description}. {entry.path} returned HTTP {resp.status} and the body "
                        f"matched the expected signature /{entry.signature.pattern}/."
                    ),
                    reproduction_steps=[
                        f"GET {url} -> HTTP {resp.status}",
                        f"Body matches the {entry.path} signature, confirming the real file (not a catch-all page).",
                    ],
                    module=self.name, method="GET",
                    details={"type": "exposed-sensitive-file", "path": entry.path},
                ))
        return findings
