"""Evidence model: findings, severity, confidence and deduplication.

Design notes
------------
* A :class:`Finding` **cannot be constructed without evidence and
  reproduction steps**: ``__post_init__`` rejects empty values. Guessing (the v1
  "any 200 is IDOR" bug) is ruled out by the type, not by convention.
* The finding ``id`` is derived from the dedup key (vuln class, method,
  endpoint without query string, parameter) rather than being random. The same
  issue found with ten payloads therefore gets the same id and collapses into
  one finding, and ids stay stable across re-scans, so reports can be diffed.
* Confidence is a float in [0, 1]. Below :data:`MANUAL_REVIEW_THRESHOLD` a
  finding is reported as "needs manual review", not asserted as a vulnerability.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MANUAL_REVIEW_THRESHOLD = 0.7

_DEFAULT_PORTS = {"http": 80, "https": 443}


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def endpoint_key(url: str) -> str:
    """``scheme://host[:port]/path`` with query and fragment removed, lower-cased
    scheme/host and default ports dropped. Two URLs that differ only in
    parameter *values* map to the same endpoint."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    netloc = host if port in (None, _DEFAULT_PORTS.get(scheme)) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", "", ""))


@dataclass
class Finding:
    """A confirmed (or explicitly flagged-for-review) vulnerability."""

    vuln_class: str
    severity: Severity
    confidence: float
    url: str
    parameter: str | None
    payload: str | None
    evidence: str
    reproduction_steps: list[str]
    module: str
    method: str = "GET"
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=_utc_now)
    id: str = field(init=False)

    def __post_init__(self) -> None:
        self.severity = Severity(self.severity)
        self.method = self.method.upper()
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be within [0, 1], got {self.confidence}")
        if not self.evidence or not self.evidence.strip():
            raise ValueError("a finding must carry concrete evidence")
        if not self.reproduction_steps:
            raise ValueError("a finding must carry reproduction steps")
        digest = hashlib.sha256("|".join(self.dedup_key).encode()).hexdigest()
        self.id = f"WAVE-{digest[:12]}"

    @property
    def dedup_key(self) -> tuple[str, str, str, str]:
        return (self.vuln_class, self.method, endpoint_key(self.url), self.parameter or "")

    @property
    def needs_manual_review(self) -> bool:
        return self.confidence < MANUAL_REVIEW_THRESHOLD

    @property
    def status(self) -> str:
        return "needs manual review" if self.needs_manual_review else "confirmed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "vuln_class": self.vuln_class,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 3),
            "status": self.status,
            "module": self.module,
            "method": self.method,
            "url": self.url,
            "parameter": self.parameter,
            "payload": self.payload,
            "evidence": self.evidence,
            "reproduction_steps": list(self.reproduction_steps),
            "details": self.details,
            "timestamp": self.timestamp,
        }


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse findings sharing a dedup key, keeping the highest-confidence one
    (the first one found wins ties). Result is sorted by severity, then
    confidence, both descending."""
    best: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        current = best.get(finding.dedup_key)
        if current is None or finding.confidence > current.confidence:
            best[finding.dedup_key] = finding
    return sorted(best.values(), key=lambda f: (f.severity.rank, f.confidence), reverse=True)
