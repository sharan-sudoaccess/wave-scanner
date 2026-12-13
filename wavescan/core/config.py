"""Scan configuration and output-directory handling."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from wavescan import __version__
from wavescan.core.scope import ScopePolicy

DEFAULT_USER_AGENT = f"WAVE/{__version__} (authorized security testing)"
DEFAULT_RATE_LIMIT = 5.0  # requests per second, shared across every session
DEFAULT_OUTPUT_DIR = Path("wave-output")

_PACKAGE_DIR = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class BacOptions:
    """Inputs the Broken Access Control / IDOR module needs to run.

    The module is inert unless ``sensitive_patterns`` is set: without a signal
    for what protected data looks like, access-control testing degenerates into
    the v1 "any 200 is a finding" bug. A second session's credentials enable
    horizontal-IDOR testing (other authenticated user); with none, the second
    session is unauthenticated, which tests for missing authentication.
    """

    sensitive_patterns: tuple[re.Pattern[str], ...] = ()
    second_headers: Mapping[str, str] = field(default_factory=dict)
    second_cookies: Mapping[str, str] = field(default_factory=dict)
    control_url: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.sensitive_patterns)

    @property
    def second_is_authenticated(self) -> bool:
        return bool(self.second_headers or self.second_cookies)


@dataclass
class ScanConfig:
    """Everything a scan needs that is not per-target.

    ``headers`` and ``cookies`` are the credentials of the *primary* session.
    Secondary sessions (for example, the unauthorised session in IDOR testing)
    are built explicitly and never inherit them.
    """

    scope: ScopePolicy
    rate_limit: float = DEFAULT_RATE_LIMIT
    delay: float = 0.0
    timeout: float = 10.0
    max_retries: int = 2
    max_redirects: int = 5
    max_body_bytes: int = 5 * 1024 * 1024
    verify_tls: bool = True
    proxy: str | None = None
    user_agent: str = DEFAULT_USER_AGENT
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    output_dir: Path = DEFAULT_OUTPUT_DIR
    bac: BacOptions = field(default_factory=BacOptions)
    cmdi_delay: float = 5.0  # seconds of injected delay for time-based cmd-injection
    sqli_delay: float = 5.0  # seconds of injected delay for time-based SQL injection
    finder_workers: int = 10  # concurrency for the subdomain/endpoint finder
    subdomain_wordlist: tuple[str, ...] = ()  # empty -> module built-in list
    path_wordlist: tuple[str, ...] = ()  # empty -> module built-in list
    param_wordlist: tuple[str, ...] = ()  # empty -> module built-in list

    def __post_init__(self) -> None:
        if self.rate_limit <= 0:
            raise ValueError("rate_limit must be > 0 requests/second")
        if self.delay < 0:
            raise ValueError("delay must be >= 0 seconds")
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0 seconds")
        if self.max_retries < 0 or self.max_redirects < 0:
            raise ValueError("max_retries / max_redirects must be >= 0")
        if not 0 < self.cmdi_delay <= 30:
            raise ValueError("cmdi_delay must be in (0, 30] seconds")
        if not 0 < self.sqli_delay <= 30:
            raise ValueError("sqli_delay must be in (0, 30] seconds")
        if self.finder_workers < 1:
            raise ValueError("finder_workers must be >= 1")

    @property
    def min_interval(self) -> float:
        """Minimum seconds between two requests: the stricter of rate and delay."""
        return max(1.0 / self.rate_limit, self.delay)


def prepare_output_dir(path: Path) -> Path:
    """Resolve and create the output directory.

    Refuses to write inside the ``wavescan`` package source itself, so scan
    artefacts can never end up committed next to the code (the v1 mistake). The
    default ``./wave-output`` is gitignored.
    """
    resolved = path.expanduser().resolve()
    if resolved == _PACKAGE_DIR or _PACKAGE_DIR in resolved.parents:
        raise ValueError(f"refusing to write scan output inside the package source tree: {resolved}")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved
