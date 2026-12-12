"""Baseline capture: accuracy rule #1, "know what normal looks like first".

A baseline is several samples of the unmodified request. Multiple samples
matter for two reasons:

* **Stability.** Many pages embed CSRF tokens, timestamps or ads, so their
  body hash changes on every load. If the baseline itself is unstable, a module
  must not treat "body changed" as a signal; :attr:`Baseline.stable` says so.
* **Timing.** Time-based checks compare against the *slowest* normal response
  plus a margin, never against a single sample that happened to be fast.
"""

from __future__ import annotations

import statistics
from collections import Counter
from dataclasses import dataclass
from typing import Any

from wavescan.core.http import HttpClient, HttpResponse


@dataclass(frozen=True)
class Baseline:
    method: str
    url: str
    statuses: tuple[int, ...]
    lengths: tuple[int, ...]
    body_hashes: tuple[str, ...]
    timings: tuple[float, ...]
    sample: HttpResponse

    @property
    def status(self) -> int:
        """Most common status across samples."""
        return Counter(self.statuses).most_common(1)[0][0]

    @property
    def stable(self) -> bool:
        """True if every sample returned the same status and identical body."""
        return len(set(self.statuses)) == 1 and len(set(self.body_hashes)) == 1

    @property
    def length_range(self) -> tuple[int, int]:
        return min(self.lengths), max(self.lengths)

    @property
    def median_time(self) -> float:
        return statistics.median(self.timings)

    @property
    def max_time(self) -> float:
        return max(self.timings)

    @property
    def time_stdev(self) -> float:
        return statistics.pstdev(self.timings)


def capture_baseline(
    client: HttpClient,
    method: str,
    url: str,
    *,
    samples: int = 3,
    **request_kwargs: Any,
) -> Baseline:
    """Send the unmodified request ``samples`` times and summarise the responses."""
    if samples < 1:
        raise ValueError("samples must be >= 1")
    responses = [client.request(method, url, **request_kwargs) for _ in range(samples)]
    return Baseline(
        method=method.upper(),
        url=url,
        statuses=tuple(r.status for r in responses),
        lengths=tuple(r.length for r in responses),
        body_hashes=tuple(r.body_hash for r in responses),
        timings=tuple(r.elapsed for r in responses),
        sample=responses[0],
    )
