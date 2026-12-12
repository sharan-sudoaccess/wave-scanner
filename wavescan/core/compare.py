"""Response comparison helpers shared by differential modules (BAC, SQLi)."""

from __future__ import annotations

import difflib

_SAMPLE = 20_000  # chars compared (bounds cost on large bodies)


def similarity(a: str, b: str) -> float:
    """A cheap text-similarity ratio in [0, 1] over a bounded prefix of each body.

    ``quick_ratio`` compares character multisets, so it is order-insensitive and
    fast — good enough to tell "same page" from "clearly different page", which
    is all the differential logic needs.
    """
    return difflib.SequenceMatcher(None, a[:_SAMPLE], b[:_SAMPLE]).quick_ratio()
