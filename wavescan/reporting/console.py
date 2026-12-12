"""Coloured console summary and findings table.

Dependency-free ANSI colouring. Colour is auto-disabled when the stream is not a
TTY or when ``NO_COLOR`` is set (https://no-color.org/), and can be forced off.
"""

from __future__ import annotations

import os
import sys
from typing import Any, TextIO

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_SEVERITY_ANSI = {
    "critical": "\033[97;41m",  # white on red
    "high": "\033[91m",
    "medium": "\033[33m",
    "low": "\033[94m",
    "info": "\033[90m",
}
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

_COLS = (("SEVERITY", 9), ("CONF", 5), ("MODULE", 9), ("VULN CLASS", 22), ("STATUS", 8), ("URL", 44))


def should_color(stream: TextIO, force_off: bool = False) -> bool:
    if force_off or os.environ.get("NO_COLOR") is not None:
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


class _Painter:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if self.enabled and code else text

    def sev(self, severity: str, text: str | None = None) -> str:
        return self.paint(text if text is not None else severity, _SEVERITY_ANSI.get(severity, ""))


def _truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def render(report: dict[str, Any], *, color: bool) -> str:
    p = _Painter(color)
    findings = report["findings"]
    summary = report["summary"]
    lines: list[str] = []

    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in _SEVERITY_ORDER}
    header = p.paint("WAVE scan summary", _BOLD)
    counts = "  ".join(p.sev(s, f"{s}: {by_sev[s]}") for s in _SEVERITY_ORDER if by_sev[s]) or "no findings"
    lines.append(header)
    lines.append(
        f"{summary['total']} finding(s): {summary['confirmed']} confirmed, "
        f"{summary['needs_manual_review']} need manual review"
    )
    lines.append(counts)

    if findings:
        lines.append("")
        lines.append(p.paint("".join(f"{name:<{w}} " for name, w in _COLS), _DIM))
        for f in findings:
            url = _truncate(f["url"], _COLS[5][1])
            cls = _truncate(f["vuln_class"], _COLS[3][1])
            status = "CONF" if f["status"] == "confirmed" else "review"
            cells = [
                p.sev(f["severity"], f"{f['severity']:<9}"),
                f"{f['confidence']:<5.2f}",
                f"{_truncate(f['module'], 9):<9}",
                f"{cls:<22}",
                f"{status:<8}",
                url,
            ]
            lines.append(" ".join(cells))
    return "\n".join(lines) + "\n"


def print_report(report: dict[str, Any], *, stream: TextIO | None = None, force_no_color: bool = False) -> None:
    stream = stream or sys.stdout
    stream.write(render(report, color=should_color(stream, force_no_color)))
