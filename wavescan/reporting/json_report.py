"""JSON report: the complete structured findings for a scan."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from wavescan import __version__
from wavescan.core.evidence import Finding


def build_report(
    findings: list[Finding], *, targets: list[str], scope: tuple[str, ...], modules: list[str]
) -> dict[str, Any]:
    return {
        "tool": "WAVE",
        "version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "targets": targets,
        "scope": list(scope),
        "modules": modules,
        "summary": {
            "total": len(findings),
            "confirmed": sum(not f.needs_manual_review for f in findings),
            "needs_manual_review": sum(f.needs_manual_review for f in findings),
        },
        "findings": [f.to_dict() for f in findings],
    }


def write_json_report(report: dict[str, Any], output_dir: Path) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = output_dir / f"wave-report-{stamp}.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
