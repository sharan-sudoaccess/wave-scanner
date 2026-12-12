"""Self-contained HTML report.

Design notes
------------
* **One file, no external resources.** All CSS is inline; the report loads
  nothing from the network, so it is safe to open from disk and to attach to a
  ticket.
* **Everything dynamic is escaped.** Findings carry attacker-style payloads
  (e.g. an XSS probe containing ``<script>``). Every value is passed through
  :func:`html.escape`, so the report can never execute a captured payload. This
  is rendered from the same report dict as the JSON output, so the two agree.
* **Severity-sorted**, mirroring the order findings already arrive in, with a
  summary band of per-severity counts.
"""

from __future__ import annotations

import html
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_SEVERITY_COLOR = {
    "critical": "#b00020",
    "high": "#d93025",
    "medium": "#e8710a",
    "low": "#1a73e8",
    "info": "#5f6368",
}

_CSS = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       color: #1a1a1a; background: #f5f6f8; }
.wrap { max-width: 960px; margin: 0 auto; padding: 32px 20px 64px; }
h1 { font-size: 26px; margin: 0 0 4px; }
.sub { color: #5f6368; margin: 0 0 24px; font-size: 13px; }
.meta { background: #fff; border: 1px solid #e3e5e8; border-radius: 10px; padding: 16px 20px; margin-bottom: 24px; }
.meta dl { display: grid; grid-template-columns: 140px 1fr; gap: 6px 16px; margin: 0; font-size: 13px; }
.meta dt { color: #5f6368; } .meta dd { margin: 0; word-break: break-word; }
.counts { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 28px; }
.count { flex: 1 1 110px; background: #fff; border: 1px solid #e3e5e8; border-left-width: 5px;
         border-radius: 8px; padding: 10px 14px; }
.count .n { font-size: 24px; font-weight: 700; }
.count .l { font-size: 12px; color: #5f6368; text-transform: uppercase; letter-spacing: .04em; }
.finding { background: #fff; border: 1px solid #e3e5e8; border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; }
.finding h3 { margin: 0 0 10px; font-size: 17px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.badge { display: inline-block; color: #fff; font-size: 11px; font-weight: 700; text-transform: uppercase;
         letter-spacing: .05em; padding: 3px 8px; border-radius: 4px; }
.review { background: #fff4e5; color: #8a5300; border: 1px solid #f0c67e;
          font-size: 11px; padding: 2px 7px; border-radius: 4px; }
.kv { display: grid; grid-template-columns: 120px 1fr; gap: 4px 14px; font-size: 13px; margin: 10px 0; }
.kv dt { color: #5f6368; } .kv dd { margin: 0; word-break: break-word; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
pre { background: #0f111a; color: #e6e6e6; padding: 10px 12px; border-radius: 6px;
      overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
.evidence { background: #f1f3f4; border-radius: 6px; padding: 10px 12px; font-size: 13px; }
ol.repro { margin: 8px 0 0; padding-left: 20px; } ol.repro li { margin-bottom: 4px; }
.none { background: #fff; border: 1px dashed #c7cacd; border-radius: 10px;
        padding: 32px; text-align: center; color: #5f6368; }
@media (prefers-color-scheme: dark) {
  body { color: #e6e6e6; background: #15171c; }
  .meta, .count, .finding { background: #1e2127; border-color: #2c2f36; }
  .evidence, .kv dd { color: #e6e6e6; } .evidence { background: #2a2d34; }
}
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _meta_row(label: str, value: str) -> str:
    return f"<dt>{_esc(label)}</dt><dd>{value}</dd>"


def _count_card(label: str, n: int, color: str) -> str:
    return (f'<div class="count" style="border-left-color:{color}">'
            f'<div class="n" style="color:{color}">{n}</div><div class="l">{_esc(label)}</div></div>')


def _finding_card(f: dict[str, Any]) -> str:
    color = _SEVERITY_COLOR.get(f["severity"], "#5f6368")
    review = '<span class="review">needs manual review</span>' if f["status"] != "confirmed" else ""
    rows = [
        ("Module", _esc(f["module"])),
        ("Method / URL", f'{_esc(f["method"])} <code>{_esc(f["url"])}</code>'),
    ]
    if f.get("parameter"):
        rows.append(("Parameter", f'<code>{_esc(f["parameter"])}</code>'))
    if f.get("payload"):
        rows.append(("Payload", f'<code>{_esc(f["payload"])}</code>'))
    rows.append(("Confidence", f'{f["confidence"]:.2f}'))
    kv = "".join(f"<dt>{_esc(k)}</dt><dd>{v}</dd>" for k, v in rows)
    steps = "".join(f"<li>{_esc(s)}</li>" for s in f["reproduction_steps"])
    return f"""<section class="finding" id="{_esc(f["id"])}">
<h3><span class="badge" style="background:{color}">{_esc(f["severity"])}</span>
{_esc(f["vuln_class"])} {review}</h3>
<dl class="kv">{kv}</dl>
<div class="evidence"><strong>Evidence.</strong> {_esc(f["evidence"])}</div>
<p style="margin:12px 0 4px;color:#5f6368;font-size:13px;"><strong>Reproduction</strong></p>
<ol class="repro">{steps}</ol>
</section>"""


def build_html(report: dict[str, Any]) -> str:
    """Render ``report`` (as produced by :func:`json_report.build_report`) to HTML."""
    # Guarantee severity order regardless of input (stable: keeps the caller's
    # within-severity order, normally highest confidence first).
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings = sorted(report["findings"], key=lambda f: rank.get(f["severity"], len(SEVERITY_ORDER)))
    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    summary = report["summary"]

    meta = "".join([
        _meta_row("Generated", _esc(report["generated_at"])),
        _meta_row("Targets", "<br>".join(_esc(t) for t in report["targets"])),
        _meta_row("Scope", ", ".join(_esc(s) for s in report["scope"])),
        _meta_row("Modules", ", ".join(_esc(m) for m in report["modules"])),
        _meta_row("Tool", f'{_esc(report["tool"])} {_esc(report["version"])}'),
    ])
    counts = "".join(
        _count_card(s, by_sev[s], _SEVERITY_COLOR[s]) for s in SEVERITY_ORDER if by_sev[s]
    ) or _count_card("findings", 0, "#5f6368")

    if findings:
        body = "".join(_finding_card(f) for f in findings)
    else:
        body = ('<div class="none">No findings. Every probe that reached a target was either safely '
                'handled or produced no evidence of a vulnerability.</div>')

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WAVE scan report</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<h1>WAVE scan report</h1>
<p class="sub">{summary["total"]} finding(s): {summary["confirmed"]} confirmed,
{summary["needs_manual_review"]} need manual review. Authorized security testing only.</p>
<div class="meta"><dl>{meta}</dl></div>
<div class="counts">{counts}</div>
{body}
</div></body></html>
"""


def write_html_report(report: dict[str, Any], output_dir: Path) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = output_dir / f"wave-report-{stamp}.html"
    path.write_text(build_html(report), encoding="utf-8")
    return path
