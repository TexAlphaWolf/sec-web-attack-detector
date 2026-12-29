"""Render detections as text/JSON/CSV/Markdown or a standalone HTML dashboard."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from collections.abc import Iterable

from webids.model import Detection

_SEV_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#2563eb",
    "info": "#6b7280",
}


def _summary(detections: list[Detection]) -> dict[str, object]:
    sev = Counter(d.severity for d in detections)
    cat = Counter(d.category for d in detections)
    return {
        "detections": len(detections),
        "by_severity": {s: sev.get(s, 0) for s in ("critical", "high", "medium", "low", "info") if sev.get(s)},
        "by_category": dict(cat),
        "attacker_ips": sorted({d.ip for d in detections}),
    }


def render(detections: Iterable[Detection], fmt: str = "text") -> str:
    dets = list(detections)
    if fmt == "json":
        return json.dumps({"summary": _summary(dets), "detections": [d.to_dict() for d in dets]}, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["severity", "category", "signature_id", "ip", "method", "url", "match", "message"])
        for d in dets:
            w.writerow([d.severity, d.category, d.signature_id, d.ip, d.method, d.url, d.match, d.message])
        return buf.getvalue()
    if fmt == "markdown":
        if not dets:
            return "# Web attack scan\n\nNo attacks detected. \u2705\n"
        lines = [
            "# Web attack scan",
            "",
            "| Severity | Category | IP | URL | Match |",
            "| --- | --- | --- | --- | --- |",
        ]
        for d in dets:
            lines.append(f"| {d.severity} | {d.category} | {d.ip} | `{d.url}` | `{d.match}` |")
        return "\n".join(lines) + "\n"

    # text
    if not dets:
        return "0 detections\n"
    out = [f"{len(dets)} detections"]
    for d in dets:
        out.append(f"{d.severity.upper():8} {d.category:14} {d.ip:15} {d.method} {d.url}  [{d.signature_id}]")
    return "\n".join(out) + "\n"


def dashboard_html(detections: Iterable[Detection], title: str = "Web attack scan") -> str:
    dets = list(detections)
    summ = _summary(dets)
    by_sev: dict[str, int] = summ["by_severity"]  # type: ignore[assignment]
    cards = f'<div class="kpi"><div class="n">{summ["detections"]}</div><div class="l">detections</div></div>'
    cards += (
        f'<div class="kpi"><div class="n">{len(summ["attacker_ips"])}</div>'  # type: ignore[arg-type]
        f'<div class="l">source IPs</div></div>'
    )
    for sev, n in by_sev.items():
        cards += (
            f'<div class="kpi"><div class="n" style="color:{_SEV_COLOR[sev]}">{n}</div><div class="l">{sev}</div></div>'
        )
    rows = ""
    for d in dets:
        rows += (
            f"<tr><td><span class='sev' style='background:{_SEV_COLOR.get(d.severity, '#888')}'>"
            f"{html.escape(d.severity)}</span></td><td>{html.escape(d.category)}</td>"
            f"<td>{html.escape(d.ip)}</td><td>{html.escape(d.method)}</td>"
            f"<td><code>{html.escape(d.url)}</code></td><td><code>{html.escape(d.match)}</code></td></tr>"
        )
    if not rows:
        rows = "<tr><td colspan='6'>No attacks detected.</td></tr>"
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>"
        ":root{--bg:#fff;--fg:#111;--mut:#666;--line:#e5e7eb;--card:#f8fafc}"
        "@media(prefers-color-scheme:dark){:root{--bg:#0b0e14;--fg:#e6e6e6;--mut:#9aa4b2;--line:#222a37;--card:#121722}}"
        "body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;padding:24px}"
        "h1{font-size:20px;margin:0 0 16px}.kpis{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}"
        ".kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 18px;min-width:84px}"
        ".kpi .n{font-size:24px;font-weight:700}.kpi .l{color:var(--mut);font-size:12px}"
        "table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}"
        "th{color:var(--mut);font-weight:600}code{font-size:12px;word-break:break-all}"
        ".sev{color:#fff;border-radius:6px;padding:1px 8px;font-size:12px;font-weight:600}"
        "</style></head><body>"
        f"<h1>{html.escape(title)}</h1>"
        f'<div class="kpis">{cards}</div>'
        "<table><thead><tr><th>Severity</th><th>Category</th><th>IP</th><th>Method</th>"
        "<th>URL</th><th>Match</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
