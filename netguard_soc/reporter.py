"""Markdown, JSON, and HTML incident report generator for NetGuardSyslogSOC."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime, timezone

from .analyzer import SocAnalysisResult


def render_json_report(result: SocAnalysisResult) -> str:
    return json.dumps(asdict(result), indent=2)


def render_markdown_report(result: SocAnalysisResult, source_name: str) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# NetGuard Mini-SOC Incident Report",
        "",
        f"**Generated:** {timestamp}  ",
        f"**Log Source:** `{source_name}`  ",
        f"**Total Lines Parsed:** {result.total_lines} | **Incidents Detected:** {len(result.incidents)}",
        "",
    ]

    if result.incidents:
        lines.extend(
            [
                "## Detected Security & Availability Incidents",
                "",
                "| ID | Category | Severity | Target / Source | Events | Summary | Recommended Action |",
                "| :--- | :--- | :--- | :--- | ---: | :--- | :--- |",
            ]
        )
        for inc in result.incidents:
            lines.append(
                f"| `{inc.incident_id}` | {inc.category} | **{inc.severity}** | `{inc.source_or_target}` | "
                f"{inc.count} | {inc.summary} | {inc.recommendation} |"
            )
        lines.append("")
    else:
        lines.append("No security or availability incidents detected above configured thresholds.")
        lines.append("")

    return "\n".join(lines)


def render_html_report(result: SocAnalysisResult, source_name: str) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    crit_count = sum(1 for i in result.incidents if i.severity == "CRITICAL")
    high_count = sum(1 for i in result.incidents if i.severity == "HIGH")

    def badge(sev: str) -> str:
        colors = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#d97706", "LOW": "#2563eb"}
        bg = colors.get(sev, "#475569")
        return f'<span style="background:{bg};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:600;">{html.escape(sev)}</span>'

    rows = "\n".join(
        f"<tr><td><code>{html.escape(i.incident_id)}</code></td><td>{html.escape(i.category)}</td>"
        f"<td>{badge(i.severity)}</td><td><code>{html.escape(i.source_or_target)}</code></td>"
        f"<td>{i.count}</td><td>{html.escape(i.summary)}</td><td>{html.escape(i.recommendation)}</td></tr>"
        for i in result.incidents
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NetGuard Mini-SOC Incident Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 32px; background: #f8fafc; color: #0f172a; }}
  .container {{ max-width: 1140px; margin: 0 auto; background: #fff; padding: 28px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.06); }}
  h1 {{ margin-top: 0; font-size: 24px; }}
  .meta {{ color: #475569; font-size: 14px; margin-bottom: 18px; }}
  .kpis {{ display: flex; gap: 16px; margin-bottom: 24px; }}
  .kpi {{ background: #f1f5f9; padding: 14px 18px; border-radius: 8px; flex: 1; }}
  .kpi strong {{ display: block; font-size: 22px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
  <h1>NetGuard Mini-SOC Incident Report</h1>
  <div class="meta">Generated: {html.escape(timestamp)} | Source: <code>{html.escape(source_name)}</code></div>
  <div class="kpis">
    <div class="kpi"><span>Log Lines Parsed</span><strong>{result.total_lines}</strong></div>
    <div class="kpi"><span>Total Incidents</span><strong>{len(result.incidents)}</strong></div>
    <div class="kpi"><span>Critical</span><strong style="color:#dc2626;">{crit_count}</strong></div>
    <div class="kpi"><span>High</span><strong style="color:#ea580c;">{high_count}</strong></div>
  </div>
  <table>
    <thead><tr><th>ID</th><th>Category</th><th>Severity</th><th>Target / Source</th><th>Events</th><th>Summary</th><th>Recommended Action</th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="7">No incidents detected.</td></tr>'}</tbody>
  </table>
</div>
</body>
</html>
"""
