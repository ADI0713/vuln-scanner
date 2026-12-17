"""Export ScanReport objects to JSON or standalone HTML reports."""

import html
import json
import re
from pathlib import Path
from typing import Tuple

from .models import ScanReport


SEVERITY_COLORS = {
    "High": ("#dc2626", "#fee2e2"),
    "Medium": ("#d97706", "#fef3c7"),
    "Low": ("#2563eb", "#dbeafe"),
    "Info": ("#475569", "#f1f5f9"),
}


def _safe_filename(hostname: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", hostname)


def render_html_report(report: ScanReport) -> str:
    """Build a self-contained HTML report string with escaped output."""
    counts = report.severity_counts()
    rows = []
    for f in report.findings:
        fg, bg = SEVERITY_COLORS.get(f.severity, ("#334155", "#f8fafc"))
        rows.append(
            f"""
            <div class="card">
              <div class="card-head">
                <span class="badge" style="color:{fg};background:{bg};border:1px solid {fg}33;">{html.escape(f.severity)}</span>
                <span class="cat">{html.escape(f.category)}</span>
                <h3>{html.escape(f.title)}</h3>
              </div>
              <p><strong>What was found:</strong> {html.escape(f.description)}</p>
              <p><strong>Why it matters:</strong> {html.escape(f.why_it_matters)}</p>
              <p><strong>How to fix:</strong> {html.escape(f.remediation)}</p>
              {f'<p class="ev"><strong>Evidence:</strong> <code>{html.escape(f.evidence)}</code></p>' if f.evidence else ''}
            </div>
            """
        )

    findings_html = "\n".join(rows) if rows else "<p>No findings recorded.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VulnCheck Report - {html.escape(report.hostname)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 960px; margin: 0 auto; }}
    .header {{ background: #1e293b; padding: 24px; border-radius: 12px; display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }}
    .score-box {{ text-align: center; background: #0f172a; padding: 14px 24px; border-radius: 10px; border: 1px solid #334155; }}
    .score {{ font-size: 32px; font-weight: 800; color: #38bdf8; }}
    .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0; }}
    .stat {{ background: #1e293b; padding: 14px; border-radius: 10px; text-align: center; }}
    .stat strong {{ display: block; font-size: 24px; }}
    .card {{ background: #1e293b; padding: 18px; border-radius: 10px; margin-bottom: 12px; border-left: 4px solid #38bdf8; }}
    .card-head {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }}
    .card-head h3 {{ margin: 0; font-size: 17px; color: #f8fafc; }}
    .badge {{ font-size: 12px; font-weight: 700; padding: 3px 10px; border-radius: 999px; }}
    .cat {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
    .ev code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
    p {{ margin: 6px 0; line-height: 1.5; color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1 style="margin:0 0 6px 0;">VulnCheck Security Report</h1>
        <div>Target: <strong>{html.escape(report.normalized_url)}</strong> ({html.escape(report.ip_address or 'Unresolved')})</div>
        <div style="color:#94a3b8;font-size:14px;">Scanned at {html.escape(report.scanned_at)} • Duration: {report.duration_seconds}s</div>
      </div>
      <div class="score-box">
        <div class="score">{report.score}/100 ({html.escape(report.grade)})</div>
        <div style="font-size:12px;color:#94a3b8;">Security Score</div>
      </div>
    </div>
    <div class="stats">
      <div class="stat"><strong style="color:#f87171;">{counts['High']}</strong>High</div>
      <div class="stat"><strong style="color:#fbbf24;">{counts['Medium']}</strong>Medium</div>
      <div class="stat"><strong style="color:#60a5fa;">{counts['Low']}</strong>Low</div>
      <div class="stat"><strong style="color:#94a3b8;">{counts['Info']}</strong>Info</div>
    </div>
    {findings_html}
  </div>
</body>
</html>"""


def save_reports(report: ScanReport, output_dir: Path) -> Tuple[Path, Path]:
    """Save both JSON and HTML reports to output_dir and return their paths."""
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = report.scanned_at.replace(":", "-").replace(" ", "_")
    base = f"report_{_safe_filename(report.hostname)}_{stamp}"

    json_path = output_dir / f"{base}.json"
    html_path = output_dir / f"{base}.html"

    json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return html_path, json_path
