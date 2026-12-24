"""
Sayanox Framework - Standalone Offline HTML Security Report Exporter
Generates a sleek, self-contained, print-friendly HTML5 security report with zero external
CDN dependencies (works 100% offline in Termux, Kali NetHunter, and standard Linux).
"""

from __future__ import annotations

import html
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from reporting.executive_summary import SEVERITY_ORDER, assess_overall_posture, count_severities, generate_executive_summary
from reporting.finding_tracker import build_remediation_roadmap, deduplicate_findings
from reporting.risk_scorer import score_findings_list


SEV_COLORS = {
    "CRITICAL": ("#b91c1c", "#fee2e2"),
    "HIGH": ("#c2410c", "#ffedd5"),
    "MEDIUM": ("#a16207", "#fef9c3"),
    "LOW": ("#1d4ed8", "#dbeafe"),
    "INFO": ("#334155", "#f1f5f9"),
}


def render_html_report(
    findings: Sequence[Dict[str, Any]],
    title: str = "Sayanox Security Assessment Report",
    target: str = "Authorized Target",
    mission: str = "Authorized Security Assessment",
    executive_summary: Optional[str] = None,
) -> str:
    """Render a complete, self-contained HTML5 security assessment report."""
    generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    scored = score_findings_list(deduplicate_findings(findings))
    counts = count_severities(scored)
    posture = assess_overall_posture(scored)
    summary_text = executive_summary or generate_executive_summary(scored, target=target, mission=mission)
    roadmap = build_remediation_roadmap(scored)

    esc = lambda s: html.escape(str(s if s is not None else ""))

    sev_cards = []
    for sev in SEVERITY_ORDER:
        fg, bg = SEV_COLORS.get(sev, ("#334155", "#f1f5f9"))
        sev_cards.append(
            f'<div class="card" style="border-top:4px solid {fg};background:{bg};">'
            f'<div class="card-label" style="color:{fg};">{sev}</div>'
            f'<div class="card-num" style="color:{fg};">{counts[sev]}</div></div>'
        )

    roadmap_rows = []
    for item in roadmap:
        fg, bg = SEV_COLORS.get(item["severity"], ("#334155", "#f1f5f9"))
        roadmap_rows.append(
            f"<tr><td><strong>{esc(item['priority'])}</strong></td>"
            f"<td><span class='badge' style='color:{fg};background:{bg};'>{esc(item['severity'])}</span></td>"
            f"<td>{esc(item['title'])}</td>"
            f"<td>{esc(item['risk_score'])}</td>"
            f"<td>{esc(item['effort'])}</td>"
            f"<td>{esc(item['remediation'])}</td></tr>"
        )
    if not roadmap_rows:
        roadmap_rows.append("<tr><td colspan='6' class='muted'>No findings recorded.</td></tr>")

    detail_blocks = []
    for idx, f in enumerate(scored, 1):
        sev = str(f.get("severity", "INFO")).upper()
        fg, bg = SEV_COLORS.get(sev, ("#334155", "#f1f5f9"))
        guide = f.get("remediation_guidance") if isinstance(f.get("remediation_guidance"), dict) else None
        snippet_html = ""
        if guide and guide.get("config_snippet"):
            snippet_html = (
                f"<p><strong>Hardening Snippet ({esc(guide.get('platform'))}):</strong></p>"
                f"<pre>{esc(guide.get('config_snippet'))}</pre>"
                f"<p><strong>Verify:</strong> <code>{esc(guide.get('verification_step'))}</code></p>"
            )
        detail_blocks.append(
            f"<section class='finding'>"
            f"<h3>{esc(f.get('id', f'SX-{idx:03d}'))}: {esc(f.get('title', f.get('vuln_type', 'Finding')))} "
            f"<span class='badge' style='color:{fg};background:{bg};'>{esc(sev)} | {esc(f.get('risk_score', 'N/A'))}</span></h3>"
            f"<p><strong>Target:</strong> <code>{esc(f.get('target', target))}</code> &nbsp;|&nbsp; "
            f"<strong>Vector:</strong> <code>{esc(f.get('cvss_vector', 'N/A'))}</code></p>"
            f"<p><strong>Description:</strong> {esc(f.get('description', ''))}</p>"
            f"<p><strong>Evidence:</strong></p><pre>{esc(f.get('evidence', 'No evidence captured.'))}</pre>"
            f"<p><strong>Remediation:</strong> {esc(f.get('remediation', ''))}</p>"
            f"{snippet_html}"
            f"</section>"
        )
    if not detail_blocks:
        detail_blocks.append("<p class='muted'>No security findings were identified within the authorized assessment scope.</p>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; line-height: 1.5; }}
  .container {{ max-width: 1040px; margin: 0 auto; background: #fff; padding: 28px 32px; border-radius: 10px; box-shadow: 0 2px 12px rgba(15,23,42,.08); }}
  header {{ border-bottom: 2px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 22px; }}
  h1 {{ margin: 0 0 8px 0; font-size: 1.7rem; }}
  h2 {{ margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-size: 1.25rem; }}
  h3 {{ margin: 0 0 8px 0; font-size: 1.05rem; }}
  .meta {{ color: #475569; font-size: .92rem; }}
  .posture {{ display: inline-block; margin-top: 8px; padding: 6px 12px; border-radius: 6px; background: #0f172a; color: #fff; font-weight: 600; font-size: .92rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 16px 0 24px; }}
  .card {{ padding: 14px; border-radius: 8px; text-align: center; }}
  .card-label {{ font-size: .8rem; font-weight: 700; letter-spacing: .05em; }}
  .card-num {{ font-size: 1.8rem; font-weight: 800; }}
  table {{ width: 100%; border-collapse: collapse; margin: 14px 0; font-size: .9rem; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: .78rem; }}
  .finding {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; margin-bottom: 14px; background: #fcfdff; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: .84rem; white-space: pre-wrap; word-break: break-word; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: .88em; }}
  .summary-box {{ background: #f8fafc; border-left: 4px solid #2563eb; padding: 12px 16px; border-radius: 4px; white-space: pre-line; }}
  .muted {{ color: #64748b; }}
  footer {{ margin-top: 30px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: .82rem; color: #64748b; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{esc(title)}</h1>
    <div class="meta">
      <strong>Target:</strong> <code>{esc(target)}</code> &nbsp;|&nbsp;
      <strong>Mission:</strong> {esc(mission)} &nbsp;|&nbsp;
      <strong>Generated (UTC):</strong> <code>{esc(generated_at)}</code>
    </div>
    <div class="posture">Overall Posture: {esc(posture)}</div>
  </header>

  <h2>1. Executive Summary</h2>
  <div class="summary-box">{esc(summary_text)}</div>

  <h2>2. Severity Breakdown ({len(scored)} Total Findings)</h2>
  <div class="grid">{"".join(sev_cards)}</div>

  <h2>3. Prioritized Remediation Roadmap</h2>
  <table>
    <thead><tr><th>Priority</th><th>Severity</th><th>Finding</th><th>Score</th><th>Effort</th><th>Action</th></tr></thead>
    <tbody>{"".join(roadmap_rows)}</tbody>
  </table>

  <h2>4. Detailed Findings &amp; Evidence</h2>
  {"".join(detail_blocks)}

  <footer>
    Generated by Sayanox Framework v2 (Safety-First Local LLM Cybersecurity Platform — Authorized Testing Only).
  </footer>
</div>
</body>
</html>
"""


def export_html_report(
    findings: Sequence[Dict[str, Any]],
    output_path: str,
    title: str = "Sayanox Security Assessment Report",
    target: str = "Authorized Target",
    mission: str = "Authorized Security Assessment",
    executive_summary: Optional[str] = None,
) -> str:
    """Render and save a standalone HTML security report to disk."""
    html_doc = render_html_report(
        findings=findings,
        title=title,
        target=target,
        mission=mission,
        executive_summary=executive_summary,
    )
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return output_path
