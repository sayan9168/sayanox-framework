"""
Sayanox Framework - Before vs After Executive Delta Report
Compares two saved assessment sessions (or baseline vs current findings) and produces
a clear non-technical executive delta report highlighting fixed vulnerabilities,
new exposures, remaining risks, and Security Posture Score improvement.
"""

from __future__ import annotations

from typing import Any, Dict, Sequence

from reporting.finding_tracker import deduplicate_findings, diff_findings
from reporting.posture_score import compute_posture_score
from reporting.risk_scorer import score_findings_list


def generate_executive_delta_report(
    baseline_findings: Sequence[Dict[str, Any]],
    current_findings: Sequence[Dict[str, Any]],
    target: str = "Authorized Target",
    baseline_label: str = "Previous Assessment",
    current_label: str = "Current Assessment",
) -> Dict[str, Any]:
    """Build a structured Before vs After executive delta report (Markdown + structured metrics)."""
    base_scored = score_findings_list(deduplicate_findings(baseline_findings))
    cur_scored = score_findings_list(deduplicate_findings(current_findings))

    base_card = compute_posture_score(base_scored, target=target)
    cur_card = compute_posture_score(cur_scored, target=target)
    diff = diff_findings(base_scored, cur_scored)

    score_delta = cur_card.overall_score - base_card.overall_score
    trend = "IMPROVED" if score_delta > 0 else "REGRESSED" if score_delta < 0 else "UNCHANGED"

    lines = [
        f"# Executive Security Delta Report — {target}",
        "",
        f"- **Baseline:** {baseline_label} ({base_card.overall_score}/100, Grade {base_card.grade})",
        f"- **Current:** {current_label} ({cur_card.overall_score}/100, Grade {cur_card.grade})",
        f"- **Posture Change:** **{score_delta:+d} points ({trend})**",
        "",
        "## Remediation Summary",
        f"- **Remediated Findings:** {len(diff.remediated_findings)}",
        f"- **New Findings:** {len(diff.new_findings)}",
        f"- **Remaining Unchanged Findings:** {len(diff.unchanged_findings)}",
        f"- **Total Risk Score Delta:** {diff.risk_delta:+.1f}",
        "",
    ]
    if diff.remediated_findings:
        lines.append("### Resolved Issues")
        for f in diff.remediated_findings:
            lines.append(f"- [FIXED] **{f.get('title')}** (`{f.get('severity')}`)")
        lines.append("")
    if diff.new_findings:
        lines.append("### Newly Identified Issues")
        for f in diff.new_findings:
            lines.append(f"- [NEW] **{f.get('title')}** (`{f.get('severity')}`, Score: {f.get('risk_score')})")
        lines.append("")

    return {
        "target": target,
        "baseline_score": base_card.overall_score,
        "baseline_grade": base_card.grade,
        "current_score": cur_card.overall_score,
        "current_grade": cur_card.grade,
        "score_delta": score_delta,
        "trend": trend,
        "remediated_count": len(diff.remediated_findings),
        "new_count": len(diff.new_findings),
        "unchanged_count": len(diff.unchanged_findings),
        "markdown": "\n".join(lines),
    }
