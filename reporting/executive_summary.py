"""
Sayanox Framework - Executive Summary Generator
Creates clear, high-level, non-technical executive summaries for leadership and stakeholders,
combining deterministic risk aggregation with optional local LLM refinement.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence

from core.llm_client import ask_ai
from core.prompts import DEFAULT_PROMPT_MANAGER


SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def count_severities(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["INFO"] += 1
    return counts


def assess_overall_posture(findings: Sequence[Dict[str, Any]]) -> str:
    counts = count_severities(findings)
    if counts["CRITICAL"] > 0:
        return "CRITICAL RISK - Immediate Remediation Required"
    if counts["HIGH"] > 0:
        return "HIGH RISK - Priority Remediation Needed"
    if counts["MEDIUM"] > 0:
        return "MODERATE RISK - Planned Hardening Recommended"
    if counts["LOW"] > 0:
        return "LOW RISK - Minor Hygiene Improvements Advised"
    return "HEALTHY / NO CRITICAL FINDINGS DETECTED"


def generate_executive_summary(
    findings: Sequence[Dict[str, Any]],
    target: str = "Authorized Target",
    mission: str = "Security Assessment",
    ask_fn: Optional[Callable[..., str]] = None,
    use_llm: bool = False,
) -> str:
    """
    Generate a clear executive summary for non-technical stakeholders.
    Always computes an accurate deterministic summary from verified findings;
    optionally refines prose via local LLM if `use_llm=True` and online.
    """
    counts = count_severities(findings)
    posture = assess_overall_posture(findings)
    total = len(findings)

    sorted_findings = sorted(findings, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)
    top_risks: List[str] = []
    for item in sorted_findings[:3]:
        title = str(item.get("title", item.get("vuln_type", "Security Finding")))
        sev = str(item.get("severity", "INFO")).upper()
        score = item.get("risk_score", "N/A")
        top_risks.append(f"{title} ({sev}, Score: {score})")

    if not top_risks:
        top_risks_text = "No confirmed vulnerabilities were recorded in this assessment scope."
    else:
        top_risks_text = "; ".join(top_risks)

    summary_lines = [
        f"**Overall Security Posture:** {posture}",
        f"**Scope:** `{target}` — Mission: *{mission}*",
        (
            f"**Findings Overview:** {total} total finding(s) identified "
            f"({counts['CRITICAL']} Critical, {counts['HIGH']} High, {counts['MEDIUM']} Medium, "
            f"{counts['LOW']} Low, {counts['INFO']} Informational)."
        ),
        f"**Top Risks Identified:** {top_risks_text}",
        (
            "**Prioritized Action Plan:** "
            "(1) Immediately patch or isolate any Critical/High exposures and remove default credentials; "
            "(2) Harden web/server configuration, security headers, and WAF/input validation controls; "
            "(3) Conduct an authorized follow-up validation scan to verify remediation."
        ),
    ]
    deterministic_summary = "\n\n".join(summary_lines)

    if use_llm:
        caller = ask_fn if ask_fn is not None else ask_ai
        system_prompt = DEFAULT_PROMPT_MANAGER.get("executive_summary")
        prompt = (
            f"Target: {target}\nMission: {mission}\n"
            f"Verified Summary:\n{deterministic_summary}\n\n"
            "Rewrite this into a concise, clear executive summary for non-technical leadership. "
            "Do not invent new vulnerabilities."
        )
        llm_out = caller(prompt, system_prompt=system_prompt, temp=0.2, max_tokens=400)
        if llm_out and not llm_out.startswith("[ERROR]"):
            return llm_out.strip()

    return deterministic_summary
