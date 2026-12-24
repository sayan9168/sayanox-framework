"""
Sayanox Framework - Report Agent
Text-only analysis & structured report generation. No command execution.
Supports executive summaries, risk-scored Markdown reports, and JSON export.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.llm_client import ask_ai
from core.prompts import DEFAULT_PROMPT_MANAGER, PromptManager


def _load_prompt(prompt_manager: Optional[PromptManager] = None) -> str:
    pm = prompt_manager or DEFAULT_PROMPT_MANAGER
    return pm.get(
        "report_agent",
        default=(
            "You are SAYANOX REPORT AGENT. Analyze the provided mission history (JSON). "
            "Produce a professional report with Severity, Evidence, and Remediation steps."
        ),
    )


def generate_report(
    history: List[Dict[str, Any]],
    mission: str = "",
    ask_fn: Optional[Callable[..., str]] = None,
    prompt_manager: Optional[PromptManager] = None,
) -> str:
    """
    Analyze JSON mission history and return a professional 3-bullet-point executive summary.
    Falls back gracefully to a deterministic structured summary if the local LLM is unavailable.
    """
    system_prompt = _load_prompt(prompt_manager=prompt_manager)
    history_json = json.dumps(history, indent=2, ensure_ascii=False)

    user_prompt = (
        f"Mission: {mission}\n\n"
        f"History:\n{history_json}\n\n"
        "Write exactly 3 professional bullet points summarizing findings, "
        "risk level, and recommended next steps."
    )

    caller = ask_fn if ask_fn is not None else ask_ai
    report = caller(user_prompt, system_prompt=system_prompt, temp=0.3)
    if not report or report.startswith("[ERROR]"):
        return _deterministic_history_summary(history, mission)
    return report.strip()


def _deterministic_history_summary(history: List[Dict[str, Any]], mission: str) -> str:
    """Offline-safe 3-bullet-point executive summary built strictly from recorded history."""
    total = len(history)
    approved = sum(1 for h in history if h.get("approved"))
    rejected = total - approved
    outputs = [str(h.get("output", "")).strip()[:120] for h in history if h.get("output")]
    finding_note = outputs[0] if outputs else "No scan output recorded yet."
    return "\n".join([
        f"- **Mission Scope**: '{mission or 'Security Assessment'}' executed {approved} approved action(s) ({rejected} rejected/blocked).",
        f"- **Key Observation**: {finding_note}",
        "- **Recommended Next Steps**: Review audit logs, remediate any verified findings, and schedule authorized re-testing.",
    ])


def generate_full_markdown_report(
    findings: Sequence[Dict[str, Any]],
    mission: str = "Security Assessment",
    target: str = "",
    output_path: Optional[str] = None,
    evidence_dir: Optional[str] = None,
) -> str:
    """
    Generate a full professional Markdown security report with Executive Summary,
    Severity, Risk Scores, Evidence, and Remediation steps.
    """
    from core.llm_client import ask_ai as default_ask
    from reporting.executive_summary import generate_executive_summary
    from reporting.markdown_report import render_markdown_report
    from reporting.risk_scorer import score_finding

    normalized_findings: List[Dict[str, Any]] = []
    for item in findings:
        scored = dict(item)
        if "risk_score" not in scored or "severity" not in scored:
            risk = score_finding(scored)
            scored.setdefault("severity", risk["severity"])
            scored.setdefault("risk_score", risk["score"])
            scored.setdefault("cvss_vector", risk["vector"])
        normalized_findings.append(scored)

    exec_summary = generate_executive_summary(
        normalized_findings,
        target=target,
        mission=mission,
        ask_fn=default_ask,
    )
    md = render_markdown_report(
        findings=normalized_findings,
        title=f"Sayanox Security Assessment Report - {target or mission}",
        target=target,
        mission=mission,
        executive_summary=exec_summary,
        evidence_dir=evidence_dir,
    )
    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md)
    return md
