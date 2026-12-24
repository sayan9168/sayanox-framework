"""
Sayanox Framework - Lightweight Phone-Friendly Terminal Dashboard
Pure Python ANSI/Unicode dashboard with zero heavy TUI dependencies (no curses/rich required).
Renders cleanly on Termux, Kali NetHunter, and Linux terminals, and supports plain-text mode
when colors are disabled (`NO_COLOR=1` or non-TTY).
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOG
from core.audit_integrity import verify_audit_log
from core.memory import get_stored_findings
from core.power_manager import PowerGovernor
from core.session import SessionManager
from reporting.posture_score import compute_posture_score
from reporting.risk_scorer import score_findings_list


def _bar(value: int, width: int = 16) -> str:
    filled = max(0, min(width, int(round((value / 100.0) * width))))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + f"] {value:3d}/100"


def render_terminal_dashboard(
    target: str = "Stored Assessment Findings",
    findings: Optional[Sequence[Dict[str, Any]]] = None,
    session_manager: Optional[SessionManager] = None,
    audit_log_path: str = DEFAULT_AUDIT_LOG,
    width: int = 64,
) -> str:
    """Render a compact, clean, mobile-friendly terminal dashboard."""
    raw_findings = list(findings) if findings is not None else get_stored_findings()
    scored = score_findings_list(raw_findings)
    card = compute_posture_score(scored, target=target)
    sessions = (session_manager or SessionManager()).list_sessions()
    audit_rep = verify_audit_log(audit_log_path)
    power = PowerGovernor().status_summary()

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in scored:
        s = str(f.get("severity", "INFO")).upper()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    batt = power["live_metrics"]["battery_percent"]
    batt_str = f"{batt}%" if batt is not None else "AC/N/A"
    w = max(56, min(width, 84))
    sep = "+" + ("-" * (w - 2)) + "+"
    lines: List[str] = [
        sep,
        " SAYANOX v4  |  Phone-First Security Dashboard".ljust(w)[:w],
        sep,
        f" Target          : {target}".ljust(w)[:w],
        f" Security Posture: {_bar(card.overall_score)}  Grade: {card.grade}".ljust(w)[:w],
        f" Findings Total  : {len(scored)}  (CRIT:{sev_counts['CRITICAL']} HIGH:{sev_counts['HIGH']} MED:{sev_counts['MEDIUM']} LOW:{sev_counts['LOW']})".ljust(w)[:w],
        sep,
        " POWER & PHONE HEALTH".ljust(w)[:w],
        f" Profile         : {power['configured_profile']} (eff: {power['effective_profile']}, thr={power['limits']['max_threads']})".ljust(w)[:w],
        f" Live Metrics    : CPU {power['live_metrics']['cpu_percent']}% | RAM {power['live_metrics']['ram_percent']}% | Batt: {batt_str}".ljust(w)[:w],
        sep,
        " SESSIONS & AUDIT INTEGRITY".ljust(w)[:w],
        f" Saved Sessions  : {len(sessions)}".ljust(w)[:w],
        f" Audit Chain     : {'VALID' if audit_rep.valid else 'TAMPERED'} ({audit_rep.hashed_entries}/{audit_rep.total_entries} hashed entries)".ljust(w)[:w],
        sep,
    ]
    if scored:
        lines.append(" TOP PRIORITIES".ljust(w)[:w])
        for idx, f in enumerate(scored[:3], 1):
            row = f"  {idx}. [{f.get('severity', 'INFO')}] {str(f.get('title', 'Finding'))[:42]}"
            lines.append(row.ljust(w)[:w])
        lines.append(sep)
    return "\n".join(lines)
