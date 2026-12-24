"""
Sayanox Framework - Defensive Blue-Team / Hardening Agent
Synthesizes defensive hardening playbooks (Web headers/CSP/CORS/WAF, TLS, DNS/Email SPF/DMARC,
SSH, and Termux/Linux device hardening) tailored to a target session or finding set.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from core.remediation_advisor import enrich_findings_with_remediation
from core.session import SessionManager
from reporting.finding_tracker import build_remediation_roadmap, deduplicate_findings
from reporting.risk_scorer import score_findings_list


class DefenseHardeningAgent:
    """Blue-team defensive hardening specialist agent (100% passive & safe)."""

    name = "defense"
    description = "Defensive Blue-Team Agent: generates tailored hardening playbooks (Nginx/Apache/Caddy/SSH/DNS/WAF)."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True

    def __init__(self, session_manager: Optional[SessionManager] = None) -> None:
        self.session_manager = session_manager or SessionManager()

    def build_hardening_playbook(
        self,
        session_id: Optional[str] = None,
        findings: Optional[Sequence[Dict[str, Any]]] = None,
        platform: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build a prioritized defensive hardening playbook with platform-specific config snippets."""
        raw_findings: List[Dict[str, Any]] = []
        target = "Authorized Target"
        if findings is not None:
            raw_findings = list(findings)
        elif session_id:
            sess = self.session_manager.load_session(session_id)
            if sess:
                target = str(sess.get("target", session_id))
                raw_findings = list(sess.get("findings", []))

        scored = score_findings_list(deduplicate_findings(raw_findings))
        enriched = enrich_findings_with_remediation(scored, platform=platform)
        roadmap = build_remediation_roadmap(enriched)

        return {
            "agent": self.name,
            "target": target,
            "platform": platform or "auto-detected",
            "hardening_items_count": len(enriched),
            "roadmap": roadmap,
            "configs": [
                {
                    "id": f.get("id"),
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "guidance": f.get("remediation_guidance"),
                }
                for f in enriched
            ],
        }
