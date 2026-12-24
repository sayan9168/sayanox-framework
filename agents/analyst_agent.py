"""
Sayanox Framework - Security Analyst & Conversational Chat Agent
Analyzes stored assessment sessions and findings, explains risks in clear language
(supports English/Bengali queries), correlates top business priorities, and answers
follow-up questions about saved session data.

STRICT RULES: Text/analysis only. Never executes shell commands or network scans directly.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional

from core.knowledge_base import LocalKnowledgeBase
from core.llm_client import ask_ai
from core.memory import get_stored_findings
from core.session import SessionManager
from reporting.posture_score import compute_posture_score
from reporting.risk_scorer import score_findings_list


class SecurityAnalystAgent:
    """Conversational analyst & risk correlation specialist agent (zero network scanning)."""

    name = "analyst"
    description = "Security Analyst & Chat Agent: explains saved session findings, correlates risks, and answers remediation questions."
    cpu_cost = "low"
    ram_mb_estimate = 10.0
    phone_safe = True

    def __init__(
        self,
        session_manager: Optional[SessionManager] = None,
        ask_fn: Optional[Callable[..., str]] = None,
        kb: Optional[LocalKnowledgeBase] = None,
    ) -> None:
        self.session_manager = session_manager or SessionManager()
        self.ask_fn = ask_fn or ask_ai
        self.kb = kb or LocalKnowledgeBase(max_docs=25)

    def _load_session_findings(self, session_id: Optional[str] = None) -> tuple[str, List[Dict[str, Any]]]:
        if session_id:
            sess = self.session_manager.load_session(session_id)
            if sess:
                return str(sess.get("target", session_id)), score_findings_list(sess.get("findings", []))
        return "Stored Assessment Findings", score_findings_list(get_stored_findings())

    def analyze_session(self, session_id: Optional[str] = None) -> Dict[str, Any]:
        """Produce a concise, phone-safe analytical brief of a session's security posture."""
        target, findings = self._load_session_findings(session_id)
        card = compute_posture_score(findings, target=target)
        crit_high = [f for f in findings if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")]
        return {
            "agent": self.name,
            "session_id": session_id,
            "target": target,
            "posture_score": card.overall_score,
            "grade": card.grade,
            "total_findings": len(findings),
            "critical_or_high_count": len(crit_high),
            "top_priorities": [
                {
                    "id": f.get("id"),
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "risk_score": f.get("risk_score"),
                    "remediation": f.get("remediation", ""),
                }
                for f in findings[:5]
            ],
        }

    def chat(
        self,
        question: str,
        session_id: Optional[str] = None,
        max_tokens: int = 256,
    ) -> Dict[str, Any]:
        """
        Answer a natural-language question about saved session findings using local LLM
        augmented with lightweight local KB context, falling back to deterministic offline Q&A.
        """
        target, findings = self._load_session_findings(session_id)
        card = compute_posture_score(findings, target=target)
        kb_ctx = self.kb.build_context_snippet(question, top_k=2, max_chars=400)

        compact_findings = [
            {
                "id": f.get("id"),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "score": f.get("risk_score"),
                "remediation": str(f.get("remediation", ""))[:200],
            }
            for f in findings[:8]
        ]

        system_prompt = (
            "You are SAYANOX SECURITY ANALYST AGENT. Answer clearly and concisely based ONLY on the "
            "provided session findings and local knowledge notes. Never invent vulnerabilities. Never suggest destructive commands."
        )
        prompt = (
            f"Target: {target} | Posture: {card.overall_score}/100 ({card.grade})\n"
            f"Findings (top 8): {json.dumps(compact_findings, ensure_ascii=False)}\n"
            + (f"{kb_ctx}\n" if kb_ctx else "")
            + f"Question: {question}"
        )
        reply = self.ask_fn(prompt, system_prompt=system_prompt, temp=0.2, max_tokens=max_tokens)
        if reply and not reply.startswith("[ERROR]"):
            return {"ok": True, "source": "local_llm", "answer": reply.strip(), "target": target, "posture_score": card.overall_score}

        # Deterministic offline Q&A fallback
        q_low = (question or "").lower()
        if not findings:
            ans = (
                f"[OFFLINE ANALYST] Target '{target}' has no recorded findings yet "
                f"(Posture Score: {card.overall_score}/100, Grade {card.grade}). Run `--assess` or a recon audit first."
            )
        elif any(k in q_low for k in ("top", "highest", "critical", "priority", "worst", "risk")):
            top = findings[0]
            ans = (
                f"[OFFLINE ANALYST] Highest risk finding on '{target}': {top.get('title')} "
                f"({top.get('severity')}, score {top.get('risk_score')}). "
                f"Recommended fix: {top.get('remediation', 'Review configuration.')}"
            )
        else:
            titles = ", ".join(f"{f.get('title')} ({f.get('severity')})" for f in findings[:4])
            ans = (
                f"[OFFLINE ANALYST] Target '{target}' scores {card.overall_score}/100 (Grade {card.grade}) "
                f"with {len(findings)} finding(s): {titles}. {kb_ctx}"
            )
        return {"ok": True, "source": "offline_heuristic", "answer": ans, "target": target, "posture_score": card.overall_score}
