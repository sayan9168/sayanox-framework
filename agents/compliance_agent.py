"""
Sayanox Framework - Offline Compliance & Policy Audit Agent
Maps local/session security findings to OWASP Top 10 (2021) and CIS Controls v8
purely offline (zero external API, tiny RAM footprint for Termux phones!).

STRICT RULES: Read-only defensive compliance mapping, bounded inputs, audit logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.session import SessionManager
from reporting.finding_tracker import deduplicate_findings


OWASP_2021_CATALOG: Dict[str, Dict[str, str]] = {
    "A01:2021": {"name": "Broken Access Control", "cis": "CIS-6 (Access Control Management)"},
    "A02:2021": {"name": "Cryptographic Failures", "cis": "CIS-3 (Data Protection) & CIS-12 (Network Infra)"},
    "A03:2021": {"name": "Injection", "cis": "CIS-16 (Application Software Security)"},
    "A04:2021": {"name": "Insecure Design", "cis": "CIS-16 (Secure Architecture & Design)"},
    "A05:2021": {"name": "Security Misconfiguration", "cis": "CIS-4 (Secure Configuration)"},
    "A06:2021": {"name": "Vulnerable and Outdated Components", "cis": "CIS-7 (Continuous Vulnerability Management)"},
    "A07:2021": {"name": "Identification and Authentication Failures", "cis": "CIS-5 (Account Management) & CIS-6"},
    "A08:2021": {"name": "Software and Data Integrity Failures", "cis": "CIS-2 (Software Supply Chain Integrity)"},
    "A09:2021": {"name": "Security Logging and Monitoring Failures", "cis": "CIS-8 (Audit Log Management)"},
    "A10:2021": {"name": "Server-Side Request Forgery (SSRF)", "cis": "CIS-13 (Network Monitoring & Defense)"},
}


@dataclass
class ComplianceControlStatus:
    code: str
    framework: str
    name: str
    cis_mapping: str
    status: str  # PASS, FAIL, REVIEW
    matched_findings: List[str] = field(default_factory=list)


@dataclass
class ComplianceReport:
    target: str
    total_findings_analyzed: int
    owasp_pass_count: int
    owasp_total: int
    compliance_score: int  # 0..100
    controls: List[ComplianceControlStatus] = field(default_factory=list)
    summary: str = ""


def classify_finding_to_owasp(finding: Dict[str, Any]) -> List[str]:
    """Map a security finding dictionary to one or more OWASP Top 10 (2021) categories."""
    blob = f"{finding.get('id', '')} {finding.get('title', '')} {finding.get('vuln_type', '')} {finding.get('description', '')}".lower()
    mapped: List[str] = []
    if any(k in blob for k in ("cors", "redirect", "directory", "sensitive_file", "exposure", "robots", "trace", "put", "delete", "takeover")):
        mapped.append("A01:2021")
    if any(k in blob for k in ("tls", "ssl", "hsts", "httponly", "secure", "cookie", "crypt", "same-site", "samesite")):
        mapped.append("A02:2021")
    if any(k in blob for k in ("sqli", "xss", "rce", "injection", "shell=true", "eval", "exec", "csp")):
        mapped.append("A03:2021")
    if any(k in blob for k in ("redirect", "csrf", "open_redirect", "subdomain_takeover", "email_spoofing")):
        mapped.append("A04:2021")
    if any(k in blob for k in ("header", "server_tokens", "servertokens", "spf", "dmarc", "dkim", "mta-sts", "sshd", "permitroot", "config", "debug", "nosniff", "x-frame", "host_hardening", "file_permissions")):
        mapped.append("A05:2021")
    if any(k in blob for k in ("cve", "sbom", "dependency", "outdated", "version")):
        mapped.append("A06:2021")
    if any(k in blob for k in ("cred", "auth", "password", "jwt", "alg: none", "alg-none", "secret", "entropy", "permitempty")):
        mapped.append("A07:2021")
    if any(k in blob for k in ("sbom", "unpinned", "supply", "pickle", "integrity", "audit")):
        mapped.append("A08:2021")
    if any(k in blob for k in ("logging", "tls-rpt", "tls_rpt", "audit")):
        mapped.append("A09:2021")
    if not mapped:
        mapped.append("A05:2021")
    return sorted(set(mapped))


class ComplianceAuditAgent:
    """Offline OWASP Top 10 (2021) & CIS Controls v8 compliance mapping agent."""

    name = "compliance"
    description = "Offline OWASP Top 10 (2021) & CIS Controls v8 compliance audit over stored or session findings."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True

    def __init__(
        self,
        session_manager: Optional[SessionManager] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.session_manager = session_manager or SessionManager()
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def evaluate_findings(
        self,
        findings: Sequence[Dict[str, Any]],
        target: str = "Workspace / Authorized Scope",
    ) -> ComplianceReport:
        deduped = deduplicate_findings(findings)
        by_code: Dict[str, List[str]] = {code: [] for code in OWASP_2021_CATALOG}
        for f in deduped:
            title = str(f.get("title") or f.get("id") or "Finding")
            for code in classify_finding_to_owasp(f):
                by_code[code].append(title)

        controls: List[ComplianceControlStatus] = []
        passed = 0
        for code, meta in OWASP_2021_CATALOG.items():
            matched = by_code.get(code, [])
            status = "FAIL" if matched else "PASS"
            if status == "PASS":
                passed += 1
            controls.append(
                ComplianceControlStatus(
                    code=code,
                    framework="OWASP Top 10 (2021)",
                    name=meta["name"],
                    cis_mapping=meta["cis"],
                    status=status,
                    matched_findings=matched[:10],
                )
            )

        score = int(round((passed / max(1, len(OWASP_2021_CATALOG))) * 100))
        summary = (
            f"Compliance audit for '{target}': {passed}/{len(OWASP_2021_CATALOG)} OWASP 2021 categories clear "
            f"({score}/100 compliance readiness) across {len(deduped)} analyzed finding(s)."
        )
        self.audit_logger.record(
            event_type="compliance_audit_run",
            mission="OWASP 2021 / CIS v8 Compliance Audit",
            target=target,
            command="compliance_audit",
            safety_status="SAFE_OFFLINE_READ_ONLY",
            approved=True,
            metadata={"score": score, "findings": len(deduped)},
        )
        return ComplianceReport(
            target=target,
            total_findings_analyzed=len(deduped),
            owasp_pass_count=passed,
            owasp_total=len(OWASP_2021_CATALOG),
            compliance_score=score,
            controls=controls,
            summary=summary,
        )

    def audit_session_or_stored(
        self,
        session_id: Optional[str] = None,
        fallback_findings: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> ComplianceReport:
        if session_id:
            sess = self.session_manager.load_session(session_id)
            if not sess:
                return ComplianceReport(
                    target=session_id,
                    total_findings_analyzed=0,
                    owasp_pass_count=0,
                    owasp_total=len(OWASP_2021_CATALOG),
                    compliance_score=0,
                    summary=f"Session '{session_id}' not found.",
                )
            return self.evaluate_findings(sess.get("findings", []), target=sess.get("target", session_id))
        if fallback_findings is not None:
            return self.evaluate_findings(fallback_findings, target="Stored Assessment Findings")
        from core.memory import get_stored_findings
        return self.evaluate_findings(get_stored_findings(), target="Stored Assessment Findings")
