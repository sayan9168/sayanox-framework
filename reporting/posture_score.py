"""
Sayanox Framework - Multi-Domain Security Posture Scorecard (0-100, Grade A+ to F)
Computes weighted security posture scores across 6 defensive domains:
  1. Transport & TLS Hygiene (20%)
  2. HTTP Headers & Web Hygiene (20%)
  3. Network & Exposure Hygiene (15%)
  4. DNS & Email Anti-Spoofing Hygiene (15%)
  5. Vulnerability & CVE Posture (20%)
  6. Authentication & Access Hygiene (10%)
Also computes historical trend deltas against a previous scorecard.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from reporting.finding_tracker import deduplicate_findings


DOMAIN_WEIGHTS: Dict[str, int] = {
    "transport_tls": 20,
    "http_web_hygiene": 20,
    "network_exposure": 15,
    "dns_email_hygiene": 15,
    "vulnerability_cve": 20,
    "auth_access_hygiene": 10,
}

SEVERITY_PENALTY = {
    "CRITICAL": 45,
    "HIGH": 25,
    "MEDIUM": 12,
    "LOW": 5,
    "INFO": 1,
}


def score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _classify_domain(finding: Dict[str, Any]) -> str:
    blob = f"{finding.get('vuln_type', '')} {finding.get('title', '')} {finding.get('id', '')}".lower()
    if any(k in blob for k in ("tls", "ssl", "certificate")):
        return "transport_tls"
    if any(k in blob for k in ("spf", "dmarc", "dns", "whois", "domain", "security_txt", "dnssec")):
        return "dns_email_hygiene"
    if any(k in blob for k in ("cve", "sqli", "xss", "rce", "open_redirect", "waf")):
        return "vulnerability_cve"
    if any(k in blob for k in ("cred", "auth", "cookie", "secret")):
        return "auth_access_hygiene"
    if any(k in blob for k in ("port", "dir", "directory", "sensitive_file", ".env", ".git")):
        return "network_exposure"
    return "http_web_hygiene"


@dataclass
class PostureScorecard:
    target: str
    overall_score: int  # 0..100
    grade: str  # A+ .. F
    domain_scores: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    total_findings: int = 0


def compute_posture_score(findings: Sequence[Dict[str, Any]], target: str = "Authorized Target") -> PostureScorecard:
    """Compute weighted 0-100 Security Posture Score and per-domain breakdown."""
    deduped = deduplicate_findings(findings)
    domain_penalties: Dict[str, int] = {d: 0 for d in DOMAIN_WEIGHTS}

    for f in deduped:
        dom = _classify_domain(f)
        sev = str(f.get("severity", "INFO")).upper()
        domain_penalties[dom] += SEVERITY_PENALTY.get(sev, 2)

    domain_scores: Dict[str, Dict[str, Any]] = {}
    weighted_sum = 0.0
    for dom, weight in DOMAIN_WEIGHTS.items():
        dom_score = max(0, min(100, 100 - domain_penalties[dom]))
        weighted_sum += (dom_score * weight) / 100.0
        domain_scores[dom] = {
            "score": dom_score,
            "grade": score_to_grade(dom_score),
            "weight_pct": weight,
            "penalty_applied": domain_penalties[dom],
        }

    overall = int(round(max(0.0, min(100.0, weighted_sum))))
    # Strict risk posture cap: ensure CRITICAL/HIGH findings accurately reflect in overall grade
    sevs = {str(f.get("severity", "INFO")).upper() for f in deduped}
    if "CRITICAL" in sevs:
        overall = min(overall, 55)
    elif "HIGH" in sevs:
        overall = min(overall, 78)
    return PostureScorecard(
        target=target,
        overall_score=overall,
        grade=score_to_grade(overall),
        domain_scores=domain_scores,
        total_findings=len(deduped),
    )


def compare_posture_scores(previous: Dict[str, Any], current: PostureScorecard) -> Dict[str, Any]:
    """Compare current posture scorecard against a previous run to show improvement/regression."""
    prev_score = int(previous.get("overall_score", 100))
    delta = current.overall_score - prev_score
    trend = "IMPROVED" if delta > 0 else "REGRESSED" if delta < 0 else "UNCHANGED"
    return {
        "previous_score": prev_score,
        "current_score": current.overall_score,
        "delta": delta,
        "trend": trend,
        "previous_grade": previous.get("grade", "N/A"),
        "current_grade": current.grade,
    }
