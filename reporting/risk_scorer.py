"""
Sayanox Framework - Risk Scoring Engine
Assigns transparent, CVSS-like scores (0.0 - 10.0) and severity ratings to findings
based on impact (C/I/A) and exploitability (AV/AC/PR/UI).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


VECTOR_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


VULN_TYPE_DEFAULT_METRICS: Dict[str, Dict[str, str]] = {
    "rce": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "H"},
    "sqli": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "L"},
    "default_credentials": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "L"},
    "cve": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "L", "A": "L"},
    "xss": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "L", "I": "L", "A": "N"},
    "sensitive_file": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "N", "A": "N"},
    "waf_weakness": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "L", "I": "L", "A": "N"},
    "missing_security_header": {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "C": "L", "I": "N", "A": "N"},
    "exposed_port": {"AV": "N", "AC": "H", "PR": "N", "UI": "N", "C": "L", "I": "N", "A": "N"},
    "info": {"AV": "L", "AC": "H", "PR": "L", "UI": "R", "C": "N", "I": "N", "A": "N"},
}


@dataclass
class RiskScore:
    score: float
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    vector: str
    impact_score: float
    exploitability_score: float
    rationale: str


def severity_from_score(score: float) -> str:
    if score <= 0.0:
        return "INFO"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _round_up_1(val: float) -> float:
    return math.ceil(val * 10.0) / 10.0


def compute_cvss_like_score(
    av: str = "N",
    ac: str = "L",
    pr: str = "N",
    ui: str = "N",
    c: str = "L",
    i: str = "L",
    a: str = "N",
) -> RiskScore:
    """Compute a CVSS v3.1-like base risk score (0.0 - 10.0) with full breakdown."""
    av = av.upper() if av.upper() in VECTOR_WEIGHTS["AV"] else "N"
    ac = ac.upper() if ac.upper() in VECTOR_WEIGHTS["AC"] else "L"
    pr = pr.upper() if pr.upper() in VECTOR_WEIGHTS["PR"] else "N"
    ui = ui.upper() if ui.upper() in VECTOR_WEIGHTS["UI"] else "N"
    c = c.upper() if c.upper() in VECTOR_WEIGHTS["C"] else "N"
    i = i.upper() if i.upper() in VECTOR_WEIGHTS["I"] else "N"
    a = a.upper() if a.upper() in VECTOR_WEIGHTS["A"] else "N"

    iss = 1.0 - ((1.0 - VECTOR_WEIGHTS["C"][c]) * (1.0 - VECTOR_WEIGHTS["I"][i]) * (1.0 - VECTOR_WEIGHTS["A"][a]))
    impact = 6.42 * iss

    exploitability = (
        8.22
        * VECTOR_WEIGHTS["AV"][av]
        * VECTOR_WEIGHTS["AC"][ac]
        * VECTOR_WEIGHTS["PR"][pr]
        * VECTOR_WEIGHTS["UI"][ui]
    )

    if impact <= 0.0:
        base_score = 0.0
    else:
        raw = min(impact + exploitability, 10.0)
        base_score = _round_up_1(raw)

    sev = severity_from_score(base_score)
    vector = f"SX:AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:U/C:{c}/I:{i}/A:{a}"
    rationale = f"Impact={impact:.2f}, Exploitability={exploitability:.2f} -> {base_score:.1f} ({sev})"
    return RiskScore(
        score=round(base_score, 1),
        severity=sev,
        vector=vector,
        impact_score=round(impact, 2),
        exploitability_score=round(exploitability, 2),
        rationale=rationale,
    )


def score_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Score a security finding dictionary using either explicit CVSS metrics,
    provided cvss_score, or inferred vulnerability category + confidence.
    """
    vuln_type = str(finding.get("vuln_type", finding.get("type", "info"))).strip().lower()

    # If explicit CVSS-like metric dict is provided, compute directly
    metrics = finding.get("metrics")
    if isinstance(metrics, dict) and metrics:
        rs = compute_cvss_like_score(
            av=str(metrics.get("AV", "N")),
            ac=str(metrics.get("AC", "L")),
            pr=str(metrics.get("PR", "N")),
            ui=str(metrics.get("UI", "N")),
            c=str(metrics.get("C", "L")),
            i=str(metrics.get("I", "L")),
            a=str(metrics.get("A", "N")),
        )
    elif isinstance(finding.get("cvss_score"), (int, float)) and finding.get("cvss_score") > 0:
        sc = round(max(0.0, min(10.0, float(finding["cvss_score"]))), 1)
        sev = str(finding.get("severity") or severity_from_score(sc)).upper()
        defaults = VULN_TYPE_DEFAULT_METRICS.get(vuln_type, VULN_TYPE_DEFAULT_METRICS["info"])
        vec = (
            f"SX:AV:{defaults['AV']}/AC:{defaults['AC']}/PR:{defaults['PR']}/UI:{defaults['UI']}"
            f"/S:U/C:{defaults['C']}/I:{defaults['I']}/A:{defaults['A']}"
        )
        rs = RiskScore(
            score=sc,
            severity=sev,
            vector=vec,
            impact_score=round(sc * 0.6, 2),
            exploitability_score=round(sc * 0.4, 2),
            rationale=f"Provided CVSS base score {sc:.1f} mapped to {sev}.",
        )
    else:
        defaults = dict(VULN_TYPE_DEFAULT_METRICS.get(vuln_type, VULN_TYPE_DEFAULT_METRICS["info"]))
        rs = compute_cvss_like_score(
            av=defaults["AV"],
            ac=defaults["AC"],
            pr=defaults["PR"],
            ui=defaults["UI"],
            c=defaults["C"],
            i=defaults["I"],
            a=defaults["A"],
        )
        raw_vtype = str(finding.get("vuln_type", finding.get("type", ""))).strip().lower()
        explicit_sev = str(finding.get("severity", "")).strip().upper()
        if raw_vtype not in VULN_TYPE_DEFAULT_METRICS and explicit_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            fallback_scores = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.3, "LOW": 3.1}
            sc = fallback_scores[explicit_sev]
            rs = RiskScore(
                score=sc,
                severity=explicit_sev,
                vector=rs.vector,
                impact_score=round(sc * 0.6, 2),
                exploitability_score=round(sc * 0.4, 2),
                rationale=f"Preserved explicit severity {explicit_sev} ({sc:.1f}).",
            )

    out = dict(finding)
    out["risk_score"] = rs.score
    out["severity"] = rs.severity
    out["cvss_vector"] = rs.vector
    out["risk_breakdown"] = {
        "impact": rs.impact_score,
        "exploitability": rs.exploitability_score,
        "rationale": rs.rationale,
    }
    return out


def score_findings_list(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Score and sort findings from highest risk score to lowest."""
    scored = [score_finding(f) for f in findings]
    return sorted(scored, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)
