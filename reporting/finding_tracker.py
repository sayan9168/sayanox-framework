"""
Sayanox Framework - Findings Deduplication, Trend Diff & Remediation Tracker
Provides:
  1. Canonical finding fingerprinting & deduplication across scans
  2. Baseline vs Current scan diffing (new, remediated, unchanged findings & risk delta)
  3. Prioritized Remediation Roadmap generation (severity + effort)
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple


SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Compute a stable canonical fingerprint for deduplicating findings across runs."""
    if finding.get("id"):
        raw = f"{str(finding.get('target', '')).lower()}|{str(finding.get('id')).upper()}"
    else:
        raw = (
            f"{str(finding.get('target', '')).lower()}|"
            f"{str(finding.get('vuln_type', '')).lower()}|"
            f"{str(finding.get('title', '')).lower().strip()}"
        )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def deduplicate_findings(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate findings by canonical fingerprint, keeping the higher risk score if repeated."""
    by_fp: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for item in findings:
        fp = finding_fingerprint(item)
        existing = by_fp.get(fp)
        if existing is None:
            copy_item = dict(item)
            copy_item.setdefault("fingerprint", fp)
            by_fp[fp] = copy_item
            order.append(fp)
        else:
            if float(item.get("risk_score", 0.0)) > float(existing.get("risk_score", 0.0)):
                merged = dict(item)
                merged["fingerprint"] = fp
                by_fp[fp] = merged
    return [by_fp[fp] for fp in order]


@dataclass
class FindingsDiff:
    new_findings: List[Dict[str, Any]] = field(default_factory=list)
    remediated_findings: List[Dict[str, Any]] = field(default_factory=list)
    unchanged_findings: List[Dict[str, Any]] = field(default_factory=list)
    baseline_count: int = 0
    current_count: int = 0
    risk_delta: float = 0.0  # negative means risk improved/decreased


def diff_findings(
    baseline: Sequence[Dict[str, Any]],
    current: Sequence[Dict[str, Any]],
) -> FindingsDiff:
    """Compare a baseline finding set against a current finding set to track security progress."""
    base_dedup = deduplicate_findings(baseline)
    cur_dedup = deduplicate_findings(current)

    base_map = {f["fingerprint"]: f for f in base_dedup}
    cur_map = {f["fingerprint"]: f for f in cur_dedup}

    new_f = [cur_map[fp] for fp in cur_map if fp not in base_map]
    remediated_f = [base_map[fp] for fp in base_map if fp not in cur_map]
    unchanged_f = [cur_map[fp] for fp in cur_map if fp in base_map]

    base_risk = sum(float(f.get("risk_score", 0.0)) for f in base_dedup)
    cur_risk = sum(float(f.get("risk_score", 0.0)) for f in cur_dedup)

    return FindingsDiff(
        new_findings=new_f,
        remediated_findings=remediated_f,
        unchanged_findings=unchanged_f,
        baseline_count=len(base_dedup),
        current_count=len(cur_dedup),
        risk_delta=round(cur_risk - base_risk, 1),
    )


def estimate_remediation_effort(finding: Dict[str, Any]) -> str:
    vtype = str(finding.get("vuln_type", "")).lower()
    if any(k in vtype for k in ("header", "cookie", "disclosure", "dmarc", "spf", "referrer")):
        return "Low (Config change)"
    if any(k in vtype for k in ("tls", "cors", "redirect", "waf")):
        return "Medium (Config + verification)"
    return "High (Patch / architecture change)"


def build_remediation_roadmap(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Produce a prioritized remediation roadmap sorted by risk score descending,
    enriched with estimated effort and owner-ready action items.
    """
    deduped = deduplicate_findings(findings)
    sorted_f = sorted(
        deduped,
        key=lambda x: (
            float(x.get("risk_score", 0.0)),
            SEVERITY_RANK.get(str(x.get("severity", "INFO")).upper(), 0),
        ),
        reverse=True,
    )
    roadmap: List[Dict[str, Any]] = []
    for idx, f in enumerate(sorted_f, 1):
        sev = str(f.get("severity", "INFO")).upper()
        priority = "P0 (Immediate)" if sev == "CRITICAL" else "P1 (7 days)" if sev == "HIGH" else "P2 (30 days)" if sev == "MEDIUM" else "P3 (Planned)"
        roadmap.append({
            "order": idx,
            "priority": priority,
            "id": f.get("id", f"SX-{idx:03d}"),
            "title": f.get("title", f.get("vuln_type", "Finding")),
            "severity": sev,
            "risk_score": f.get("risk_score", 0.0),
            "effort": estimate_remediation_effort(f),
            "remediation": f.get("remediation", "Review and harden configuration."),
        })
    return roadmap
