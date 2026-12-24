"""
Sayanox Framework - SARIF 2.1.0 Exporter & CI/CD Severity Gate
Exports Sayanox security findings in OASIS SARIF 2.1.0 JSON format (compatible with
GitHub Code Scanning, VS Code, and enterprise AppSec dashboards) and enforces strict
severity quality gates for CI/CD pipelines.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from reporting.risk_scorer import score_findings_list
from reporting.finding_tracker import deduplicate_findings


SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SEVERITY_NUMERIC_RANK = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}


def export_findings_sarif(
    findings: Sequence[Dict[str, Any]],
    output_path: Optional[str] = None,
    target: str = "",
    tool_version: str = "2.0.0",
) -> Dict[str, Any]:
    """Convert findings into a valid OASIS SARIF 2.1.0 document (and optionally save to disk)."""
    scored = score_findings_list(deduplicate_findings(findings))

    rules_map: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for idx, f in enumerate(scored, 1):
        rule_id = str(f.get("id") or f.get("vuln_type") or f"SX-{idx:03d}")
        title = str(f.get("title") or rule_id)
        sev = str(f.get("severity", "INFO")).upper()
        level = SEVERITY_TO_SARIF_LEVEL.get(sev, "note")
        desc = str(f.get("description") or title)
        remediation = str(f.get("remediation") or "Review and apply security hardening.")
        tgt = str(f.get("target") or target or "authorized-target")

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": desc},
                "help": {"text": remediation},
                "properties": {
                    "security-severity": str(f.get("risk_score", 0.0)),
                    "severity": sev,
                    "tags": ["security", "sayanox"],
                },
            }

        sarif_results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"[{sev} | Score {f.get('risk_score', 0.0)}] {title}: {desc} Remediation: {remediation}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "address": {
                            "fullyQualifiedName": tgt,
                        }
                    }
                }
            ],
            "properties": {
                "severity": sev,
                "risk_score": f.get("risk_score", 0.0),
                "cvss_vector": f.get("cvss_vector", ""),
                "evidence": str(f.get("evidence", ""))[:500],
            },
        })

    sarif_doc: Dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sayanox Framework",
                        "version": tool_version,
                        "informationUri": "https://github.com/sayan9168/sayanox-framework",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }

    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(sarif_doc, f, indent=2, ensure_ascii=False)

    return sarif_doc


@dataclass
class SeverityGateResult:
    passed: bool
    threshold: str
    highest_severity: str
    blocking_count: int
    blocking_findings: List[str] = field(default_factory=list)


def evaluate_severity_gate(
    findings: Sequence[Dict[str, Any]],
    fail_on_severity: str = "HIGH",
) -> SeverityGateResult:
    """
    Evaluate findings against a CI/CD severity gate (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
    Returns passed=False if any finding meets or exceeds `fail_on_severity`.
    """
    threshold = (fail_on_severity or "HIGH").strip().upper()
    if threshold not in SEVERITY_NUMERIC_RANK:
        raise ValueError(f"Invalid severity threshold '{fail_on_severity}'. Choose from: INFO, LOW, MEDIUM, HIGH, CRITICAL.")
    min_rank = SEVERITY_NUMERIC_RANK[threshold]

    highest = "INFO"
    highest_rank = 0
    blocking: List[str] = []

    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        rank = SEVERITY_NUMERIC_RANK.get(sev, 1)
        if rank > highest_rank:
            highest_rank = rank
            highest = sev
        if rank >= min_rank:
            blocking.append(f"{f.get('id', 'SX')} [{sev}] {f.get('title', f.get('vuln_type', 'Finding'))}")

    return SeverityGateResult(
        passed=len(blocking) == 0,
        threshold=threshold,
        highest_severity=highest if highest_rank > 0 else "NONE",
        blocking_count=len(blocking),
        blocking_findings=blocking,
    )
