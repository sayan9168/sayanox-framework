"""
Sayanox Framework - JSON Export Support
Exports structured raw & scored findings in clean, schema-versioned JSON format
for seamless integration with SIEMs, DefectDojo, CI/CD pipelines, and other security tools.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from reporting.executive_summary import assess_overall_posture, count_severities


SCHEMA_VERSION = "1.0"


def build_findings_payload(
    findings: Sequence[Dict[str, Any]],
    target: str = "",
    mission: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct a standardized JSON-serializable findings export document."""
    serialized_findings: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings, 1):
        item = dict(f)
        item.setdefault("id", f"SX-{idx:03d}")
        item.setdefault("severity", "INFO")
        serialized_findings.append(item)

    return {
        "schema_version": SCHEMA_VERSION,
        "generator": "sayanox-framework",
        "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "target": target,
        "mission": mission,
        "summary": {
            "total_findings": len(serialized_findings),
            "severity_counts": count_severities(serialized_findings),
            "overall_posture": assess_overall_posture(serialized_findings),
        },
        "findings": serialized_findings,
        "metadata": metadata or {},
    }


def export_findings_json(
    findings: Sequence[Dict[str, Any]],
    output_path: Optional[str] = None,
    target: str = "",
    mission: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """Serialize findings to formatted JSON string, optionally writing to `output_path`."""
    payload = build_findings_payload(findings, target=target, mission=mission, metadata=metadata)
    json_str = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(json_str)
    return json_str


def import_findings_json(input_path: str) -> Dict[str, Any]:
    """Load and validate an exported Sayanox JSON findings file."""
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError("Invalid findings JSON: missing 'findings' key.")
    if not isinstance(data["findings"], list):
        raise ValueError("Invalid findings JSON: 'findings' must be a list.")
    return data
