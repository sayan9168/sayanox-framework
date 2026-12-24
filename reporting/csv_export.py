"""
Sayanox Framework - RFC-4180 Redacted CSV Findings Exporter (`--export-csv <FILE>`)
Exports security findings (from current scan, saved session, or local findings JSON)
into a clean RFC-4180 CSV file with automatic secret redaction and formula-injection
protection (prefixes leading `=`, `+`, `-`, `@` with `'` to prevent CSV injection!).
"""

from __future__ import annotations

import csv
import os
from typing import Any, Dict, Iterable, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.vault import redact_secret


CSV_COLUMNS = ("id", "title", "vuln_type", "severity", "cvss_score", "target", "description", "evidence", "remediation")


def _sanitize_csv_cell(val: Any) -> str:
    """Redact secrets and neutralize spreadsheet formula injection characters."""
    text = redact_secret(str(val if val is not None else ""))
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def export_findings_to_csv(
    findings: Iterable[Any],
    output_path: str,
    audit_logger: Optional[AuditLogger] = None,
) -> Dict[str, Any]:
    """Write security findings to an RFC-4180 CSV file with redaction & formula-injection guard."""
    if not output_path or not str(output_path).strip():
        return {"ok": False, "error": "Output CSV file path is required."}

    rows: List[Dict[str, Any]] = []
    for idx, item in enumerate(findings or [], 1):
        if hasattr(item, "__dict__"):
            d = item.__dict__
        elif isinstance(item, dict):
            d = item
        else:
            d = {"title": str(item)}
        rows.append({
            "id": _sanitize_csv_cell(d.get("id") or f"F-{idx:03d}"),
            "title": _sanitize_csv_cell(d.get("title") or "Untitled Finding"),
            "vuln_type": _sanitize_csv_cell(d.get("vuln_type") or "general"),
            "severity": _sanitize_csv_cell(d.get("severity") or "INFO"),
            "cvss_score": _sanitize_csv_cell(d.get("cvss_score") if d.get("cvss_score") is not None else ""),
            "target": _sanitize_csv_cell(d.get("target") or ""),
            "description": _sanitize_csv_cell(d.get("description") or ""),
            "evidence": _sanitize_csv_cell(d.get("evidence") or ""),
            "remediation": _sanitize_csv_cell(d.get("remediation") or ""),
        })

    abs_out = os.path.abspath(output_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        with open(abs_out, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(CSV_COLUMNS))
            writer.writeheader()
            writer.writerows(rows)
    except Exception as e:
        return {"ok": False, "error": str(e)}

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="csv_findings_exported",
        mission="CSV Findings Export",
        target=abs_out,
        command=f"export_csv {abs_out}",
        safety_status="SAFE_LOCAL_EXPORT",
        approved=True,
        metadata={"rows": len(rows)},
    )
    return {"ok": True, "output_path": abs_out, "rows_written": len(rows), "columns": list(CSV_COLUMNS)}
