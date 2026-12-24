"""
Sayanox Framework - Offline Local CVE Database Search & Custom Note Updater
Enables instant offline CVE lookups (by CVE ID, vendor/product, or severity) directly
against `config/cve_db.json` on Termux phones without needing internet access,
plus a strictly validated local CVE note updater (`--cve-add-local`) for field work.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


DEFAULT_CVE_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "cve_db.json")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def _load_cve_db(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    path = os.path.abspath(db_path or DEFAULT_CVE_DB_PATH)
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
        if isinstance(data, dict) and isinstance(data.get("cves"), list):
            return [x for x in data["cves"] if isinstance(x, dict)]
    except Exception:
        return []
    return []


def search_local_cves(
    query: str = "",
    severity: Optional[str] = None,
    db_path: Optional[str] = None,
    limit: int = 25,
) -> Dict[str, Any]:
    """Search local offline CVE database by keyword/CVE ID and optional severity band."""
    entries = _load_cve_db(db_path)
    q_low = (query or "").strip().lower()
    sev_filter = (severity or "").strip().upper() or None

    matches: List[Dict[str, Any]] = []
    for item in entries:
        item_sev = str(item.get("severity", "")).upper()
        if sev_filter and item_sev != sev_filter:
            continue
        blob = json.dumps(item).lower()
        if not q_low or q_low in blob:
            matches.append(item)

    matches.sort(key=lambda x: float(x.get("cvss", 0.0)), reverse=True)
    return {
        "db_path": os.path.abspath(db_path or DEFAULT_CVE_DB_PATH),
        "total_in_db": len(entries),
        "query": query,
        "severity_filter": sev_filter,
        "matched_count": len(matches),
        "results": matches[: max(1, min(limit, 100))],
    }


def add_local_cve_entry(
    cve_id: str,
    product: str,
    affected_range: str,
    severity: str,
    cvss: float,
    summary: str,
    remediation: str,
    db_path: Optional[str] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> Dict[str, Any]:
    """
    Safely validate and add/update a local offline CVE entry in `config/cve_db.json`.
    Strictly validates CVE ID format, severity enum, and CVSS 0.0–10.0 bounds.
    """
    cid = (cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cid):
        raise ValueError(f"Invalid CVE ID '{cve_id}'. Expected format CVE-YYYY-NNNN(N).")

    sev = (severity or "").strip().upper()
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Must be one of {sorted(VALID_SEVERITIES)}.")

    score = round(float(cvss), 1)
    if not (0.0 <= score <= 10.0):
        raise ValueError(f"CVSS score must be between 0.0 and 10.0, got {cvss}.")

    if not product.strip() or not summary.strip():
        raise ValueError("Product and summary must be non-empty.")

    path = os.path.abspath(db_path or DEFAULT_CVE_DB_PATH)
    entries = _load_cve_db(path)
    new_entry = {
        "cve_id": cid,
        "product": product.strip().lower(),
        "affected_range": affected_range.strip() or "all",
        "severity": sev,
        "cvss": score,
        "summary": summary.strip()[:400],
        "remediation": (remediation or "Upgrade to latest patched release.").strip()[:400],
        "source": "local_custom_note",
    }

    updated = False
    for idx, item in enumerate(entries):
        if str(item.get("cve_id", "")).upper() == cid:
            entries[idx] = new_entry
            updated = True
            break
    if not updated:
        entries.append(new_entry)

    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="local_cve_updated",
        mission="Local Offline CVE DB Update",
        target=cid,
        command=f"cve_add_local {cid}",
        safety_status="SAFE_LOCAL_DATA",
        approved=True,
    )
    return {"ok": True, "updated_existing": updated, "entry": new_entry, "db_path": path}
