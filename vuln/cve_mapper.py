"""
Sayanox Framework - Automated CVE Mapper
Maps detected open services/products/versions to known CVEs using:
  1. Bundled offline-first local vulnerability database (config/cve_db.json)
  2. Optional lightweight NVD API lookup (when online)
Purely defensive vulnerability identification & remediation mapping.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import requests

from core.tool_manager import parse_version_tuple, version_gte
from recon.port_scanner import PortFinding


DEFAULT_CVE_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "cve_db.json")

SERVICE_PRODUCT_ALIASES: Dict[str, str] = {
    "ssh": "openssh",
    "openssh": "openssh",
    "http": "apache httpd",
    "http-proxy": "apache httpd",
    "http-alt": "nginx",
    "https": "nginx",
    "nginx": "nginx",
    "apache": "apache httpd",
    "apache httpd": "apache httpd",
    "ftp": "vsftpd",
    "vsftpd": "vsftpd",
    "proftpd": "proftpd",
    "redis": "redis",
    "postgresql": "postgresql",
    "postgres": "postgresql",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "tomcat": "tomcat",
    "php": "php",
    "wordpress": "wordpress",
}


@dataclass
class CVEMatch:
    cve_id: str
    product: str
    detected_version: str
    vendor: str
    cvss_score: float
    severity: str
    description: str
    remediation: str
    source: str = "local_cve_db"


def normalize_product_name(raw: str) -> str:
    lower = (raw or "").strip().lower()
    if not lower:
        return ""
    for alias, canonical in SERVICE_PRODUCT_ALIASES.items():
        if alias in lower:
            return canonical
    return lower


def extract_version_string(text: str) -> str:
    """Extract first dotted version number (e.g., 'OpenSSH 8.9p1' -> '8.9')."""
    if not text:
        return ""
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", text)
    return m.group(1) if m else ""


def load_local_cve_db(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    path = os.path.abspath(db_path or DEFAULT_CVE_DB_PATH)
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _version_in_range(detected_ver: str, min_ver: str, max_ver: str) -> bool:
    if not detected_ver:
        return False
    if min_ver and not version_gte(detected_ver, min_ver):
        return False
    if max_ver and not version_gte(max_ver, detected_ver):
        return False
    return True


def map_service_to_cves(
    product: str,
    version: str,
    service_hint: str = "",
    db_path: Optional[str] = None,
    query_nvd: bool = False,
    http_get: Optional[Callable[..., object]] = None,
    timeout: float = 8.0,
) -> List[CVEMatch]:
    """
    Map a product + detected version to known CVEs from local database,
    optionally enriching via the NVD API when online.
    """
    db = load_local_cve_db(db_path)
    ver = extract_version_string(version)
    candidates = set()
    if product:
        candidates.add(normalize_product_name(product))
    if service_hint:
        candidates.add(normalize_product_name(service_hint))
    candidates.discard("")

    matches: List[CVEMatch] = []
    seen_ids = set()

    for entry in db:
        db_product = normalize_product_name(str(entry.get("product", "")))
        if not db_product:
            continue
        if any(db_product == c or db_product in c or c in db_product for c in candidates):
            min_v = str(entry.get("min_version", ""))
            max_v = str(entry.get("max_version", ""))
            if ver and _version_in_range(ver, min_v, max_v):
                cve_id = str(entry.get("cve_id", ""))
                if cve_id and cve_id not in seen_ids:
                    seen_ids.add(cve_id)
                    matches.append(
                        CVEMatch(
                            cve_id=cve_id,
                            product=db_product,
                            detected_version=ver,
                            vendor=str(entry.get("vendor", "")),
                            cvss_score=float(entry.get("cvss_score", 5.0)),
                            severity=str(entry.get("severity", "MEDIUM")).upper(),
                            description=str(entry.get("description", "")),
                            remediation=str(entry.get("remediation", "Apply vendor security patches and harden service configuration.")),
                            source="local_cve_db",
                        )
                    )

    if query_nvd and (product or service_hint):
        getter = http_get or requests.get
        kw = product or service_hint
        try:
            resp = getter(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": f"{kw} {ver}".strip(), "resultsPerPage": "5"},
                timeout=timeout,
            )
            if getattr(resp, "status_code", 0) == 200:
                vulns = (resp.json() or {}).get("vulnerabilities", [])
                for item in vulns:
                    cve = item.get("cve", {}) if isinstance(item, dict) else {}
                    cid = str(cve.get("id", ""))
                    if not cid or cid in seen_ids:
                        continue
                    descs = cve.get("descriptions", [])
                    desc_text = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                    metrics = cve.get("metrics", {})
                    cvss_val = 5.0
                    sev = "MEDIUM"
                    for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if mkey in metrics and metrics[mkey]:
                            cdata = metrics[mkey][0].get("cvssData", {})
                            cvss_val = float(cdata.get("baseScore", 5.0))
                            sev = str(cdata.get("baseSeverity", "MEDIUM")).upper()
                            break
                    seen_ids.add(cid)
                    matches.append(
                        CVEMatch(
                            cve_id=cid,
                            product=normalize_product_name(kw),
                            detected_version=ver or "unknown",
                            vendor="NVD",
                            cvss_score=cvss_val,
                            severity=sev,
                            description=desc_text,
                            remediation="Consult vendor advisory and apply security patch for " + cid,
                            source="nvd_api",
                        )
                    )
        except Exception:
            pass

    return sorted(matches, key=lambda m: m.cvss_score, reverse=True)


def map_open_ports_to_cves(
    ports: Sequence[PortFinding],
    db_path: Optional[str] = None,
    query_nvd: bool = False,
    http_get: Optional[Callable[..., object]] = None,
) -> Dict[int, List[CVEMatch]]:
    """Map all detected open port findings to known CVEs."""
    results: Dict[int, List[CVEMatch]] = {}
    for pf in ports:
        matches = map_service_to_cves(
            product=pf.version or pf.service,
            version=pf.version,
            service_hint=pf.service,
            db_path=db_path,
            query_nvd=query_nvd,
            http_get=http_get,
        )
        if matches:
            results[pf.port] = matches
    return results
