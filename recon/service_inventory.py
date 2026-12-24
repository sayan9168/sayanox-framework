"""
Sayanox Framework - Unified Attack Surface & Service Inventory Aggregator
Combines recon outputs (subdomains, open ports, technologies, TLS certs, CVEs, findings)
into a structured asset inventory graph with per-host summaries and exposure metrics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class AssetRecord:
    host: str
    ips: List[str] = field(default_factory=list)
    open_ports: List[Dict[str, Any]] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    cves: List[str] = field(default_factory=list)
    findings_count: int = 0
    highest_severity: str = "NONE"


SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "NONE": 0}


def build_attack_surface_inventory(
    target: str,
    subdomains: Optional[Sequence[str]] = None,
    resolved_dns: Optional[Dict[str, List[str]]] = None,
    open_ports: Optional[Sequence[Any]] = None,
    technologies: Optional[Sequence[Dict[str, Any]]] = None,
    cve_matches: Optional[Dict[int, Sequence[Any]]] = None,
    findings: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Build a normalized, structured attack-surface inventory graph for a target domain/IP.
    """
    resolved = resolved_dns or {}
    findings_list = list(findings or [])
    assets: Dict[str, AssetRecord] = {}

    def _get_asset(h: str) -> AssetRecord:
        key = (h or target).strip().lower()
        if key not in assets:
            assets[key] = AssetRecord(host=key, ips=list(resolved.get(key, [])))
        return assets[key]

    primary = _get_asset(target)

    for sub in (subdomains or []):
        rec = _get_asset(sub)
        if sub in resolved:
            rec.ips = sorted(set(rec.ips) | set(resolved[sub]))

    for pf in (open_ports or []):
        port_num = getattr(pf, "port", None) if not isinstance(pf, dict) else pf.get("port")
        state = getattr(pf, "state", "open") if not isinstance(pf, dict) else pf.get("state", "open")
        service = getattr(pf, "service", "unknown") if not isinstance(pf, dict) else pf.get("service", "unknown")
        version = getattr(pf, "version", "") if not isinstance(pf, dict) else pf.get("version", "")
        if port_num is not None:
            primary.open_ports.append({
                "port": int(port_num),
                "state": state,
                "service": service,
                "version": version,
            })
            if cve_matches and int(port_num) in cve_matches:
                for cve in cve_matches[int(port_num)]:
                    cid = getattr(cve, "cve_id", None) if not isinstance(cve, dict) else cve.get("cve_id")
                    if cid and cid not in primary.cves:
                        primary.cves.append(str(cid))

    for t in (technologies or []):
        tname = t.get("name") if isinstance(t, dict) else str(t)
        if tname and tname not in primary.technologies:
            primary.technologies.append(tname)

    for f in findings_list:
        ftgt = str(f.get("target", target)).lower()
        # Match finding target to primary or subdomain host
        matched = primary
        for hname in assets:
            if hname in ftgt:
                matched = assets[hname]
                break
        matched.findings_count += 1
        sev = str(f.get("severity", "INFO")).upper()
        if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(matched.highest_severity, 0):
            matched.highest_severity = sev

    total_open_ports = sum(len(a.open_ports) for a in assets.values())
    total_cves = sum(len(a.cves) for a in assets.values())
    all_techs = sorted({t for a in assets.values() for t in a.technologies})

    return {
        "root_target": target.lower(),
        "total_assets": len(assets),
        "total_open_ports": total_open_ports,
        "total_mapped_cves": total_cves,
        "detected_technologies": all_techs,
        "assets": [assets[k].__dict__ for k in sorted(assets.keys())],
    }
