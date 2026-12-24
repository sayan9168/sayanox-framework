"""
Sayanox Framework - Passive OSINT Validator
Cross-references reconnaissance findings (IPs, domains, hashes, ports) against
Shodan, Censys, and VirusTotal APIs (using SecureVault for API keys) to reduce false positives.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import requests

from core.safety import validate_target
from core.throttle import RateLimiter
from core.vault import SecureVault
from recon.port_scanner import PortFinding


@dataclass
class OSINTValidationResult:
    indicator: str
    indicator_type: str  # "ip", "domain"
    confidence_score: float  # 0.0 to 1.0 (reduces false positives across sources)
    false_positive_likely: bool
    shodan: Dict[str, Any] = field(default_factory=dict)
    censys: Dict[str, Any] = field(default_factory=dict)
    virustotal: Dict[str, Any] = field(default_factory=dict)
    corroborated_services: List[str] = field(default_factory=list)
    sources_checked: List[str] = field(default_factory=list)
    sources_skipped: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _lookup_shodan(
    target: str,
    is_ip: bool,
    api_key: str,
    http_get: Callable[..., object],
    timeout: float = 8.0,
) -> Dict[str, Any]:
    if is_ip:
        url = f"https://api.shodan.io/shodan/host/{target}"
        resp = http_get(url, params={"key": api_key}, timeout=timeout)
    else:
        url = f"https://api.shodan.io/dns/domain/{target}"
        resp = http_get(url, params={"key": api_key}, timeout=timeout)
    if getattr(resp, "status_code", 0) == 200:
        data = resp.json()
        if isinstance(data, dict):
            return {
                "ports": data.get("ports", []),
                "hostnames": data.get("hostnames", []),
                "org": data.get("org", ""),
                "tags": data.get("tags", []),
                "subdomains": data.get("subdomains", [])[:20],
            }
    return {"status_code": getattr(resp, "status_code", None)}


def _lookup_censys(
    target: str,
    is_ip: bool,
    api_id: str,
    api_secret: str,
    http_get: Callable[..., object],
    timeout: float = 8.0,
) -> Dict[str, Any]:
    if is_ip:
        url = f"https://search.censys.io/api/v2/hosts/{target}"
        resp = http_get(url, auth=(api_id, api_secret), timeout=timeout)
        if getattr(resp, "status_code", 0) == 200:
            result = (resp.json() or {}).get("result", {})
            services = result.get("services", [])
            return {
                "services": [
                    {"port": s.get("port"), "service_name": s.get("service_name"), "transport": s.get("transport_protocol")}
                    for s in services[:25]
                    if isinstance(s, dict)
                ],
                "asn": result.get("autonomous_system", {}).get("asn"),
            }
        return {"status_code": getattr(resp, "status_code", None)}
    return {"note": "Censys host lookup applies to IP addresses; resolve domain to IP for Censys corroboration."}


def _lookup_virustotal(
    target: str,
    is_ip: bool,
    api_key: str,
    http_get: Callable[..., object],
    timeout: float = 8.0,
) -> Dict[str, Any]:
    kind = "ip_addresses" if is_ip else "domains"
    url = f"https://www.virustotal.com/api/v3/{kind}/{target}"
    resp = http_get(url, headers={"x-apikey": api_key}, timeout=timeout)
    if getattr(resp, "status_code", 0) == 200:
        attrs = ((resp.json() or {}).get("data") or {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "reputation": attrs.get("reputation"),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "categories": attrs.get("categories", {}),
        }
    return {"status_code": getattr(resp, "status_code", None)}


def validate_osint_findings(
    indicator: str,
    observed_ports: Optional[List[PortFinding]] = None,
    vault: Optional[SecureVault] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> OSINTValidationResult:
    """
    Cross-reference a recon indicator (domain or IP) against Shodan, Censys, and VirusTotal APIs
    to reduce false positives. Gracefully skips providers whose API keys are not configured.
    """
    valid, norm = validate_target(indicator)
    if not valid:
        return OSINTValidationResult(
            indicator=indicator,
            indicator_type="invalid",
            confidence_score=0.0,
            false_positive_likely=True,
            errors=[norm],
        )

    try:
        ipaddress.ip_address(norm)
        is_ip = True
        ind_type = "ip"
    except ValueError:
        is_ip = False
        ind_type = "domain"

    sec_vault = vault or SecureVault()
    getter = http_get or requests.get
    limiter = rate_limiter or RateLimiter(min_delay=0.5)

    res = OSINTValidationResult(
        indicator=norm,
        indicator_type=ind_type,
        confidence_score=0.5,  # Baseline single-source confidence
        false_positive_likely=False,
    )

    shodan_key = sec_vault.get_secret("SHODAN_API_KEY")
    censys_id = sec_vault.get_secret("CENSYS_API_ID")
    censys_secret = sec_vault.get_secret("CENSYS_API_SECRET")
    vt_key = sec_vault.get_secret("VIRUSTOTAL_API_KEY") or sec_vault.get_secret("VT_API_KEY")

    if shodan_key:
        limiter.wait()
        try:
            res.shodan = _lookup_shodan(norm, is_ip, shodan_key, getter)
            res.sources_checked.append("shodan")
        except Exception as e:
            res.errors.append(f"Shodan error: {e}")
    else:
        res.sources_skipped.append("shodan (API key not set)")

    if censys_id and censys_secret:
        limiter.wait()
        try:
            res.censys = _lookup_censys(norm, is_ip, censys_id, censys_secret, getter)
            res.sources_checked.append("censys")
        except Exception as e:
            res.errors.append(f"Censys error: {e}")
    else:
        res.sources_skipped.append("censys (API credentials not set)")

    if vt_key:
        limiter.wait()
        try:
            res.virustotal = _lookup_virustotal(norm, is_ip, vt_key, getter)
            res.sources_checked.append("virustotal")
        except Exception as e:
            res.errors.append(f"VirusTotal error: {e}")
    else:
        res.sources_skipped.append("virustotal (API key not set)")

    # Cross-reference observed open ports with Shodan & Censys to compute confidence & flag false positives
    external_ports = set()
    for p in (res.shodan.get("ports") or []):
        if isinstance(p, int):
            external_ports.add(p)
    for svc in (res.censys.get("services") or []):
        if isinstance(svc, dict) and isinstance(svc.get("port"), int):
            external_ports.add(svc["port"])

    if observed_ports and external_ports:
        for pf in observed_ports:
            if pf.port in external_ports:
                res.corroborated_services.append(f"{pf.port}/{pf.service}")

    # Confidence & false-positive scoring
    corroborating_hits = 0
    if res.shodan and not res.shodan.get("status_code"):
        corroborating_hits += 1
    if res.censys and not res.censys.get("status_code") and is_ip:
        corroborating_hits += 1
    if res.virustotal and not res.virustotal.get("status_code"):
        corroborating_hits += 1

    if res.sources_checked:
        base_conf = min(1.0, 0.45 + 0.2 * corroborating_hits)
        if observed_ports and external_ports:
            ratio = len(res.corroborated_services) / max(1, len(observed_ports))
            base_conf = min(1.0, base_conf + 0.25 * ratio)
            res.false_positive_likely = ratio < 0.25 and len(external_ports) == 0
        res.confidence_score = round(base_conf, 2)
    else:
        # Offline / no API keys configured: retain neutral confidence without guessing
        res.confidence_score = 0.5
        res.false_positive_likely = False

    return res
