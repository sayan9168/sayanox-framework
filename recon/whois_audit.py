"""
Sayanox Framework - WHOIS & Domain Registration Hygiene Auditor
Retrieves domain registration metadata passively via RDAP (`rdap.org`) or `whois` CLI,
extracting registrar, creation/expiration dates, domain age, DNSSEC status, and
generating defensive domain-hygiene findings (expired/expiring domain, missing DNSSEC).

STRICT RULES: Strictly passive lookup, target validation + scope enforced, rate-limited, audit logged.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter
from core.tool_manager import DEFAULT_TOOL_MANAGER, ToolManager


@dataclass
class WhoisAuditResult:
    domain: str
    source: str
    registrar: str = ""
    created_at: Optional[str] = None
    expires_at: Optional[str] = None
    updated_at: Optional[str] = None
    days_until_expiry: Optional[int] = None
    domain_age_days: Optional[int] = None
    dnssec_signed: Optional[bool] = None
    status_codes: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _parse_iso_dt(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    s = str(raw).strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d-%b-%Y"):
        try:
            return datetime.strptime(s[:len(fmt) + 4].strip(), fmt).replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None


def parse_rdap_payload(domain: str, data: Dict[str, Any], now: Optional[datetime] = None) -> WhoisAuditResult:
    """Parse an RDAP domain JSON document into structured metadata and defensive findings."""
    cur = now or datetime.now(timezone.utc)
    registrar = ""
    for ent in data.get("entities", []) or []:
        if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
                        registrar = str(item[3])
                        break
            if not registrar and ent.get("handle"):
                registrar = str(ent["handle"])

    created = None
    expires = None
    updated = None
    for ev in data.get("events", []) or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction", "")).lower()
        dt_str = ev.get("eventDate")
        if action == "registration":
            created = dt_str
        elif action == "expiration":
            expires = dt_str
        elif action in ("last changed", "last update of rdap database"):
            updated = dt_str

    status_codes = [str(s).lower() for s in (data.get("status") or []) if s]
    dnssec = bool(data.get("secureDNS", {}).get("delegationSigned")) if isinstance(data.get("secureDNS"), dict) else False
    return _build_whois_result(domain, "rdap", registrar, created, updated, expires, dnssec, status_codes, cur)


def parse_whois_text(domain: str, text: str, now: Optional[datetime] = None) -> WhoisAuditResult:
    """Parse raw `whois` CLI output into structured domain hygiene findings."""
    cur = now or datetime.now(timezone.utc)
    registrar = _extract_whois_field(text, [r"Registrar:\s*(.+)", r"Registrar Name:\s*(.+)"]) or ""
    created = _extract_whois_field(text, [r"Creation Date:\s*(.+)", r"Created:\s*(.+)", r"Registered on:\s*(.+)"])
    updated = _extract_whois_field(text, [r"Updated Date:\s*(.+)", r"Last Updated:\s*(.+)"])
    expires = _extract_whois_field(text, [r"Registry Expiry Date:\s*(.+)", r"Expiration Date:\s*(.+)", r"Expiry Date:\s*(.+)"])
    dnssec = bool(re.search(r"DNSSEC:\s*(signedDelegation|yes|signed)", text or "", flags=re.IGNORECASE))
    status_codes = [m.strip().lower() for m in re.findall(r"(?:Domain )?Status:\s*(\S+)", text or "", flags=re.IGNORECASE)]
    return _build_whois_result(domain, "whois_cli", registrar, created, updated, expires, dnssec, status_codes, cur)


def _extract_whois_field(text: str, patterns: List[str]) -> Optional[str]:
    for pat in patterns:
        m = re.search(pat, text or "", flags=re.IGNORECASE)
        if m:
            return m.group(1).strip()
    return None


def _build_whois_result(
    domain: str,
    source: str,
    registrar: str,
    created: Optional[str],
    updated: Optional[str],
    expires: Optional[str],
    dnssec_signed: bool,
    status_codes: List[str],
    now: datetime,
) -> WhoisAuditResult:
    dt_created = _parse_iso_dt(created)
    dt_expires = _parse_iso_dt(expires)
    days_left = int((dt_expires - now).total_seconds() // 86400) if dt_expires else None
    age_days = int((now - dt_created).total_seconds() // 86400) if dt_created else None

    findings: List[Dict[str, Any]] = []
    if days_left is not None:
        if days_left < 0:
            findings.append({
                "id": f"DOMAIN-EXPIRED-{domain}",
                "title": "Domain Registration Expired",
                "vuln_type": "domain_expiry",
                "target": domain,
                "severity": "CRITICAL",
                "cvss_score": 9.1,
                "description": f"Domain `{domain}` registration expired {abs(days_left)} day(s) ago ({expires}).",
                "evidence": f"expires_at={expires}, registrar={registrar or 'unknown'}",
                "remediation": "Renew the domain registration immediately to prevent domain takeover.",
            })
        elif days_left <= 30:
            findings.append({
                "id": f"DOMAIN-EXPIRING-{domain}",
                "title": "Domain Registration Expiring Soon",
                "vuln_type": "domain_expiry",
                "target": domain,
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "description": f"Domain `{domain}` expires in {days_left} day(s) ({expires}).",
                "evidence": f"expires_at={expires}, registrar={registrar or 'unknown'}",
                "remediation": "Enable auto-renew and confirm current billing details with your registrar.",
            })

    if not dnssec_signed:
        findings.append({
            "id": f"DOMAIN-NODNSSEC-{domain}",
            "title": "DNSSEC Not Enabled for Domain",
            "vuln_type": "dns_hygiene",
            "target": domain,
            "severity": "LOW",
            "cvss_score": 3.1,
            "description": f"Domain `{domain}` does not advertise DNSSEC delegation signing.",
            "evidence": "DNSSEC delegationSigned=false",
            "remediation": "Enable DNSSEC signing at your DNS provider and publish DS records at your registrar.",
        })

    return WhoisAuditResult(
        domain=domain,
        source=source,
        registrar=registrar,
        created_at=created,
        expires_at=expires,
        updated_at=updated,
        days_until_expiry=days_left,
        domain_age_days=age_days,
        dnssec_signed=dnssec_signed,
        status_codes=sorted(set(status_codes)),
        findings=findings,
    )


def audit_domain_registration(
    domain: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    prefer_rdap: bool = True,
    http_get: Optional[Callable[..., object]] = None,
    run_fn: Optional[Callable[..., object]] = None,
    tool_manager: Optional[ToolManager] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
    now: Optional[datetime] = None,
) -> WhoisAuditResult:
    """
    Perform a passive domain registration & DNSSEC hygiene audit via RDAP or `whois` CLI.
    """
    ok, scope_msg = check_target_authorization(domain, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return WhoisAuditResult(domain=domain, source="denied", errors=[scope_msg])

    valid, host = validate_target(domain)
    if not valid or re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return WhoisAuditResult(domain=domain, source="invalid", errors=["WHOIS/RDAP domain audit requires a valid domain name, not an IP."])

    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    errors: List[str] = []

    if prefer_rdap:
        limiter.wait()
        getter = http_get or requests.get
        try:
            resp = getter(f"https://rdap.org/domain/{host}", timeout=6.0, headers={"User-Agent": "Sayanox-SafeRDAPAudit/2.0"})
            if getattr(resp, "status_code", 0) == 200:
                data = resp.json()
                if isinstance(data, dict):
                    res = parse_rdap_payload(host, data, now=now)
                    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
                        event_type="whois_rdap_audit",
                        mission="Domain Registration Hygiene Audit",
                        target=host,
                        command=f"rdap_lookup {host}",
                        safety_status="SAFE_PASSIVE",
                        approved=True,
                        metadata={"registrar": res.registrar, "findings": len(res.findings)},
                    )
                    return res
            errors.append(f"RDAP returned HTTP {getattr(resp, 'status_code', 'error')}")
        except Exception as e:
            errors.append(f"RDAP lookup failed: {e}")

    tm = tool_manager or DEFAULT_TOOL_MANAGER
    if tm.is_installed("whois"):
        cmd = ["whois", host]
        if is_safe(" ".join(cmd)):
            limiter.wait()
            runner = run_fn or subprocess.run
            try:
                proc = runner(cmd, capture_output=True, text=True, timeout=15)
                out = getattr(proc, "stdout", "") or ""
                if out.strip():
                    res = parse_whois_text(host, out, now=now)
                    res.errors.extend(errors)
                    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
                        event_type="whois_cli_audit",
                        mission="Domain Registration Hygiene Audit",
                        target=host,
                        command=" ".join(cmd),
                        safety_status="SAFE_PASSIVE",
                        approved=True,
                        exit_code=getattr(proc, "returncode", 0),
                    )
                    return res
                errors.append("whois CLI returned empty output.")
            except Exception as e:
                errors.append(f"whois CLI failed: {e}")
    else:
        errors.append("whois CLI not installed and RDAP unavailable.")

    return WhoisAuditResult(domain=host, source="unavailable", errors=errors)
