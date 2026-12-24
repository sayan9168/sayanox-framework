"""
Sayanox Framework - Deep Passive DNS & Email Transport Hygiene Auditor
Extends SPF/DMARC checks with:
  - DKIM passive selector discovery (checks well-known selectors: `default`, `google`, `selector1`, `selector2`, `k1`)
  - MTA-STS (`_mta-sts.<domain>` TXT record)
  - SMTP TLS Reporting (`_smtp._tls.<domain>` TXT record)
  - CAA DNS record hygiene (Certificate Authority Authorization)

STRICT RULES: Strictly passive DNS TXT lookups only, authorized scope enforced, rate-limited, audit logged.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter


COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1")


@dataclass
class DeepDNSAuditResult:
    domain: str
    dkim_selectors_found: Dict[str, str] = field(default_factory=dict)
    mta_sts_record: Optional[str] = None
    tls_rpt_record: Optional[str] = None
    caa_records: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _dig_txt(name: str, run_fn: Callable[..., object]) -> List[str]:
    cmd = ["dig", "+short", "TXT", name]
    if not is_safe(" ".join(cmd)):
        return []
    try:
        res = run_fn(cmd, capture_output=True, text=True, timeout=5)
        return [ln.strip().strip('"') for ln in (getattr(res, "stdout", "") or "").splitlines() if ln.strip()]
    except Exception:
        return []


def audit_deep_dns_hygiene(
    domain: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    txt_query_fn: Optional[Callable[[str], List[str]]] = None,
    run_fn: Callable[..., object] = subprocess.run,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> DeepDNSAuditResult:
    """Passively audit DKIM, MTA-STS, TLS-RPT, and CAA records for an authorized domain."""
    ok, scope_msg = check_target_authorization(domain, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return DeepDNSAuditResult(domain=domain, errors=[scope_msg])

    _, host = validate_target(domain)
    limiter = rate_limiter or RateLimiter(min_delay=0.15)
    query = txt_query_fn or (lambda name: _dig_txt(name, run_fn))

    dkim_found: Dict[str, str] = {}
    for sel in COMMON_DKIM_SELECTORS:
        limiter.wait()
        recs = query(f"{sel}._domainkey.{host}")
        valid_rec = next((r for r in recs if "v=dkim1" in r.lower() or "p=" in r.lower()), None)
        if valid_rec:
            dkim_found[sel] = valid_rec[:140]

    limiter.wait()
    mta_recs = query(f"_mta-sts.{host}")
    mta_sts = next((r for r in mta_recs if "v=stsv1" in r.lower()), None)

    limiter.wait()
    tls_rpt_recs = query(f"_smtp._tls.{host}")
    tls_rpt = next((r for r in tls_rpt_recs if "v=tlsrptv1" in r.lower()), None)

    limiter.wait()
    caa_recs = [r for r in query(host) if "caa" in r.lower() or "issue" in r.lower()]

    findings: List[Dict[str, Any]] = []
    if not dkim_found:
        findings.append({
            "id": f"DNS-DKIM-NOT-FOUND-{host}",
            "title": "DKIM Record Not Detected on Common Selectors",
            "vuln_type": "email_spoofing_risk",
            "target": host,
            "severity": "LOW",
            "cvss_score": 3.1,
            "description": "No DKIM public key found on common selectors (`default`, `google`, `selector1`, `selector2`, `k1`).",
            "evidence": f"Checked {len(COMMON_DKIM_SELECTORS)} common DKIM selectors for {host}",
            "remediation": "Ensure outbound emails are cryptographically signed with DKIM and verify selector publication.",
        })
    if not mta_sts:
        findings.append({
            "id": f"DNS-MTA-STS-MISSING-{host}",
            "title": "MTA-STS Policy Not Configured",
            "vuln_type": "email_transport_hygiene",
            "target": f"_mta-sts.{host}",
            "severity": "INFO",
            "cvss_score": 0.0,
            "description": "No MTA-STS TXT record detected to enforce TLS encryption on inbound SMTP delivery.",
            "evidence": f"No v=STSv1 record at _mta-sts.{host}",
            "remediation": "Deploy an MTA-STS policy (`v=STSv1`) to prevent SMTP TLS downgrade attacks.",
        })

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="dns_deep_audit",
        mission="Deep Passive DNS/Email Hygiene Audit",
        target=host,
        command=f"dns_deep_audit {host}",
        safety_status="SAFE_PASSIVE",
        approved=True,
        metadata={"dkim_selectors": list(dkim_found.keys()), "mta_sts": bool(mta_sts), "caa": len(caa_recs)},
    )
    return DeepDNSAuditResult(
        domain=host,
        dkim_selectors_found=dkim_found,
        mta_sts_record=mta_sts,
        tls_rpt_record=tls_rpt,
        caa_records=caa_recs,
        findings=findings,
    )
