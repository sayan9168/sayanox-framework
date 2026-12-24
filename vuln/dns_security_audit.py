"""
Sayanox Framework - Passive DNS & Email Security Posture Checker
Audits authorized domains passively for SPF, DMARC, and email-spoofing defensive hygiene:
  - SPF (TXT record starting with `v=spf1`): flags missing SPF or permissive `+all` / `?all` policy.
  - DMARC (`_dmarc.<domain>` TXT record starting with `v=DMARC1`): flags missing DMARC or weak `p=none`.
  - MX record presence check for mail-enabled domains.

STRICT RULES: Strictly passive DNS queries only, authorized scope enforced, rate-limited, audit logged.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter


@dataclass
class DNSSecurityAuditResult:
    domain: str
    has_mx: bool
    spf_record: Optional[str]
    spf_weak: bool
    dmarc_record: Optional[str]
    dmarc_policy: Optional[str]
    dmarc_weak: bool
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _default_txt_query(domain: str, run_fn: Callable[..., object], timeout: int = 6) -> List[str]:
    cmd = ["dig", "+short", "TXT", domain]
    if not is_safe(" ".join(cmd)):
        return []
    try:
        res = run_fn(cmd, capture_output=True, text=True, timeout=timeout)
        lines = [ln.strip().strip('"') for ln in (getattr(res, "stdout", "") or "").splitlines() if ln.strip()]
        return lines
    except Exception:
        return []


def _default_mx_query(domain: str, run_fn: Callable[..., object], timeout: int = 6) -> List[str]:
    cmd = ["dig", "+short", "MX", domain]
    if not is_safe(" ".join(cmd)):
        return []
    try:
        res = run_fn(cmd, capture_output=True, text=True, timeout=timeout)
        return [ln.strip() for ln in (getattr(res, "stdout", "") or "").splitlines() if ln.strip()]
    except Exception:
        return []


def evaluate_email_dns_posture(
    domain: str,
    txt_records: Sequence[str],
    dmarc_txt_records: Sequence[str],
    mx_records: Sequence[str],
) -> DNSSecurityAuditResult:
    """Evaluate passive SPF, DMARC, and MX DNS records and return defensive findings."""
    has_mx = len(mx_records) > 0
    spf = next((r.strip() for r in txt_records if r.strip().lower().startswith("v=spf1")), None)
    dmarc = next((r.strip() for r in dmarc_txt_records if r.strip().lower().startswith("v=dmarc1")), None)

    findings: List[Dict[str, Any]] = []
    spf_weak = False
    dmarc_policy: Optional[str] = None
    dmarc_weak = False

    if spf is None:
        spf_weak = True
        findings.append({
            "id": f"DNS-SPF-MISSING-{domain}",
            "title": "Missing SPF (Sender Policy Framework) DNS Record",
            "vuln_type": "email_spoofing_risk",
            "target": domain,
            "severity": "MEDIUM" if has_mx else "LOW",
            "cvss_score": 5.3 if has_mx else 3.7,
            "description": f"Domain `{domain}` has no published SPF (`v=spf1`) TXT record.",
            "evidence": f"TXT records checked for {domain}: no v=spf1 found",
            "remediation": "Publish an SPF record (e.g., `v=spf1 mx -all`) specifying authorized mail senders.",
        })
    elif re.search(r"(^|\s)\+all(\s|$)", spf, flags=re.IGNORECASE) or re.search(r"(^|\s)\?all(\s|$)", spf, flags=re.IGNORECASE):
        spf_weak = True
        findings.append({
            "id": f"DNS-SPF-WEAK-{domain}",
            "title": "Permissive SPF Policy (`+all` or `?all`)",
            "vuln_type": "email_spoofing_risk",
            "target": domain,
            "severity": "HIGH" if "+all" in spf else "MEDIUM",
            "cvss_score": 7.5 if "+all" in spf else 5.3,
            "description": f"SPF record on `{domain}` uses a permissive catch-all qualifier allowing arbitrary senders.",
            "evidence": f"SPF: {spf}",
            "remediation": "Replace `+all`/`?all` with a strict `-all` (hardfail) or `~all` (softfail) qualifier.",
        })

    if dmarc is None:
        dmarc_weak = True
        findings.append({
            "id": f"DNS-DMARC-MISSING-{domain}",
            "title": "Missing DMARC Policy Record",
            "vuln_type": "email_spoofing_risk",
            "target": f"_dmarc.{domain}",
            "severity": "MEDIUM" if has_mx else "LOW",
            "cvss_score": 5.3 if has_mx else 3.1,
            "description": f"No DMARC policy record found at `_dmarc.{domain}`.",
            "evidence": f"No v=DMARC1 TXT record at _dmarc.{domain}",
            "remediation": "Publish `_dmarc.<domain>` TXT record with `v=DMARC1; p=quarantine;` (or `p=reject;`) and an aggregate reporting URI (`rua=`).",
        })
    else:
        m = re.search(r"\bp\s*=\s*([a-zA-Z]+)", dmarc)
        dmarc_policy = m.group(1).lower() if m else None
        if dmarc_policy in (None, "none"):
            dmarc_weak = True
            findings.append({
                "id": f"DNS-DMARC-NONE-{domain}",
                "title": "DMARC Policy Set to Monitoring Only (`p=none`)",
                "vuln_type": "email_spoofing_risk",
                "target": f"_dmarc.{domain}",
                "severity": "LOW",
                "cvss_score": 3.7,
                "description": "DMARC record specifies `p=none`, which does not instruct receivers to quarantine or reject spoofed mail.",
                "evidence": f"DMARC: {dmarc}",
                "remediation": "After reviewing aggregate DMARC reports, upgrade policy to `p=quarantine` or `p=reject`.",
            })

    return DNSSecurityAuditResult(
        domain=domain,
        has_mx=has_mx,
        spf_record=spf,
        spf_weak=spf_weak,
        dmarc_record=dmarc,
        dmarc_policy=dmarc_policy,
        dmarc_weak=dmarc_weak,
        findings=findings,
    )


def audit_dns_email_security(
    domain: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    txt_query_fn: Optional[Callable[[str], List[str]]] = None,
    mx_query_fn: Optional[Callable[[str], List[str]]] = None,
    run_fn: Callable[..., object] = subprocess.run,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> DNSSecurityAuditResult:
    """Perform a strictly passive SPF/DMARC/MX audit on an authorized domain."""
    ok, scope_msg = check_target_authorization(domain, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return DNSSecurityAuditResult(
            domain=domain,
            has_mx=False,
            spf_record=None,
            spf_weak=True,
            dmarc_record=None,
            dmarc_policy=None,
            dmarc_weak=True,
            errors=[scope_msg],
        )

    _, host = validate_target(domain)
    limiter = rate_limiter or RateLimiter(min_delay=0.2)
    q_txt = txt_query_fn or (lambda d: _default_txt_query(d, run_fn))
    q_mx = mx_query_fn or (lambda d: _default_mx_query(d, run_fn))

    limiter.wait()
    root_txt = q_txt(host)
    limiter.wait()
    dmarc_txt = q_txt(f"_dmarc.{host}")
    limiter.wait()
    mx_recs = q_mx(host)

    res = evaluate_email_dns_posture(host, root_txt, dmarc_txt, mx_recs)
    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="dns_email_security_audit",
        mission="Passive SPF/DMARC Hygiene Audit",
        target=host,
        command=f"dns_email_security_audit {host}",
        safety_status="SAFE_PASSIVE",
        approved=True,
        metadata={"findings_count": len(res.findings)},
    )
    return res
