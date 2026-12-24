"""
Sayanox Framework - Multi-Domain Bounded TLS Certificate Expiry Calendar
Audits up to 10 authorized domains (phone-safe bounded batch!) in read-only mode,
sorting certificates chronologically by expiration date and flagging urgency bands
(EXPIRED, CRITICAL <=7d, WARNING <=30d, HEALTHY >30d).

STRICT RULES: Authorized scope enforced per domain, bounded batch (max 10 for phones),
rate-limited, read-only TLS handshake, audit logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter
from recon.tls_audit import audit_tls


MAX_PHONE_DOMAINS = 10


@dataclass
class TLSCalendarEntry:
    domain: str
    valid_cert: bool
    issuer: str
    expires_iso: str
    days_remaining: Optional[int]
    urgency: str  # EXPIRED, CRITICAL, WARNING, HEALTHY, ERROR
    recommendation: str


@dataclass
class TLSExpiryCalendarResult:
    total_requested: int
    total_audited: int
    entries: List[TLSCalendarEntry] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _urgency_from_days(days: Optional[int], valid_cert: bool) -> tuple[str, str]:
    if days is None:
        return "ERROR", "Unable to determine certificate expiry date."
    if days < 0:
        return "EXPIRED", "Certificate is expired — renew immediately."
    if days <= 7:
        return "CRITICAL", f"Certificate expires in {days} day(s) — renew immediately."
    if days <= 30:
        return "WARNING", f"Certificate expires in {days} day(s) — schedule renewal soon."
    return "HEALTHY", f"Certificate valid for {days} more day(s)."


def build_tls_expiry_calendar(
    domains: Sequence[str],
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    max_domains: int = MAX_PHONE_DOMAINS,
    tls_auditor_fn: Optional[Callable[..., Any]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> TLSExpiryCalendarResult:
    """Audit a bounded list of authorized domains and return a sorted TLS expiry calendar."""
    if not domains:
        return TLSExpiryCalendarResult(total_requested=0, total_audited=0, errors=["No domains provided."])

    bounded = list(domains)[: max(1, min(max_domains, MAX_PHONE_DOMAINS))]
    limiter = rate_limiter or RateLimiter(min_delay=0.2)
    auditor = tls_auditor_fn or audit_tls

    entries: List[TLSCalendarEntry] = []
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []

    for raw in bounded:
        ok, scope_msg = check_target_authorization(raw, authorized=authorized, allowed_targets=allowed_targets)
        if not ok:
            errors.append(f"{raw}: {scope_msg}")
            continue
        _, host = validate_target(raw)
        limiter.wait()
        try:
            res = auditor(host, authorized=authorized, allowed_targets=allowed_targets)
            if getattr(res, "errors", None):
                errors.append(f"{host}: {'; '.join(res.errors)}")
                continue
            days = getattr(res, "days_until_expiry", None)
            expires = getattr(res, "not_after", "") or ""
            issuer = getattr(res, "issuer", "") or ""
            valid_c = bool(getattr(res, "valid_cert", False))
            urgency, rec = _urgency_from_days(days, valid_c)
            entries.append(
                TLSCalendarEntry(
                    domain=host,
                    valid_cert=valid_c,
                    issuer=issuer,
                    expires_iso=str(expires),
                    days_remaining=days,
                    urgency=urgency,
                    recommendation=rec,
                )
            )
            if urgency in ("EXPIRED", "CRITICAL"):
                findings.append({
                    "id": f"TLS-EXPIRY-{urgency}-{host}",
                    "title": f"TLS Certificate {urgency} on {host}",
                    "vuln_type": "tls_expiry",
                    "target": host,
                    "severity": "CRITICAL" if urgency == "EXPIRED" else "HIGH",
                    "cvss_score": 8.2 if urgency == "EXPIRED" else 7.2,
                    "description": rec,
                    "evidence": f"expires={expires}, days_remaining={days}",
                    "remediation": "Renew TLS certificate immediately (e.g., certbot renew) and verify automated renewal.",
                })
        except Exception as e:
            errors.append(f"{host}: {e}")

    # Sort chronologically: smallest days_remaining first (None/errors last)
    entries.sort(key=lambda e: (e.days_remaining is None, e.days_remaining if e.days_remaining is not None else 999999))

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="tls_expiry_calendar",
        mission="Multi-Domain TLS Expiry Calendar",
        target=",".join(bounded[:5]),
        command=f"tls_calendar ({len(entries)} domains)",
        safety_status="SAFE_READ_ONLY",
        approved=True,
        metadata={"audited": len(entries), "urgent_findings": len(findings)},
    )
    return TLSExpiryCalendarResult(
        total_requested=len(domains),
        total_audited=len(entries),
        entries=entries,
        findings=findings,
        errors=errors,
    )
