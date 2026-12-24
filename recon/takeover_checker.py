"""
Sayanox Framework - Passive Subdomain Takeover Risk Checker
Verifies discovered subdomains' CNAME targets against known cloud/SaaS unclaimed
service fingerprints (GitHub Pages, AWS S3, Heroku, Azure, Fastly, Shopify, Zendesk, Vercel, etc.)
strictly passively to detect dangling DNS records before they can be claimed by third parties.

STRICT RULES: Passive DNS + optional read-only fingerprint check on authorized targets, rate-limited, audit logged.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


TAKEOVER_FINGERPRINTS: Dict[str, Dict[str, Any]] = {
    "github.io": {"service": "GitHub Pages", "markers": ["there isn't a github pages site here"], "cname": True},
    "s3.amazonaws.com": {"service": "AWS S3", "markers": ["nosuchbucket", "the specified bucket does not exist"], "cname": True},
    "herokuapp.com": {"service": "Heroku", "markers": ["no such app", "herokucdn.com/error-pages/no-such-app"], "cname": True},
    "azurewebsites.net": {"service": "Microsoft Azure", "markers": ["404 web site not found"], "cname": True},
    "fastly.net": {"service": "Fastly", "markers": ["fastly error: unknown domain"], "cname": True},
    "myshopify.com": {"service": "Shopify", "markers": ["sorry, this shop is currently unavailable"], "cname": True},
    "zendesk.com": {"service": "Zendesk", "markers": ["help center closed"], "cname": True},
    "vercel.app": {"service": "Vercel", "markers": ["the deployment could not be found on vercel"], "cname": True},
    "ghost.io": {"service": "Ghost", "markers": ["the thing you were looking for is no longer here"], "cname": True},
}


@dataclass
class TakeoverCheckResult:
    domain: str
    checked_hosts: int
    risks_found: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def match_takeover_fingerprint(cname_target: str, http_body: str = "") -> Optional[Dict[str, str]]:
    """Check whether a CNAME target and optional HTTP response match a known takeover fingerprint."""
    cname_low = (cname_target or "").strip().lower().rstrip(".")
    body_low = (http_body or "").lower()

    for suffix, info in TAKEOVER_FINGERPRINTS.items():
        if cname_low == suffix or cname_low.endswith("." + suffix):
            body_confirmed = any(m in body_low for m in info["markers"])
            return {
                "service": info["service"],
                "cname_suffix": suffix,
                "body_confirmed": "true" if body_confirmed else "false",
                "risk_level": "HIGH" if body_confirmed else "MEDIUM",
            }
    return None


def resolve_cname_record(host: str) -> Optional[str]:
    """Attempt lightweight CNAME resolution via `dig +short CNAME` if available, else None."""
    import shutil
    import subprocess

    if not shutil.which("dig"):
        return None
    try:
        res = subprocess.run(["dig", "+short", "CNAME", host], capture_output=True, text=True, timeout=4)
        lines = [ln.strip().rstrip(".").lower() for ln in (res.stdout or "").splitlines() if ln.strip()]
        return lines[0] if lines else None
    except Exception:
        return None


def check_subdomain_takeover_risks(
    subdomains: Sequence[str],
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    cname_resolver: Optional[Callable[[str], Optional[str]]] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> TakeoverCheckResult:
    """
    Passively inspect discovered subdomains for dangling CNAME pointers to unclaimed SaaS/cloud endpoints.
    """
    if not subdomains:
        return TakeoverCheckResult(domain="", checked_hosts=0)

    # Validate scope on the first/root domain
    first = subdomains[0]
    ok, scope_msg = check_target_authorization(first, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return TakeoverCheckResult(domain=first, checked_hosts=0, errors=[scope_msg])

    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    resolver = cname_resolver or resolve_cname_record
    getter = http_get or requests.get
    risks: List[Dict[str, Any]] = []
    errors: List[str] = []

    checked = 0
    for raw_host in subdomains[:30]:  # Phone-safe bounded check <= 30 subdomains
        valid, host = validate_target(raw_host)
        if not valid:
            continue
        checked += 1
        limiter.wait()
        cname = resolver(host)
        if not cname:
            continue
        fp = match_takeover_fingerprint(cname)
        if not fp:
            continue

        # Optional read-only GET to confirm unclaimed fingerprint message
        body = ""
        try:
            limiter.wait()
            r = getter(f"http://{host}/", timeout=4.0, allow_redirects=False, headers={"User-Agent": "Sayanox-TakeoverCheck/2.0"})
            body = getattr(r, "text", "") or ""
        except Exception:
            pass

        confirmed_fp = match_takeover_fingerprint(cname, body) or fp
        is_confirmed = confirmed_fp["body_confirmed"] == "true"
        risks.append({
            "id": f"TAKEOVER-{host}",
            "title": f"Potential Dangling CNAME / Subdomain Takeover Risk ({confirmed_fp['service']})",
            "vuln_type": "subdomain_takeover",
            "target": host,
            "cname": cname,
            "service": confirmed_fp["service"],
            "severity": "HIGH" if is_confirmed else "MEDIUM",
            "cvss_score": 7.4 if is_confirmed else 5.3,
            "description": f"Subdomain `{host}` points via CNAME to `{cname}` ({confirmed_fp['service']}) with dangling fingerprint match={is_confirmed}.",
            "evidence": f"CNAME {host} -> {cname} (fingerprint confirmed={is_confirmed})",
            "remediation": "Remove stale DNS CNAME records immediately or re-claim the resource in your cloud account.",
        })

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="subdomain_takeover_check",
        mission="Passive Subdomain Takeover Audit",
        target=first,
        command=f"takeover_check ({checked} hosts)",
        safety_status="SAFE_PASSIVE",
        approved=True,
        metadata={"checked": checked, "risks_found": len(risks)},
    )
    return TakeoverCheckResult(domain=first, checked_hosts=checked, risks_found=risks, errors=errors)
