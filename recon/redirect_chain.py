"""
Sayanox Framework - Authorized Read-Only Redirect Chain & HTTPS Hygiene Auditor
Follows up to 10 HTTP redirect hops manually on an authorized target and audits:
  - Plain HTTP -> HTTPS upgrade presence
  - HTTPS -> plain HTTP downgrade (security warning!)
  - Cross-domain external redirect hops
  - Redirect loops or excessive redirect chains (>3 hops)

STRICT RULES: Authorized target scope enforced, read-only GET/HEAD (max 10 hops),
rate-limited, audit logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urljoin, urlparse

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


MAX_REDIRECT_HOPS = 10


@dataclass
class RedirectHop:
    hop: int
    url: str
    status_code: int
    location: str = ""


@dataclass
class RedirectChainResult:
    initial_url: str
    final_url: str
    hops: List[RedirectHop] = field(default_factory=list)
    https_upgrade: bool = False
    https_downgrade: bool = False
    external_redirect: bool = False
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def trace_redirect_chain(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> RedirectChainResult:
    """Trace and defensively audit HTTP redirect chain for an authorized URL."""
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return RedirectChainResult(initial_url=target_url, final_url="", errors=[scope_msg])

    _, host = validate_target(target_url)
    cur = target_url.strip()
    if not cur.lower().startswith(("http://", "https://")):
        cur = f"https://{host}"

    initial = cur
    limiter = rate_limiter or RateLimiter(min_delay=0.2)
    getter = http_get or requests.get
    hops: List[RedirectHop] = []
    visited = set()
    https_upgrade = False
    https_downgrade = False
    external_redirect = False
    orig_host = (urlparse(cur).hostname or host).lower()

    for hop_idx in range(1, MAX_REDIRECT_HOPS + 1):
        if cur in visited:
            break
        visited.add(cur)
        limiter.wait()
        try:
            resp = getter(cur, timeout=4.5, allow_redirects=False, headers={"User-Agent": "Sayanox-RedirectAudit/2.0"})
            code = int(getattr(resp, "status_code", 200))
            loc = str((getattr(resp, "headers", {}) or {}).get("Location", "")).strip()
            hops.append(RedirectHop(hop=hop_idx, url=cur, status_code=code, location=loc))
            if code not in (301, 302, 303, 307, 308) or not loc:
                break
            nxt = urljoin(cur, loc)
            if cur.lower().startswith("http://") and nxt.lower().startswith("https://"):
                https_upgrade = True
            if cur.lower().startswith("https://") and nxt.lower().startswith("http://"):
                https_downgrade = True
            nxt_host = (urlparse(nxt).hostname or "").lower()
            if nxt_host and nxt_host != orig_host:
                external_redirect = True
                # Do NOT automatically follow external redirects outside original authorized scope
                hops.append(RedirectHop(hop=hop_idx + 1, url=nxt, status_code=0, location="(external redirect hop recorded without fetching)"))
                cur = nxt
                break
            cur = nxt
        except Exception as e:
            return RedirectChainResult(initial_url=initial, final_url=cur, hops=hops, errors=[f"Redirect check failed: {e}"])

    findings: List[Dict[str, Any]] = []
    if https_downgrade:
        findings.append({
            "id": "REDIRECT-HTTPS-DOWNGRADE",
            "title": "Security Redirect Downgrades HTTPS to Plain HTTP",
            "vuln_type": "tls_redirect_hygiene",
            "target": initial,
            "severity": "HIGH",
            "cvss_score": 7.4,
            "description": "Redirect chain downgraded traffic from HTTPS to unencrypted HTTP.",
            "evidence": " -> ".join(f"{h.url} ({h.status_code})" for h in hops),
            "remediation": "Ensure all redirects preserve HTTPS and enable HSTS.",
        })
    if initial.lower().startswith("http://") and not https_upgrade:
        findings.append({
            "id": "REDIRECT-NO-HTTPS-UPGRADE",
            "title": "Plain HTTP Does Not Redirect to HTTPS",
            "vuln_type": "tls_redirect_hygiene",
            "target": initial,
            "severity": "MEDIUM",
            "cvss_score": 5.3,
            "description": "Initial HTTP request did not redirect to an HTTPS URL.",
            "evidence": f"Final URL: {cur}",
            "remediation": "Configure a permanent 301 redirect from http:// to https://.",
        })
    if len(hops) > 4:
        findings.append({
            "id": "REDIRECT-EXCESSIVE-HOPS",
            "title": f"Excessive Redirect Chain ({len(hops)} Hops)",
            "vuln_type": "http_hygiene",
            "target": initial,
            "severity": "LOW",
            "cvss_score": 2.6,
            "description": "Long redirect chains add latency and complicate TLS/security auditing.",
            "evidence": f"{len(hops)} hops traced",
            "remediation": "Consolidate redirects to a single direct 301 hop.",
        })

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="redirect_chain_audit",
        mission="Redirect Chain & HTTPS Hygiene Audit",
        target=host,
        command=f"redirect_chain {initial}",
        safety_status="SAFE_READ_ONLY",
        approved=True,
        metadata={"hops": len(hops), "https_downgrade": https_downgrade, "external_redirect": external_redirect},
    )
    return RedirectChainResult(
        initial_url=initial,
        final_url=cur,
        hops=hops,
        https_upgrade=https_upgrade,
        https_downgrade=https_downgrade,
        external_redirect=external_redirect,
        findings=findings,
    )
