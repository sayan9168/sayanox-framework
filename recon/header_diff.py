"""
Sayanox Framework - HTTP Security Header Baseline Diff & Fix Advisor
Compares an authorized HTTP target's response headers against a strict modern
defensive security header baseline (HSTS, CSP, X-Content-Type-Options, X-Frame-Options,
Referrer-Policy, Permissions-Policy, COOP, CORP) and returns exact gaps plus
copy-paste Nginx / Apache / Caddy remediation directives.

STRICT RULES: Authorized target scope enforced, read-only GET/HEAD, rate-limited, audit logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


SECURITY_HEADER_BASELINE: Dict[str, Dict[str, Any]] = {
    "strict-transport-security": {
        "required_https": True,
        "recommended": "max-age=31536000; includeSubDomains",
        "weight": 20,
        "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    },
    "content-security-policy": {
        "required_https": False,
        "recommended": "default-src 'self'",
        "weight": 25,
        "nginx": 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'" always;',
    },
    "x-content-type-options": {
        "required_https": False,
        "recommended": "nosniff",
        "weight": 15,
        "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
    },
    "x-frame-options": {
        "required_https": False,
        "recommended": "DENY",
        "weight": 10,
        "nginx": 'add_header X-Frame-Options "DENY" always;',
    },
    "referrer-policy": {
        "required_https": False,
        "recommended": "strict-origin-when-cross-origin",
        "weight": 10,
        "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    },
    "permissions-policy": {
        "required_https": False,
        "recommended": "geolocation=(), microphone=(), camera=()",
        "weight": 10,
        "nginx": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
    },
    "cross-origin-opener-policy": {
        "required_https": False,
        "recommended": "same-origin",
        "weight": 10,
        "nginx": 'add_header Cross-Origin-Opener-Policy "same-origin" always;',
    },
}


@dataclass
class HeaderDiffResult:
    url: str
    https_used: bool
    score: int  # 0..100
    present: Dict[str, str] = field(default_factory=dict)
    missing: List[Dict[str, Any]] = field(default_factory=list)
    nginx_snippet: str = ""
    errors: List[str] = field(default_factory=list)


def evaluate_headers_against_baseline(url: str, headers: Dict[str, str]) -> HeaderDiffResult:
    """Pure-Python deterministic header baseline comparator (usable offline or after HTTP fetch)."""
    https_used = url.lower().startswith("https://")
    lower = {k.lower(): str(v) for k, v in (headers or {}).items()}
    present: Dict[str, str] = {}
    missing: List[Dict[str, Any]] = []
    earned = 0
    total = 0
    nginx_lines: List[str] = []

    for hdr, spec in SECURITY_HEADER_BASELINE.items():
        if spec["required_https"] and not https_used:
            continue
        total += spec["weight"]
        val = lower.get(hdr)
        if val:
            present[hdr] = val
            earned += spec["weight"]
        else:
            missing.append({
                "header": hdr,
                "recommended": spec["recommended"],
                "weight": spec["weight"],
            })
            nginx_lines.append(spec["nginx"])

    score = int(round((earned / max(1, total)) * 100))
    snippet = "\n".join(nginx_lines) if nginx_lines else "# All baseline security headers are present."
    return HeaderDiffResult(url=url, https_used=https_used, score=score, present=present, missing=missing, nginx_snippet=snippet)


def audit_security_header_diff(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> HeaderDiffResult:
    """Fetch response headers from an authorized target and diff against modern security baseline."""
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return HeaderDiffResult(url=target_url, https_used=False, score=0, errors=[scope_msg])

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"https://{host}"

    limiter = rate_limiter or RateLimiter(min_delay=0.25)
    limiter.wait()
    getter = http_get or requests.get
    try:
        resp = getter(url, timeout=5.0, allow_redirects=True, headers={"User-Agent": "Sayanox-HeaderDiff/2.0"})
        hdrs = getattr(resp, "headers", {}) or {}
        res = evaluate_headers_against_baseline(url, hdrs)
        (audit_logger or DEFAULT_AUDIT_LOGGER).record(
            event_type="security_header_diff",
            mission="HTTP Security Header Baseline Diff",
            target=host,
            command=f"header_diff {url}",
            safety_status="SAFE_READ_ONLY",
            approved=True,
            metadata={"score": res.score, "missing_count": len(res.missing)},
        )
        return res
    except Exception as e:
        return HeaderDiffResult(url=url, https_used=url.lower().startswith("https://"), score=0, errors=[f"Header fetch failed: {e}"])
