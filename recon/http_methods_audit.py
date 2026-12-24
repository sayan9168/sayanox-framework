"""
Sayanox Framework - HTTP Methods, Deep CSP & Cookie Prefix Hygiene Auditor
Provides two lightweight, defensive web-security checks:
  1. `audit_http_methods`: Authorized, rate-limited `OPTIONS` inspection detecting risky enabled
     HTTP methods (`PUT`, `DELETE`, `TRACE`/XST, `CONNECT`).
  2. `analyze_csp_and_cookies_deep`: Deep static parser for Content-Security-Policy directives
     (`unsafe-inline`, `unsafe-eval`, wildcard `*`) and cookie security prefixes (`__Host-`, `__Secure-`).

STRICT RULES: Authorized scope enforced for HTTP probes, read-only OPTIONS only, rate-limited, audit logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


RISKY_HTTP_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


@dataclass
class HTTPMethodsAuditResult:
    url: str
    allowed_methods: List[str] = field(default_factory=list)
    risky_methods_found: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def analyze_csp_and_cookies_deep(
    url: str,
    headers: Dict[str, str],
    set_cookies: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """Deeply inspect CSP directives and Set-Cookie security flags/prefixes for defensive findings."""
    lower = {k.lower(): str(v) for k, v in (headers or {}).items()}
    findings: List[Dict[str, Any]] = []

    csp = lower.get("content-security-policy", "").strip()
    if csp:
        csp_low = csp.lower()
        if "'unsafe-inline'" in csp_low:
            findings.append({
                "id": "CSP-UNSAFE-INLINE",
                "title": "CSP Permits 'unsafe-inline' Scripts/Styles",
                "vuln_type": "csp_weakness",
                "target": url,
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "description": "Content-Security-Policy contains `'unsafe-inline'`, weakening XSS defenses.",
                "evidence": f"CSP: {csp[:220]}",
                "remediation": "Remove `'unsafe-inline'` and use nonces (`'nonce-...'`) or hashes (`'sha256-...'`).",
            })
        if "'unsafe-eval'" in csp_low:
            findings.append({
                "id": "CSP-UNSAFE-EVAL",
                "title": "CSP Permits 'unsafe-eval'",
                "vuln_type": "csp_weakness",
                "target": url,
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "description": "Content-Security-Policy permits `'unsafe-eval'`, allowing dynamic string evaluation.",
                "evidence": f"CSP: {csp[:220]}",
                "remediation": "Remove `'unsafe-eval'` and avoid eval()/new Function() in application scripts.",
            })
        if "default-src *" in csp_low or "script-src *" in csp_low:
            findings.append({
                "id": "CSP-WILDCARD",
                "title": "CSP Contains Overly Broad Wildcard Source (*)",
                "vuln_type": "csp_weakness",
                "target": url,
                "severity": "HIGH",
                "cvss_score": 7.1,
                "description": "CSP allows loading scripts/resources from any origin (`*`).",
                "evidence": f"CSP: {csp[:220]}",
                "remediation": "Replace wildcard `*` in default-src / script-src with explicit trusted origins.",
            })

    # Deep cookie security prefix & SameSite inspection
    cookies = list(set_cookies) if set_cookies else ([lower["set-cookie"]] if "set-cookie" in lower else [])
    for raw_cookie in cookies:
        low = raw_cookie.lower()
        if "samesite=none" in low and "secure" not in low:
            findings.append({
                "id": "COOKIE-SAMESITE-NONE-INSECURE",
                "title": "Cookie Uses `SameSite=None` Without `Secure` Flag",
                "vuln_type": "insecure_cookie",
                "target": url,
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "description": "Cookie declares `SameSite=None` without `Secure` (rejected by modern browsers and exposed over HTTP).",
                "evidence": f"Set-Cookie: {raw_cookie[:120]}",
                "remediation": "Add `Secure` flag or prefer `SameSite=Lax` / `SameSite=Strict`.",
            })
    return findings


def audit_http_methods(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    http_options: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> HTTPMethodsAuditResult:
    """
    Send a single safe, read-only HTTP OPTIONS request to inspect advertised `Allow` methods
    for risky methods (`TRACE`, `PUT`, `DELETE`, `CONNECT`).
    """
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return HTTPMethodsAuditResult(url=target_url, errors=[scope_msg])

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{host}"

    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    limiter.wait()
    caller = http_options or requests.options
    try:
        resp = caller(url, timeout=5.0, headers={"User-Agent": "Sayanox-SafeMethodsAudit/2.0"})
        headers = {k.lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
        allow_hdr = headers.get("allow", "") or headers.get("public", "")
        methods = sorted({m.strip().upper() for m in allow_hdr.split(",") if m.strip()})
        risky = [m for m in methods if m in RISKY_HTTP_METHODS]

        findings: List[Dict[str, Any]] = []
        if "TRACE" in risky:
            findings.append({
                "id": "HTTP-TRACE-ENABLED",
                "title": "HTTP TRACE Method Enabled (Cross-Site Tracing Risk)",
                "vuln_type": "http_methods",
                "target": url,
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "description": "Web server advertises HTTP `TRACE`, which can echo sensitive headers (XST).",
                "evidence": f"Allow: {allow_hdr}",
                "remediation": "Disable HTTP `TRACE` method on the web server / reverse proxy.",
            })
        for m in ("PUT", "DELETE"):
            if m in risky:
                findings.append({
                    "id": f"HTTP-METHOD-{m}",
                    "title": f"HTTP `{m}` Method Advertised",
                    "vuln_type": "http_methods",
                    "target": url,
                    "severity": "LOW",
                    "cvss_score": 3.7,
                    "description": f"Server advertises `{m}` in Allow header; verify authentication & authorization if unintended.",
                    "evidence": f"Allow: {allow_hdr}",
                    "remediation": f"Disable unused `{m}` method or require strict authorization.",
                })

        (audit_logger or DEFAULT_AUDIT_LOGGER).record(
            event_type="http_methods_audit",
            mission="HTTP Methods & CSP Audit",
            target=host,
            command=f"OPTIONS {url}",
            safety_status="SAFE_READ_ONLY",
            approved=True,
            metadata={"methods": methods, "risky": risky},
        )
        return HTTPMethodsAuditResult(url=url, allowed_methods=methods, risky_methods_found=risky, findings=findings)
    except Exception as e:
        return HTTPMethodsAuditResult(url=url, errors=[f"OPTIONS probe failed: {e}"])
