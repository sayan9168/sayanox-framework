"""
Sayanox Framework - HTTP Security Headers & Cookie Posture Auditor
Audits authorized web endpoints for missing security headers, insecure cookie attributes
(`Secure`, `HttpOnly`, `SameSite`), and verbose server/technology disclosure headers,
producing CVSS-scored findings with clear remediation steps.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


HEADER_POLICIES = [
    ("strict-transport-security", "Missing HSTS Header (Strict-Transport-Security)", "missing_security_header", "MEDIUM", 5.3, "Enable HSTS with `max-age=31536000; includeSubDomains` to enforce HTTPS."),
    ("content-security-policy", "Missing Content-Security-Policy (CSP) Header", "missing_security_header", "MEDIUM", 5.3, "Define a restrictive Content-Security-Policy header to mitigate XSS and data injection."),
    ("x-content-type-options", "Missing X-Content-Type-Options: nosniff Header", "missing_security_header", "LOW", 3.7, "Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing."),
    ("x-frame-options", "Missing Frame Protection (X-Frame-Options / CSP frame-ancestors)", "missing_security_header", "LOW", 4.3, "Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) / CSP `frame-ancestors` to prevent clickjacking."),
    ("referrer-policy", "Missing Referrer-Policy Header", "missing_security_header", "LOW", 3.1, "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`."),
    ("permissions-policy", "Missing Permissions-Policy Header", "missing_security_header", "LOW", 2.6, "Define `Permissions-Policy` to restrict browser feature access."),
]


@dataclass
class HTTPAuditResult:
    target: str
    url: str
    status_code: Optional[int]
    security_grade: str  # A, B, C, D, F
    headers_present: Dict[str, str] = field(default_factory=dict)
    headers_missing: List[str] = field(default_factory=list)
    disclosure_headers: Dict[str, str] = field(default_factory=dict)
    cookie_issues: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def audit_http_response(
    url: str,
    headers: Dict[str, str],
    set_cookies: Sequence[str] = (),
    status_code: Optional[int] = 200,
) -> HTTPAuditResult:
    """Evaluate HTTP response headers and Set-Cookie flags for security posture findings."""
    lower = {k.lower(): str(v) for k, v in (headers or {}).items()}
    is_https = url.lower().startswith("https://")
    present: Dict[str, str] = {}
    missing: List[str] = []
    disclosure: Dict[str, str] = {}
    cookie_issues: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for hkey, title, vtype, sev, cvss, remed in HEADER_POLICIES:
        if hkey == "strict-transport-security" and not is_https:
            continue
        if hkey == "x-frame-options" and ("content-security-policy" in lower and "frame-ancestors" in lower["content-security-policy"].lower()):
            present["frame-ancestors (CSP)"] = lower["content-security-policy"]
            continue
        if hkey in lower:
            present[hkey] = lower[hkey]
        else:
            missing.append(hkey)
            findings.append({
                "id": f"HTTP-{hkey.upper()}",
                "title": title,
                "vuln_type": vtype,
                "target": url,
                "severity": sev,
                "cvss_score": cvss,
                "description": f"HTTP response does not include recommended security header `{hkey}`.",
                "evidence": f"Header absent in response from {url}",
                "remediation": remed,
            })

    # Check information disclosure headers
    for dkey in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if dkey in lower and any(ch.isdigit() for ch in lower[dkey]):
            disclosure[dkey] = lower[dkey]
            findings.append({
                "id": f"HTTP-DISCLOSE-{dkey.upper()}",
                "title": f"Version Information Disclosure via {dkey} Header",
                "vuln_type": "info_disclosure",
                "target": url,
                "severity": "LOW",
                "cvss_score": 3.1,
                "description": f"Server discloses version details via `{dkey}: {lower[dkey]}`.",
                "evidence": f"{dkey}: {lower[dkey]}",
                "remediation": f"Remove or minimize version tokens in the `{dkey}` response header.",
            })

    # Inspect Set-Cookie flags
    cookies_to_check = list(set_cookies) if set_cookies else ([lower["set-cookie"]] if "set-cookie" in lower else [])
    for raw_cookie in cookies_to_check:
        sc = SimpleCookie()
        try:
            sc.load(raw_cookie)
        except Exception:
            continue
        for cname, morsel in sc.items():
            flags_lower = raw_cookie.lower()
            issues = []
            if is_https and "secure" not in flags_lower:
                issues.append("missing Secure")
            if "httponly" not in flags_lower:
                issues.append("missing HttpOnly")
            if "samesite" not in flags_lower:
                issues.append("missing SameSite")
            if issues:
                cookie_issues.append({"cookie": cname, "issues": issues})
                findings.append({
                    "id": f"COOKIE-{cname}",
                    "title": f"Insecure Cookie Attributes on `{cname}`",
                    "vuln_type": "insecure_cookie",
                    "target": url,
                    "severity": "MEDIUM" if "missing HttpOnly" in issues or "missing Secure" in issues else "LOW",
                    "cvss_score": 5.3,
                    "description": f"Cookie `{cname}` is missing recommended security flags: {', '.join(issues)}.",
                    "evidence": f"Set-Cookie: {cname}=... ({', '.join(issues)})",
                    "remediation": "Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session cookies.",
                })

    total_checked = len(present) + len(missing)
    ratio = (len(present) / total_checked) if total_checked else 1.0
    if ratio >= 0.85 and not cookie_issues:
        grade = "A"
    elif ratio >= 0.65:
        grade = "B"
    elif ratio >= 0.45:
        grade = "C"
    elif ratio >= 0.25:
        grade = "D"
    else:
        grade = "F"

    return HTTPAuditResult(
        target=url,
        url=url,
        status_code=status_code,
        security_grade=grade,
        headers_present=present,
        headers_missing=missing,
        disclosure_headers=disclosure,
        cookie_issues=cookie_issues,
        findings=findings,
    )


def audit_http_security(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    timeout: float = 6.0,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> HTTPAuditResult:
    """Fetch HTTP headers safely from an authorized target and grade security posture."""
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return HTTPAuditResult(target=target_url, url=target_url, status_code=None, security_grade="F", errors=[scope_msg])

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{host}"

    limiter = rate_limiter or RateLimiter(min_delay=0.2)
    limiter.wait()
    getter = http_get or requests.get
    try:
        resp = getter(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Sayanox-SafeHeaderAudit/2.0"},
        )
        headers = dict(getattr(resp, "headers", {}) or {})
        set_cookies: List[str] = []
        raw = getattr(resp, "raw", None)
        if raw and hasattr(raw, "headers"):
            try:
                set_cookies = list(raw.headers.getlist("Set-Cookie"))
            except Exception:
                set_cookies = [headers.get("set-cookie", "")] if headers.get("set-cookie") else []
        return audit_http_response(url, headers, set_cookies, status_code=getattr(resp, "status_code", None))
    except Exception as e:
        return HTTPAuditResult(target=host, url=url, status_code=None, security_grade="F", errors=[f"HTTP audit failed: {e}"])
