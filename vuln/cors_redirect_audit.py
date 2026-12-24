"""
Sayanox Framework - Safe CORS Misconfiguration & Open Redirect Canary Checker
Defensive hygiene auditor for authorized HTTP endpoints:
  1. Sends a benign read-only GET with a synthetic audit Origin header to detect overly permissive CORS
     (arbitrary Origin reflection or `*` combined with `Access-Control-Allow-Credentials: true`).
  2. Tests a specified query parameter with a benign `.invalid` canary URL using `allow_redirects=False`
     to detect unvalidated open redirects without following redirects off-target.

STRICT RULES: Authorized targets only, non-destructive benign canaries only, rate-limited, audit logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


AUDIT_ORIGIN = "https://audit-canary.sayanox.invalid"
REDIRECT_CANARY_URL = "https://example.invalid/sayanox-redirect-canary"


@dataclass
class CORSAuditResult:
    url: str
    cors_misconfigured: bool
    acao_header: str
    acac_header: str
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class OpenRedirectAuditResult:
    url: str
    parameter: str
    vulnerable_redirect: bool
    location_header: str
    status_code: Optional[int]
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def audit_cors_posture(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    timeout: float = 6.0,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> CORSAuditResult:
    """Safely test CORS policy headers on an authorized target using a benign `.invalid` Origin canary."""
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return CORSAuditResult(url=target_url, cors_misconfigured=False, acao_header="", acac_header="", errors=[scope_msg])

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{host}"

    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    limiter.wait()
    getter = http_get or requests.get
    try:
        resp = getter(
            url,
            headers={"Origin": AUDIT_ORIGIN, "User-Agent": "Sayanox-SafeCORSAudit/2.0"},
            timeout=timeout,
        )
        headers = {k.lower(): str(v).strip() for k, v in (getattr(resp, "headers", {}) or {}).items()}
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "")
        acac_true = acac.lower() == "true"

        findings: List[Dict[str, Any]] = []
        misconfigured = False

        if acao == AUDIT_ORIGIN and acac_true:
            misconfigured = True
            findings.append({
                "id": "CORS-REFLECT-CREDS",
                "title": "CORS Arbitrary Origin Reflection with Credentials Allowed",
                "vuln_type": "cors_misconfig",
                "target": url,
                "severity": "HIGH",
                "cvss_score": 7.5,
                "description": "Server reflects arbitrary Origin header in Access-Control-Allow-Origin while Access-Control-Allow-Credentials is true.",
                "evidence": f"Origin: {AUDIT_ORIGIN} -> ACAO: {acao}, ACAC: {acac}",
                "remediation": "Maintain an explicit strict allowlist of trusted origins and never dynamically reflect untrusted Origins with credentials.",
            })
        elif acao == "*" and acac_true:
            misconfigured = True
            findings.append({
                "id": "CORS-WILDCARD-CREDS",
                "title": "CORS Wildcard Origin with Credentials Enabled",
                "vuln_type": "cors_misconfig",
                "target": url,
                "severity": "HIGH",
                "cvss_score": 7.5,
                "description": "Server advertises Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                "evidence": f"ACAO: {acao}, ACAC: {acac}",
                "remediation": "Specify exact trusted origins instead of wildcard `*` when credentials are enabled.",
            })
        elif acao == AUDIT_ORIGIN:
            misconfigured = True
            findings.append({
                "id": "CORS-REFLECT-ORIGIN",
                "title": "CORS Arbitrary Origin Reflection",
                "vuln_type": "cors_misconfig",
                "target": url,
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "description": "Server reflects an arbitrary untrusted Origin in Access-Control-Allow-Origin.",
                "evidence": f"Origin: {AUDIT_ORIGIN} -> ACAO: {acao}",
                "remediation": "Restrict Access-Control-Allow-Origin to explicitly trusted origins.",
            })

        (audit_logger or DEFAULT_AUDIT_LOGGER).record(
            event_type="cors_audit",
            mission="CORS Posture Audit",
            target=host,
            command=f"cors_audit {url}",
            safety_status="SAFE_BENIGN_CANARY",
            approved=True,
            metadata={"misconfigured": misconfigured},
        )
        return CORSAuditResult(url=url, cors_misconfigured=misconfigured, acao_header=acao, acac_header=acac, findings=findings)
    except Exception as e:
        return CORSAuditResult(url=url, cors_misconfigured=False, acao_header="", acac_header="", errors=[f"CORS audit failed: {e}"])


def audit_open_redirect(
    target_url: str,
    parameter: str = "next",
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    timeout: float = 6.0,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> OpenRedirectAuditResult:
    """
    Safely test an authorized endpoint parameter for unvalidated open redirect using a `.invalid`
    canary URL with `allow_redirects=False` (never follows redirect externally).
    """
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return OpenRedirectAuditResult(url=target_url, parameter=parameter, vulnerable_redirect=False, location_header="", status_code=None, errors=[scope_msg])

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{host}"
    safe_param = "".join(c for c in (parameter or "next") if c.isalnum() or c in ("_", "-")) or "next"

    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    limiter.wait()
    getter = http_get or requests.get
    try:
        resp = getter(
            url,
            params={safe_param: REDIRECT_CANARY_URL},
            allow_redirects=False,
            timeout=timeout,
            headers={"User-Agent": "Sayanox-SafeRedirectAudit/2.0"},
        )
        code = getattr(resp, "status_code", None)
        headers = {k.lower(): str(v).strip() for k, v in (getattr(resp, "headers", {}) or {}).items()}
        location = headers.get("location", "")

        is_redirect = code in (301, 302, 303, 307, 308) and location.lower().startswith(REDIRECT_CANARY_URL.lower())
        findings: List[Dict[str, Any]] = []
        if is_redirect:
            findings.append({
                "id": f"OPEN-REDIRECT-{safe_param}",
                "title": f"Unvalidated Open Redirect via `{safe_param}` Parameter",
                "vuln_type": "open_redirect",
                "target": url,
                "severity": "MEDIUM",
                "cvss_score": 6.1,
                "description": f"Endpoint redirected to arbitrary external canary domain via query parameter `{safe_param}`.",
                "evidence": f"HTTP {code} Location: {location}",
                "remediation": "Validate redirect targets against an explicit allowlist or restrict to relative paths starting with `/`.",
            })

        (audit_logger or DEFAULT_AUDIT_LOGGER).record(
            event_type="open_redirect_audit",
            mission="Open Redirect Canary Audit",
            target=host,
            command=f"open_redirect_audit {url}?{safe_param}=...",
            safety_status="SAFE_NON_FOLLOWING_CANARY",
            approved=True,
            metadata={"vulnerable": is_redirect, "status_code": code},
        )
        return OpenRedirectAuditResult(
            url=url,
            parameter=safe_param,
            vulnerable_redirect=is_redirect,
            location_header=location,
            status_code=code,
            findings=findings,
        )
    except Exception as e:
        return OpenRedirectAuditResult(url=url, parameter=safe_param, vulnerable_redirect=False, location_header="", status_code=None, errors=[f"Open redirect audit failed: {e}"])
