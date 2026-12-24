"""
Sayanox Framework - WAF Bypass Simulation (Defensive WAF Posture Testing)
Tests basic Web Application Firewall rules on authorized targets using harmless,
benign synthetic canary probes with safe encoding and header variations.

STRICT RULES:
  - Authorized targets only (strict scope verification)
  - Harmless synthetic canary strings ONLY (never destructive or malicious payloads)
  - Strictly rate-limited to prevent bans or disruption
  - Audit logged for every test run
"""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


BENIGN_CANARY = "sayanox-waf-canary-check"


@dataclass
class WAFProbeCase:
    name: str
    category: str  # "baseline", "url_encoded", "case_variation", "spacing_variation", "header_variation"
    query_value: str
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class WAFProbeResult:
    case_name: str
    category: str
    status_code: Optional[int]
    waf_blocked: bool
    evidence: str


@dataclass
class WAFSimulationReport:
    target: str
    baseline_status: Optional[int]
    detected_waf_signals: List[str]
    results: List[WAFProbeResult]
    rules_bypassed_count: int
    rules_blocked_count: int
    recommendations: List[str]
    errors: List[str] = field(default_factory=list)


WAF_BLOCK_MARKERS = (
    "access denied",
    "request blocked",
    "web application firewall",
    "mod_security",
    "cloudflare ray id",
    "attention required",
    "forbidden",
    "not acceptable",
    "imperva",
    "akamai",
)

WAF_HEADER_SIGNATURES = {
    "cf-ray": "Cloudflare WAF/CDN",
    "x-sucuri-id": "Sucuri WAF",
    "x-akamai-transformed": "Akamai WAF",
    "x-cdn": "CDN/WAF",
    "server": "Server WAF",
}


def build_benign_waf_probes(canary: str = BENIGN_CANARY) -> List[WAFProbeCase]:
    """Construct strictly harmless canary variations to evaluate WAF normalization & header rules."""
    return [
        WAFProbeCase(name="baseline_canary", category="baseline", query_value=canary),
        WAFProbeCase(name="url_encoded_canary", category="url_encoded", query_value=urllib.parse.quote(canary)),
        WAFProbeCase(name="mixed_case_canary", category="case_variation", query_value="".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(canary))),
        WAFProbeCase(name="whitespace_canary", category="spacing_variation", query_value=f"  {canary}  "),
        WAFProbeCase(
            name="x_forwarded_for_header",
            category="header_variation",
            query_value=canary,
            headers={"X-Forwarded-For": "127.0.0.1"},
        ),
        WAFProbeCase(
            name="alternate_user_agent_header",
            category="header_variation",
            query_value=canary,
            headers={"User-Agent": "Sayanox-Authorized-WAF-Audit/1.0"},
        ),
    ]


def simulate_waf_rules(
    target_url: str,
    parameter: str = "q",
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    timeout: float = 6.0,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> WAFSimulationReport:
    """
    Safely test WAF normalization and header inspection behavior using benign canary probes.
    """
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return WAFSimulationReport(
            target=target_url,
            baseline_status=None,
            detected_waf_signals=[],
            results=[],
            rules_bypassed_count=0,
            rules_blocked_count=0,
            recommendations=[],
            errors=[scope_msg],
        )

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{host}"

    safe_param = "".join(c for c in (parameter or "q") if c.isalnum() or c in ("_", "-")) or "q"
    getter = http_get or requests.get
    limiter = rate_limiter or RateLimiter(min_delay=0.5)
    audit = audit_logger or DEFAULT_AUDIT_LOGGER

    probes = build_benign_waf_probes()
    results: List[WAFProbeResult] = []
    detected_wafs: List[str] = []
    errors: List[str] = []
    baseline_status: Optional[int] = None
    blocked_count = 0
    allowed_count = 0

    for idx, probe in enumerate(probes):
        limiter.wait()
        headers = {"User-Agent": "Sayanox-SafeWAFAudit/1.0", **probe.headers}
        try:
            resp = getter(url, params={safe_param: probe.query_value}, headers=headers, timeout=timeout)
            code = getattr(resp, "status_code", None)
            resp_headers = {k.lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
            body_lower = (getattr(resp, "text", "") or "").lower()

            if idx == 0:
                baseline_status = code
                for hk, label in WAF_HEADER_SIGNATURES.items():
                    if hk in resp_headers:
                        val = resp_headers[hk]
                        if hk == "server" and not any(w in val.lower() for w in ("cloudflare", "sucuri", "akamai", "imperva", "barracuda")):
                            continue
                        detected_wafs.append(f"{label} ({val})")

            is_blocked = code in (403, 406, 429, 501, 999) or any(m in body_lower for m in WAF_BLOCK_MARKERS)
            if is_blocked:
                blocked_count += 1
            else:
                allowed_count += 1

            results.append(
                WAFProbeResult(
                    case_name=probe.name,
                    category=probe.category,
                    status_code=code,
                    waf_blocked=is_blocked,
                    evidence=f"HTTP {code} ({'WAF/edge blocked' if is_blocked else 'request reached origin'})",
                )
            )
        except Exception as e:
            errors.append(f"{probe.name}: {e}")

    recommendations: List[str] = []
    if detected_wafs:
        recommendations.append(f"Detected WAF/edge layer: {', '.join(detected_wafs)}.")
    if allowed_count > 0:
        recommendations.append(
            "Ensure WAF rules normalize URL-encoding, whitespace, case variations, and untrusted proxy headers before rule evaluation."
        )
    recommendations.append("Enforce strict canonicalization and input validation at the application layer in addition to WAF rules.")

    audit.record(
        event_type="waf_simulation",
        mission="WAF Posture Simulation",
        target=host,
        command=f"waf_simulator {url}",
        safety_status="SAFE_BENIGN_CANARY",
        approved=True,
        metadata={"blocked": blocked_count, "allowed": allowed_count},
    )

    return WAFSimulationReport(
        target=host,
        baseline_status=baseline_status,
        detected_waf_signals=sorted(set(detected_wafs)),
        results=results,
        rules_bypassed_count=allowed_count,
        rules_blocked_count=blocked_count,
        recommendations=recommendations,
        errors=errors,
    )
