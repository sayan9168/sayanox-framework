"""
Sayanox Framework - Authorized robots.txt & Sensitive Path Disclosure Reviewer
Fetches `robots.txt` on an authorized target (read-only) and checks whether
`Disallow` / `Sitemap` directives inadvertently disclose sensitive internal paths
(`/admin`, `/backup`, `/.git`, `/staging`, `/db`, `/.env`, `/internal`, `/phpmyadmin`).

STRICT RULES: Strictly read-only single fetch of `/robots.txt` on authorized targets;
NEVER probes, brute-forces, or requests the disclosed sensitive paths themselves!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


SENSITIVE_ROBOTS_KEYWORDS = (
    "admin", "backup", "bak", ".git", ".env", "staging", "internal",
    "private", "phpmyadmin", "db", "dump", "secret", "config", "wp-admin",
)


@dataclass
class RobotsAuditResult:
    url: str
    status_code: Optional[int] = None
    disallow_entries: List[str] = field(default_factory=list)
    sitemap_urls: List[str] = field(default_factory=list)
    disclosed_sensitive_paths: List[Dict[str, str]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def parse_robots_txt(url: str, text: str) -> RobotsAuditResult:
    """Parse robots.txt text statically and flag sensitive path disclosures."""
    disallow: List[str] = []
    sitemaps: List[str] = []
    sensitive: List[Dict[str, str]] = []

    for raw in (text or "").splitlines()[:500]:
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key == "disallow" and val:
            disallow.append(val)
            low = val.lower()
            hit_kw = next((kw for kw in SENSITIVE_ROBOTS_KEYWORDS if kw in low), None)
            if hit_kw:
                sensitive.append({"path": val, "matched_keyword": hit_kw})
        elif key == "sitemap" and val:
            sitemaps.append(val)

    findings: List[Dict[str, Any]] = []
    if sensitive:
        sample = ", ".join(x["path"] for x in sensitive[:6])
        findings.append({
            "id": "ROBOTS-SENSITIVE-PATH-DISCLOSURE",
            "title": f"robots.txt Discloses {len(sensitive)} Potentially Sensitive Path(s)",
            "vuln_type": "information_disclosure",
            "target": url,
            "severity": "LOW",
            "cvss_score": 3.1,
            "description": f"`robots.txt` advertises restricted/sensitive paths (e.g. {sample}), helping attackers locate hidden endpoints.",
            "evidence": f"Disallow entries: {sample}",
            "remediation": "Do not rely on robots.txt for access control; remove sensitive path names from robots.txt and enforce authentication.",
        })

    return RobotsAuditResult(
        url=url,
        disallow_entries=disallow[:50],
        sitemap_urls=sitemaps[:20],
        disclosed_sensitive_paths=sensitive,
        findings=findings,
    )


def audit_robots_txt(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> RobotsAuditResult:
    """Safely fetch and analyze `/robots.txt` on an authorized target without probing disclosed paths."""
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return RobotsAuditResult(url=target_url, errors=[scope_msg])

    _, host = validate_target(target_url)
    base = target_url.strip()
    if not base.lower().startswith(("http://", "https://")):
        base = f"https://{host}"
    robots_url = base.rstrip("/") + "/robots.txt"

    limiter = rate_limiter or RateLimiter(min_delay=0.25)
    limiter.wait()
    getter = http_get or requests.get
    try:
        resp = getter(robots_url, timeout=4.0, allow_redirects=True, headers={"User-Agent": "Sayanox-RobotsAudit/2.0"})
        code = getattr(resp, "status_code", 200)
        text = getattr(resp, "text", "") or ""
        res = parse_robots_txt(robots_url, text)
        res.status_code = code
        (audit_logger or DEFAULT_AUDIT_LOGGER).record(
            event_type="robots_txt_audit",
            mission="Authorized robots.txt Disclosure Review",
            target=host,
            command=f"GET {robots_url}",
            safety_status="SAFE_READ_ONLY",
            approved=True,
            metadata={"status_code": code, "sensitive_disclosures": len(res.disclosed_sensitive_paths)},
        )
        return res
    except Exception as e:
        return RobotsAuditResult(url=robots_url, errors=[f"Failed to fetch robots.txt: {e}"])
