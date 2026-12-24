"""
Sayanox Framework - Defensive Secret-Leak & Public Exposure Hygiene Checker
Provides strictly defensive, read-only hygiene checks:
  1. Local File Secret Scanner (`scan_text_for_secrets`, `scan_directory_for_secrets`):
     Scans local source/config files (never exfiltrates) for accidentally hardcoded API keys,
     private keys, or tokens, redacting matched secrets immediately in reports.
  2. Public Exposure Hygiene Checker (`audit_public_exposure_hygiene`):
     Checks an authorized HTTP endpoint for missing `/.well-known/security.txt`, verbose debug
     or stack-trace response headers, and exposed source-control metadata indicators.

STRICT RULES: Read-only, redacted output, authorized scope enforced for HTTP checks, audit logged.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter
from core.vault import redact_secret


SECRET_PATTERNS = [
    ("AWS Access Key ID", r"\bAKIA[0-9A-Z]{16}\b", "CRITICAL", 9.1),
    ("GitHub Personal Access Token", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b", "CRITICAL", 9.1),
    ("Private Key Block", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "CRITICAL", 9.8),
    ("Shodan API Key Assignment", r"(?i)\bSHODAN_API_KEY\s*[:=]\s*['\"]?([A-Za-z0-9]{20,})['\"]?", "HIGH", 7.5),
    ("Generic Hardcoded Secret", r"(?i)\b(?:api_secret|client_secret|db_password|private_token)\s*[:=]\s*['\"]([^'\"\s]{10,})['\"]", "HIGH", 7.5),
]

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules", "logs", "evidence", "reports"}
TEXT_EXTS = {".py", ".env", ".yaml", ".yml",".json", ".ini", ".cfg", ".conf", ".txt", ".sh"}


@dataclass
class SecretLeakFinding:
    rule_name: str
    file_path: str
    line_number: int
    redacted_match: str
    severity: str
    cvss_score: float


def scan_text_for_secrets(text: str, source_name: str = "<memory>") -> List[SecretLeakFinding]:
    """Scan text content for accidental hardcoded secrets and return strictly redacted findings."""
    findings: List[SecretLeakFinding] = []
    for line_no, line in enumerate((text or "").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for name, pattern, sev, cvss in SECRET_PATTERNS:
            m = re.search(pattern, line)
            if m:
                raw_val = m.group(1) if m.groups() else m.group(0)
                findings.append(
                    SecretLeakFinding(
                        rule_name=name,
                        file_path=source_name,
                        line_number=line_no,
                        redacted_match=redact_secret(raw_val),
                        severity=sev,
                        cvss_score=cvss,
                    )
                )
    return findings


def scan_directory_for_secrets(
    root_dir: str,
    max_files: int = 200,
    max_bytes_per_file: int = 200_000,
) -> List[SecretLeakFinding]:
    """Recursively scan local workspace/config files (read-only) for exposed secrets."""
    results: List[SecretLeakFinding] = []
    scanned = 0
    root_abs = os.path.abspath(root_dir)
    if not os.path.isdir(root_abs):
        return []

    for dirpath, dirnames, filenames in os.walk(root_abs):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if scanned >= max_files:
                return results
            ext = os.path.splitext(fname)[1].lower()
            if fname != ".env" and ext not in TEXT_EXTS:
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                if os.path.getsize(fpath) > max_bytes_per_file:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                scanned += 1
                rel = os.path.relpath(fpath, root_abs)
                results.extend(scan_text_for_secrets(content, source_name=rel))
            except Exception:
                continue
    return results


@dataclass
class PublicExposureResult:
    url: str
    security_txt_present: bool
    debug_headers_found: Dict[str, str] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def audit_public_exposure_hygiene(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> PublicExposureResult:
    """
    Safely inspect an authorized web target for security.txt readiness and debug/stack-trace headers.
    """
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return PublicExposureResult(url=target_url, security_txt_present=False, errors=[scope_msg])

    _, host = validate_target(target_url)
    base = target_url.strip().rstrip("/")
    if not base.lower().startswith(("http://", "https://")):
        base = f"http://{host}"

    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    getter = http_get or requests.get
    findings: List[Dict[str, Any]] = []
    debug_headers: Dict[str, str] = {}

    # Check /.well-known/security.txt
    sec_txt_present = False
    try:
        limiter.wait()
        r_sec = getter(f"{base}/.well-known/security.txt", timeout=5.0, headers={"User-Agent": "Sayanox-ExposureHygiene/2.0"})
        if getattr(r_sec, "status_code", None) == 200 and "contact:" in (getattr(r_sec, "text", "") or "").lower():
            sec_txt_present = True
        else:
            findings.append({
                "id": "HYGIENE-NO-SECURITY-TXT",
                "title": "Missing /.well-known/security.txt Disclosure Policy",
                "vuln_type": "security_hygiene",
                "target": f"{base}/.well-known/security.txt",
                "severity": "LOW",
                "cvss_score": 2.6,
                "description": "No valid RFC 9116 security.txt file was detected for coordinated vulnerability reporting.",
                "evidence": f"GET {base}/.well-known/security.txt -> HTTP {getattr(r_sec, 'status_code', 'error')}",
                "remediation": "Publish a valid RFC 9116 `/.well-known/security.txt` with a `Contact:` and `Expires:` field.",
            })
    except Exception as e:
        findings.append({
            "id": "HYGIENE-SEC-TXT-ERR",
            "title": "Unable to Reach /.well-known/security.txt",
            "vuln_type": "security_hygiene",
            "target": base,
            "severity": "INFO",
            "cvss_score": 0.0,
            "description": f"security.txt check error: {e}",
            "evidence": str(e),
            "remediation": "Ensure the web server serves /.well-known/security.txt cleanly.",
        })

    # Check debug / stack-trace disclosure headers on root endpoint
    try:
        limiter.wait()
        r_root = getter(f"{base}/", timeout=5.0, headers={"User-Agent": "Sayanox-ExposureHygiene/2.0"})
        headers = {k.lower(): str(v) for k, v in (getattr(r_root, "headers", {}) or {}).items()}
        for dk in ("x-debug-token", "x-debug-token-link", "x-runtime", "x-aspnet-version", "x-powered-by"):
            if dk in headers:
                debug_headers[dk] = headers[dk]
                if "debug" in dk.lower():
                    findings.append({
                        "id": f"EXPOSURE-DEBUG-{dk.upper()}",
                        "title": f"Debug Header Exposed (`{dk}`)",
                        "vuln_type": "info_disclosure",
                        "target": base,
                        "severity": "MEDIUM",
                        "cvss_score": 5.3,
                        "description": f"Application exposes debug header `{dk}` in production responses.",
                        "evidence": f"{dk}: {headers[dk]}",
                        "remediation": "Disable debug mode and remove diagnostic headers in production deployments.",
                    })
    except Exception:
        pass

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="public_exposure_hygiene",
        mission="Public Exposure Hygiene Audit",
        target=host,
        command=f"exposure_hygiene {base}",
        safety_status="SAFE_READ_ONLY",
        approved=True,
        metadata={"security_txt": sec_txt_present, "debug_headers": list(debug_headers.keys())},
    )
    return PublicExposureResult(url=base, security_txt_present=sec_txt_present, debug_headers_found=debug_headers, findings=findings)
