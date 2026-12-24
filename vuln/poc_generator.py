"""
Sayanox Framework - Safe PoC Generator
Generates strictly non-destructive, benign Proof-of-Concept (PoC) verification probes
for SQLi, XSS, and RCE canary detection on explicitly authorized targets.

STRICT RULES:
  - Authorized targets only (strict target validation & scope enforcement)
  - Non-destructive canary/detection payloads ONLY
  - Automatically rejects any destructive payload modifier (DROP, DELETE, reverse shell, rm -rf, etc.)
  - Never sends payloads automatically without explicit human-in-the-loop approval
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target


FORBIDDEN_POC_PATTERNS = [
    r"\b(drop\s+table|drop\s+database|truncate\s+table|delete\s+from)\b",
    r"\brm\s+-[rf]{1,2}\b",
    r"/dev/tcp/",
    r"\b(nc|ncat|netcat)\b.*-e\b",
    r"\b(curl|wget)\b[^|]*\|\s*(ba)?sh\b",
    r"\b(shutdown|reboot|mkfs|dd)\b",
]

CANARY_TOKEN = "SAYANOX_SAFE_POC_CANARY"


@dataclass
class SafePoC:
    poc_id: str
    vuln_type: str  # "sqli", "xss", "rce"
    target: str
    parameter: str
    payload: str
    expected_indicator: str
    risk_severity: str
    description: str
    remediation: str
    safety_notice: str = "NON-DESTRUCTIVE SAFE POC FOR AUTHORIZED TESTING ONLY"


def _assert_non_destructive(payload: str) -> None:
    lower = payload.lower()
    for pat in FORBIDDEN_POC_PATTERNS:
        if re.search(pat, lower, flags=re.IGNORECASE):
            raise ValueError(f"STRICT RULE VIOLATION: Destructive PoC payload rejected ({pat}).")


def generate_safe_poc(
    vuln_type: str,
    target: str,
    parameter: str = "id",
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    custom_hint: str = "",
    audit_logger: Optional[AuditLogger] = None,
    mission: str = "Safe PoC Generation",
) -> List[SafePoC]:
    """
    Generate strictly non-destructive Proof-of-Concept verification probes for SQLi, XSS, or RCE.
    """
    vtype = (vuln_type or "").strip().lower()
    if vtype not in ("sqli", "xss", "rce"):
        raise ValueError(f"Unsupported vuln_type '{vuln_type}'. Supported types: sqli, xss, rce.")

    if custom_hint:
        _assert_non_destructive(custom_hint)

    ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        raise PermissionError(scope_msg)

    _, host = validate_target(target)
    safe_param = re.sub(r"[^a-zA-Z0-9_-]", "", parameter or "id") or "id"
    audit = audit_logger or DEFAULT_AUDIT_LOGGER

    pocs: List[SafePoC] = []
    if vtype == "sqli":
        pocs = [
            SafePoC(
                poc_id="poc-sqli-error-canary",
                vuln_type="sqli",
                target=host,
                parameter=safe_param,
                payload="'",
                expected_indicator="Database syntax error message or HTTP 500 anomaly",
                risk_severity="HIGH",
                description="Benign single-quote syntax probe to detect unparameterized SQL queries without modifying data.",
                remediation="Use parameterized queries / prepared statements and strict input validation.",
            ),
            SafePoC(
                poc_id="poc-sqli-bool-true",
                vuln_type="sqli",
                target=host,
                parameter=safe_param,
                payload="' AND '1'='1",
                expected_indicator="Baseline/normal response compared against false-condition control",
                risk_severity="HIGH",
                description="Non-destructive boolean-true canary condition for blind SQLi verification.",
                remediation="Use parameterized queries / prepared statements and least-privilege DB accounts.",
            ),
            SafePoC(
                poc_id="poc-sqli-bool-false",
                vuln_type="sqli",
                target=host,
                parameter=safe_param,
                payload="' AND '1'='2",
                expected_indicator="Distinct response difference vs boolean-true confirms SQL evaluation",
                risk_severity="HIGH",
                description="Non-destructive boolean-false control pair for blind SQLi confirmation.",
                remediation="Use parameterized queries / prepared statements and least-privilege DB accounts.",
            ),
        ]
    elif vtype == "xss":
        pocs = [
            SafePoC(
                poc_id="poc-xss-tag-canary",
                vuln_type="xss",
                target=host,
                parameter=safe_param,
                payload=f"<sayanox-xss-canary>{CANARY_TOKEN}</sayanox-xss-canary>",
                expected_indicator=f"Unescaped <sayanox-xss-canary>{CANARY_TOKEN}</sayanox-xss-canary> reflected in HTML response",
                risk_severity="MEDIUM",
                description="Harmless custom-tag reflection canary verifying lack of HTML output encoding (no script execution).",
                remediation="Apply context-aware output encoding and enforce a strict Content-Security-Policy (CSP).",
            ),
            SafePoC(
                poc_id="poc-xss-attr-break",
                vuln_type="xss",
                target=host,
                parameter=safe_param,
                payload=f'\"><sayanox-xss-canary data-check="{CANARY_TOKEN}">',
                expected_indicator="Unescaped attribute breakout canary reflected in DOM context",
                risk_severity="MEDIUM",
                description="Harmless attribute-context reflection canary to verify HTML attribute encoding.",
                remediation="HTML-encode attribute values and validate expected input format.",
            ),
        ]
    elif vtype == "rce":
        pocs = [
            SafePoC(
                poc_id="poc-rce-echo-semicolon",
                vuln_type="rce",
                target=host,
                parameter=safe_param,
                payload=f"; echo {CANARY_TOKEN}",
                expected_indicator=f"Exact benign canary string '{CANARY_TOKEN}' appears in command output",
                risk_severity="CRITICAL",
                description="Benign command-injection echo canary confirming shell invocation without executing harmful commands.",
                remediation="Avoid invoking OS shells with user input; use safe language APIs and strict allowlists.",
            ),
            SafePoC(
                poc_id="poc-rce-echo-pipe",
                vuln_type="rce",
                target=host,
                parameter=safe_param,
                payload=f"| echo {CANARY_TOKEN}",
                expected_indicator=f"Exact benign canary string '{CANARY_TOKEN}' appears in output",
                risk_severity="CRITICAL",
                description="Benign piped echo canary verifying OS command execution in authorized lab verification.",
                remediation="Eliminate shell=True calls, enforce strict input allowlists, and run services with least privilege.",
            ),
        ]

    for p in pocs:
        _assert_non_destructive(p.payload)

    audit.record(
        event_type="safe_poc_generated",
        mission=mission,
        target=host,
        command=f"generate_safe_poc({vtype}, param={safe_param})",
        safety_status="SAFE_NON_DESTRUCTIVE",
        approved=True,
        metadata={"count": len(pocs), "vuln_type": vtype, "scope": scope_msg},
    )
    return pocs
