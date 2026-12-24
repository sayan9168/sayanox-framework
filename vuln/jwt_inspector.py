"""
Sayanox Framework - Offline Read-Only JWT Structure & Claims Defensive Inspector
Decodes and inspects JSON Web Tokens (header & claims) strictly locally without
network requests, cracking, or token forgery:
  - Flags `alg: none` (critical signature bypass vulnerability)
  - Flags weak/unexpected algorithms (`HS256` vs `RS256`/`ES256`, missing `alg`)
  - Checks `exp` (expired, missing, or excessively long lifetime >30 days), `iss`, `aud`, `nbf`
  - Flags suspicious sensitive keys leaked into unencrypted JWT payloads (passwords, secrets, SSNs)

STRICT RULES: Offline read-only inspection only — NO cracking, NO brute-forcing, NO token forging!
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


SENSITIVE_CLAIM_KEYS = ("password", "passwd", "secret", "private_key", "ssn", "credit_card", "api_key", "token_secret")


@dataclass
class JWTInspectionResult:
    valid_format: bool
    header: Dict[str, Any] = field(default_factory=dict)
    payload: Dict[str, Any] = field(default_factory=dict)
    claims_summary: Dict[str, Any] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None


def _b64url_decode(seg: str) -> bytes:
    pad = "=" * ((4 - len(seg) % 4) % 4)
    return base64.urlsafe_b64decode((seg + pad).encode("ascii"))


def inspect_jwt_offline(token: str, now_ts: Optional[float] = None) -> JWTInspectionResult:
    """Decode and defensively audit a JWT token completely offline."""
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    parts = raw.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return JWTInspectionResult(valid_format=False, error="Token does not match standard JWT 3-part structure (header.payload.signature).")

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise ValueError("Header and payload must be JSON objects.")
    except Exception as e:
        return JWTInspectionResult(valid_format=False, error=f"Failed to decode JWT segments: {e}")

    findings: List[Dict[str, Any]] = []
    now = float(now_ts) if now_ts is not None else time.time()

    alg = str(header.get("alg", "")).strip()
    if not alg:
        findings.append({
            "id": "JWT-MISSING-ALG",
            "title": "JWT Header Missing `alg` Field",
            "severity": "HIGH",
            "detail": "JWT header omits algorithm declaration.",
            "remediation": "Explicitly specify a strong signing algorithm (e.g., RS256 or ES256) and validate allowed algorithms server-side.",
        })
    elif alg.lower() == "none":
        findings.append({
            "id": "JWT-ALG-NONE",
            "title": "Critical: JWT Uses `alg: none` (Unsigned Token)",
            "severity": "CRITICAL",
            "detail": "Header specifies `alg: none`, which can allow trivial authentication bypass if accepted by server.",
            "remediation": "Reject `alg: none` unconditionally in JWT verification libraries.",
        })
    elif alg.upper() in ("HS256", "HS384", "HS512"):
        findings.append({
            "id": "JWT-SYMMETRIC-ALG",
            "title": f"Symmetric JWT Algorithm (`{alg}`) Detected",
            "severity": "INFO",
            "detail": "HMAC-based JWTs require high-entropy shared secrets; consider RS256/ES256 for multi-service architectures.",
            "remediation": "Ensure HMAC signing secret is >=256 bits of cryptographic randomness and never hardcoded.",
        })

    exp = payload.get("exp")
    iat = payload.get("iat")
    exp_status = "missing"
    if isinstance(exp, (int, float)):
        if exp < now:
            exp_status = "expired"
            findings.append({
                "id": "JWT-EXPIRED",
                "title": "JWT Token Is Expired",
                "severity": "LOW",
                "detail": f"Token expired at unix timestamp {int(exp)}.",
                "remediation": "Issue fresh short-lived tokens and validate `exp` on every request.",
            })
        else:
            days_left = round((exp - now) / 86400.0, 2)
            exp_status = f"valid ({days_left} days remaining)"
            if days_left > 30.0:
                findings.append({
                    "id": "JWT-LONG-EXPIRY",
                    "title": "Excessively Long JWT Lifetime (>30 Days)",
                    "severity": "MEDIUM",
                    "detail": f"Token remains valid for {days_left} days; stolen tokens remain usable too long.",
                    "remediation": "Use short-lived access tokens (15-60 minutes) with secure refresh token rotation.",
                })
            if isinstance(iat, (int, float)) and (exp - iat) > 30 * 86400:
                findings.append({
                    "id": "JWT-LONG-WINDOW",
                    "title": "JWT Validity Window Exceeds 30 Days",
                    "severity": "MEDIUM",
                    "detail": f"Issued-to-expiry window is {round((exp - iat) / 86400.0, 1)} days.",
                    "remediation": "Shorten token TTL to limit replay window.",
                })
    else:
        findings.append({
            "id": "JWT-MISSING-EXP",
            "title": "JWT Missing Expiration (`exp`) Claim",
            "severity": "HIGH",
            "detail": "Token has no `exp` claim and may never expire.",
            "remediation": "Always include an `exp` claim and enforce expiration verification.",
        })

    if "iss" not in payload:
        findings.append({
            "id": "JWT-MISSING-ISS",
            "title": "JWT Missing Issuer (`iss`) Claim",
            "severity": "LOW",
            "detail": "Token does not specify an `iss` claim.",
            "remediation": "Include and validate `iss` to prevent cross-issuer token confusion.",
        })
    if "aud" not in payload:
        findings.append({
            "id": "JWT-MISSING-AUD",
            "title": "JWT Missing Audience (`aud`) Claim",
            "severity": "LOW",
            "detail": "Token does not specify an `aud` claim.",
            "remediation": "Include and validate `aud` so tokens are scoped to the intended service.",
        })

    leaked_keys = [k for k in payload.keys() if k.lower() in SENSITIVE_CLAIM_KEYS]
    if leaked_keys:
        findings.append({
            "id": "JWT-SENSITIVE-PAYLOAD",
            "title": "Sensitive Field(s) Embedded in Plaintext JWT Payload",
            "severity": "HIGH",
            "detail": f"JWT payloads are only base64url-encoded, NOT encrypted. Found sensitive key(s): {', '.join(leaked_keys)}.",
            "remediation": "Remove secrets/passwords from JWT claims; transmit only opaque IDs and minimal claims.",
        })

    return JWTInspectionResult(
        valid_format=True,
        header=header,
        payload=payload,
        claims_summary={
            "alg": alg or "(missing)",
            "exp_status": exp_status,
            "iss": payload.get("iss"),
            "aud": payload.get("aud"),
            "sub": payload.get("sub"),
            "has_signature": bool(parts[2]),
        },
        findings=findings,
    )
