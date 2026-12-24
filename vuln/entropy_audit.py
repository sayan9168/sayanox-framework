"""
Sayanox Framework - Offline Secret & Password Entropy Auditor (Zero-Leak, Redacted)
Computes Shannon entropy (bits), estimated brute-force resistance rating, and pattern
weaknesses locally without ever storing or printing the raw input secret in full.
Designed for security hygiene and Coding Agent reviews on Termux phones.
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List


COMMON_WEAK_WORDS = ("password", "admin", "welcome", "qwerty", "letmein", "123456", "changeme", "secret", "sayanox")


@dataclass
class EntropyAuditResult:
    redacted_preview: str
    length: int
    shannon_entropy_bits: float
    charset_pool_size: int
    estimated_entropy_bits: float
    grade: str  # WEAK, FAIR, STRONG, VERY_STRONG
    weaknesses: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


def _redact(text: str) -> str:
    n = len(text)
    if n <= 4:
        return "*" * max(n, 1)
    return text[0] + ("*" * min(n - 2, 12)) + text[-1]


def _shannon_entropy_bits(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(s)
    ent = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(ent * total, 2)


def audit_secret_entropy(secret: str) -> EntropyAuditResult:
    """Evaluate local entropy & hygiene of a secret/password without exposing plaintext."""
    val = secret or ""
    if not val:
        return EntropyAuditResult(
            redacted_preview="",
            length=0,
            shannon_entropy_bits=0.0,
            charset_pool_size=0,
            estimated_entropy_bits=0.0,
            grade="WEAK",
            weaknesses=["Empty secret/password."],
            recommendations=["Generate a random 16+ character secret via `openssl rand -base64 24`."],
        )

    has_lower = bool(re.search(r"[a-z]", val))
    has_upper = bool(re.search(r"[A-Z]", val))
    has_digit = bool(re.search(r"[0-9]", val))
    has_sym = bool(re.search(r"[^a-zA-Z0-9]", val))

    pool = (26 if has_lower else 0) + (26 if has_upper else 0) + (10 if has_digit else 0) + (32 if has_sym else 0)
    est_bits = round(len(val) * math.log2(max(pool, 1)), 2)
    shannon_bits = _shannon_entropy_bits(val)

    weaknesses = []
    recommendations = []
    low = val.lower()
    if len(val) < 12:
        weaknesses.append("Length under 12 characters.")
        recommendations.append("Use at least 16 characters (or 4+ random words).")
    if not (has_lower and (has_upper or has_sym or has_digit)):
        weaknesses.append("Low character-set variety (single character class).")
        recommendations.append("Mix uppercase, lowercase, digits, and symbols — or use a 24+ char random API key.")
    if any(w in low for w in COMMON_WEAK_WORDS):
        weaknesses.append("Contains common/guessable dictionary word.")
        recommendations.append("Avoid common words or project names in secrets.")
    if len(set(val)) <= max(2, len(val) // 3):
        weaknesses.append("High character repetition.")
        recommendations.append("Use cryptographically random generation (`secrets.token_urlsafe(24)`).")

    effective_bits = min(est_bits, shannon_bits * 1.5) if weaknesses else est_bits
    if effective_bits < 45 or len(val) < 8:
        grade = "WEAK"
    elif effective_bits < 65 or weaknesses:
        grade = "FAIR"
    elif effective_bits < 90:
        grade = "STRONG"
    else:
        grade = "VERY_STRONG"

    return EntropyAuditResult(
        redacted_preview=_redact(val),
        length=len(val),
        shannon_entropy_bits=shannon_bits,
        charset_pool_size=pool,
        estimated_entropy_bits=est_bits,
        grade=grade,
        weaknesses=weaknesses,
        recommendations=recommendations,
    )


def audit_file_secrets_entropy(file_path: str, max_lines: int = 400) -> Dict[str, object]:
    """Scan a local .env or config file (read-only) and report redacted entropy scores for secret lines."""
    if not os.path.isfile(file_path):
        return {"ok": False, "error": f"File not found: {file_path}"}
    results = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for ln_no, raw in enumerate(f, 1):
                if ln_no > max_lines:
                    break
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k_up = k.strip().upper()
                if any(tok in k_up for tok in ("SECRET", "PASSWORD", "PASS", "KEY", "TOKEN")):
                    val = v.strip().strip('"').strip("'")
                    res = audit_secret_entropy(val)
                    results.append({"line": ln_no, "key": k_up, **res.__dict__})
        return {"ok": True, "file_path": file_path, "checked_secrets": len(results), "results": results}
    except Exception as e:
        return {"ok": False, "error": str(e)}
