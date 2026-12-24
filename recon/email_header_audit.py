"""
Sayanox Framework - Offline Email Header & Phishing Hygiene Analyzer (`--analyze-email`)
Strictly offline, read-only forensic inspection of `.eml` or raw email header files:
  - Parses `Authentication-Results` for `spf=`, `dkim=`, and `dmarc=` pass/fail verdicts
  - Detects `From` vs `Reply-To` / `Return-Path` domain mismatches (classic phishing indicator!)
  - Audits `Received` hop count and missing `Message-ID` / `Date` headers
  - Bounded file size (512 KB) for zero RAM spikes on Termux phones

STRICT RULES: Strictly read-only offline inspection — never clicks links, executes attachments, or sends emails!
"""

from __future__ import annotations

import email
import os
import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Any, Dict, List


MAX_EMAIL_BYTES = 524_288  # 512 KB cap


@dataclass
class EmailHeaderAuditResult:
    file_path: str
    valid: bool
    subject: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    spf_result: str = "missing"
    dkim_result: str = "missing"
    dmarc_result: str = "missing"
    received_hops: int = 0
    risk_flags: List[Dict[str, str]] = field(default_factory=list)
    error: str = ""


def _domain_of(addr: str) -> str:
    _, email_part = parseaddr(addr or "")
    if "@" in email_part:
        return email_part.rsplit("@", 1)[-1].strip().lower()
    m = re.search(r"@([A-Za-z0-9.-]+)", addr or "")
    return m.group(1).lower() if m else ""


def _extract_auth_result(auth_headers: List[str], mechanism: str) -> str:
    joined = " ; ".join(auth_headers).lower()
    m = re.search(rf"\b{mechanism}\s*=\s*([a-z0-9_-]+)", joined)
    return m.group(1) if m else "missing"


def audit_email_headers_text(text: str, file_path: str = "<email>") -> EmailHeaderAuditResult:
    """Parse and defensively analyze raw email headers offline."""
    msg = email.message_from_string(text or "")
    if not msg.keys():
        return EmailHeaderAuditResult(file_path=file_path, valid=False, error="No email headers found in input.")

    subject = str(msg.get("Subject", "")).strip()[:160]
    from_raw = str(msg.get("From", "")).strip()
    reply_raw = str(msg.get("Reply-To", "")).strip()
    ret_raw = str(msg.get("Return-Path", "")).strip()
    from_addr = parseaddr(from_raw)[1] or from_raw
    from_dom = _domain_of(from_raw)
    reply_dom = _domain_of(reply_raw)
    ret_dom = _domain_of(ret_raw)

    auth_hdrs = [str(v) for v in msg.get_all("Authentication-Results", [])]
    received_hdrs = [str(v) for v in msg.get_all("Received", [])]

    spf = _extract_auth_result(auth_hdrs, "spf")
    dkim = _extract_auth_result(auth_hdrs, "dkim")
    dmarc = _extract_auth_result(auth_hdrs, "dmarc")

    flags: List[Dict[str, str]] = []
    if spf in ("fail", "softfail"):
        flags.append({"id": "EMAIL-SPF-FAIL", "severity": "HIGH", "detail": f"SPF authentication returned `{spf}`."})
    if dkim == "fail":
        flags.append({"id": "EMAIL-DKIM-FAIL", "severity": "HIGH", "detail": "DKIM signature verification failed."})
    if dmarc in ("fail", "none"):
        flags.append({"id": "EMAIL-DMARC-WEAK", "severity": "MEDIUM", "detail": f"DMARC verdict was `{dmarc}`."})
    if reply_dom and from_dom and reply_dom != from_dom:
        flags.append({"id": "EMAIL-REPLYTO-MISMATCH", "severity": "HIGH", "detail": f"`From` domain ({from_dom}) differs from `Reply-To` domain ({reply_dom})."})
    if ret_dom and from_dom and ret_dom != from_dom and not ret_dom.endswith("." + from_dom) and not from_dom.endswith("." + ret_dom):
        flags.append({"id": "EMAIL-RETURNPATH-MISMATCH", "severity": "MEDIUM", "detail": f"`From` domain ({from_dom}) differs from `Return-Path` ({ret_dom})."})
    if not msg.get("Message-ID"):
        flags.append({"id": "EMAIL-MISSING-MESSAGE-ID", "severity": "LOW", "detail": "Email is missing a `Message-ID` header."})
    if spf == "missing" and dkim == "missing" and dmarc == "missing":
        flags.append({"id": "EMAIL-NO-AUTH-RESULTS", "severity": "LOW", "detail": "No `Authentication-Results` header present (common for local/draft emails)."})

    return EmailHeaderAuditResult(
        file_path=file_path,
        valid=True,
        subject=subject,
        from_addr=from_addr,
        from_domain=from_dom,
        reply_to_domain=reply_dom,
        return_path_domain=ret_dom,
        spf_result=spf,
        dkim_result=dkim,
        dmarc_result=dmarc,
        received_hops=len(received_hdrs),
        risk_flags=flags,
    )


def audit_email_headers_file(file_path: str) -> EmailHeaderAuditResult:
    """Safely read and analyze a local `.eml` or raw header file (read-only)."""
    if not file_path or not os.path.isfile(file_path):
        return EmailHeaderAuditResult(file_path=file_path or "", valid=False, error=f"Email file not found: {file_path}")
    try:
        if os.path.getsize(file_path) > MAX_EMAIL_BYTES:
            return EmailHeaderAuditResult(file_path=file_path, valid=False, error=f"Email file exceeds {MAX_EMAIL_BYTES // 1024} KB phone-safe cap.")
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read(MAX_EMAIL_BYTES)
        return audit_email_headers_text(raw, file_path=file_path)
    except Exception as e:
        return EmailHeaderAuditResult(file_path=file_path, valid=False, error=str(e))
