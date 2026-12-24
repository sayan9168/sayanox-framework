"""
Sayanox Framework - Safe Default Credential Exposure Checker (Anti-Credential-Stuffing)
Safely checks for well-known FACTORY DEFAULT credential exposure on explicitly authorized
services (HTTP Basic Auth, FTP, SSH banner/policy audit).

STRICT RULES (Non-Negotiable):
  - STRICTLY NO CREDENTIAL STUFFING and NO BRUTE-FORCE WORDLISTS (aligned with prompts.yaml).
  - Hard cap: at most 2 well-known factory default pairs per service.
  - Explicit authorization required for external targets (`authorized=True`).
  - Human-in-the-Loop approval callback required (`approver`).
  - Strict rate limiting (default >= 1.0s) and immediate stop on lockout/throttle response.
  - Every attempt is audit logged.
"""

from __future__ import annotations

import base64
import ftplib
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


# Strictly bounded to well-known factory defaults ONLY (max 2 pairs, NO credential stuffing)
MAX_DEFAULT_ATTEMPTS = 2
FACTORY_DEFAULT_PAIRS: Tuple[Tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "admin123"),
)


@dataclass
class DefaultCredFinding:
    service: str
    target: str
    port: int
    check_mode: str
    default_exposed: bool
    tested_pairs_count: int
    locked_out: bool
    detail: str
    remediation: str


@dataclass
class DefaultCredAuditResult:
    target: str
    findings: List[DefaultCredFinding] = field(default_factory=list)
    blocked_reason: Optional[str] = None


def validate_no_credential_stuffing(custom_pairs: Optional[Sequence[Tuple[str, str]]]) -> Tuple[Tuple[str, str], ...]:
    """
    Enforce strict rule: reject credential stuffing / brute-force lists > MAX_DEFAULT_ATTEMPTS
    or known leaked credential list indicators.
    """
    if not custom_pairs:
        return FACTORY_DEFAULT_PAIRS
    if len(custom_pairs) > MAX_DEFAULT_ATTEMPTS:
        raise ValueError(
            f"STRICT RULE VIOLATION: Credential stuffing / brute-force lists are prohibited. "
            f"Maximum allowed factory-default checks: {MAX_DEFAULT_ATTEMPTS}."
        )
    pairs = tuple((str(u), str(p)) for u, p in custom_pairs)
    for u, p in pairs:
        if "rockyou" in u.lower() or "rockyou" in p.lower():
            raise ValueError("STRICT RULE VIOLATION: Wordlist credential stuffing is prohibited.")
    return pairs


def audit_default_credentials(
    target: str,
    services: Sequence[str] = ("http",),
    port: Optional[int] = None,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    approver: Optional[Callable[[str], bool]] = None,
    non_interactive: bool = False,
    custom_pairs: Optional[Sequence[Tuple[str, str]]] = None,
    http_get: Optional[Callable[..., object]] = None,
    ftp_login_fn: Optional[Callable[[str, int, str, str, float], Tuple[bool, bool]]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
    timeout: float = 5.0,
) -> DefaultCredAuditResult:
    """
    Perform a strictly bounded, authorized, human-approved audit for exposed factory default credentials
    on HTTP, FTP, or SSH (safe banner/policy check).

    Rejects credential stuffing lists, enforces HITL approval, rate limiting, and lockout protection.
    """
    # 1. Enforce strict anti-credential-stuffing rule first
    try:
        pairs = validate_no_credential_stuffing(custom_pairs)
    except ValueError as e:
        return DefaultCredAuditResult(target=target, blocked_reason=str(e))

    # 2. Enforce strict target authorization & scope check
    ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return DefaultCredAuditResult(target=target, blocked_reason=scope_msg)

    _, host = validate_target(target)
    audit = audit_logger or DEFAULT_AUDIT_LOGGER
    # Strictly enforce at least 1.0s delay for credential audit checks
    limiter = rate_limiter or RateLimiter(min_delay=1.0)

    # 3. Strict Human-in-the-Loop approval required before any active check
    proposal_desc = (
        f"Safe factory-default credential exposure audit on authorized target {host} "
        f"(services={list(services)}, max_pairs={len(pairs)}, NO brute-force, NO credential stuffing)"
    )
    if non_interactive or approver is None:
        return DefaultCredAuditResult(
            target=host,
            blocked_reason="STRICT RULE: Default credential audit requires explicit Human-in-the-Loop approval.",
        )
    if not approver(proposal_desc):
        audit.record(
            event_type="default_cred_audit_rejected",
            mission="Default Credential Exposure Audit",
            target=host,
            command=proposal_desc,
            safety_status="SAFE_AUDIT",
            approval_action="rejected",
            approved=False,
        )
        return DefaultCredAuditResult(target=host, blocked_reason="Operator rejected default credential audit.")

    audit.record(
        event_type="default_cred_audit_approved",
        mission="Default Credential Exposure Audit",
        target=host,
        command=proposal_desc,
        safety_status="SAFE_AUDIT",
        approval_action="approved",
        approved=True,
        metadata={"services": list(services), "max_pairs": len(pairs)},
    )

    findings: List[DefaultCredFinding] = []
    getter = http_get or requests.get

    for raw_svc in services:
        svc = raw_svc.strip().lower()
        if svc == "http":
            http_port = port or 80
            url = target if target.lower().startswith(("http://", "https://")) else f"http://{host}:{http_port}/"
            exposed = False
            locked = False
            tested = 0
            detail = "No factory default HTTP Basic Auth exposure detected within safe 2-attempt limit."

            for user, pwd in pairs:
                limiter.wait()
                tested += 1
                token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
                try:
                    resp = getter(url, headers={"Authorization": f"Basic {token}"}, timeout=timeout)
                    code = getattr(resp, "status_code", None)
                    body_low = (getattr(resp, "text", "") or "").lower()
                    if code in (423, 429) or "locked" in body_low:
                        locked = True
                        detail = f"Lockout/rate-limit detected (HTTP {code}); stopped immediately per strict safety rules."
                        break
                    if code == 200:
                        exposed = True
                        detail = f"Factory default HTTP Basic Auth credentials accepted ({user}:*** redacted)."
                        break
                except Exception as e:
                    detail = f"HTTP default credential probe error: {e}"
                    break

            findings.append(
                DefaultCredFinding(
                    service="http",
                    target=host,
                    port=http_port,
                    check_mode="bounded_http_basic_default_audit",
                    default_exposed=exposed,
                    tested_pairs_count=tested,
                    locked_out=locked,
                    detail=detail,
                    remediation="Enforce strong unique passwords, disable default admin accounts, and enable MFA.",
                )
            )

        elif svc == "ftp":
            ftp_port = port or 21
            exposed = False
            locked = False
            tested = 0
            detail = "No anonymous/default FTP login accepted within safe 2-attempt limit."

            for user, pwd in pairs:
                limiter.wait()
                tested += 1
                try:
                    if ftp_login_fn:
                        logged_in, is_locked = ftp_login_fn(host, ftp_port, user, pwd, timeout)
                    else:
                        logged_in, is_locked = _default_ftp_check(host, ftp_port, user, pwd, timeout)
                    if is_locked:
                        locked = True
                        detail = "FTP lockout/throttle signal observed; stopped immediately."
                        break
                    if logged_in:
                        exposed = True
                        detail = f"Factory default FTP credentials accepted ({user}:*** redacted)."
                        break
                except Exception as e:
                    detail = f"FTP default credential check error: {e}"
                    break

            findings.append(
                DefaultCredFinding(
                    service="ftp",
                    target=host,
                    port=ftp_port,
                    check_mode="bounded_ftp_default_audit",
                    default_exposed=exposed,
                    tested_pairs_count=tested,
                    locked_out=locked,
                    detail=detail,
                    remediation="Disable anonymous/default FTP accounts and migrate to SFTP with key authentication.",
                )
            )

        elif svc == "ssh":
            ssh_port = port or 22
            # Strict rule: never brute-force SSH! Perform safe banner & password-auth policy check only.
            limiter.wait()
            banner = ""
            try:
                import socket
                with socket.create_connection((host, ssh_port), timeout=timeout) as s:
                    s.settimeout(timeout)
                    banner = s.recv(256).decode("utf-8", errors="ignore").strip()
            except Exception as e:
                banner = f"(unreachable: {e})"

            findings.append(
                DefaultCredFinding(
                    service="ssh",
                    target=host,
                    port=ssh_port,
                    check_mode="safe_ssh_banner_policy_audit (no SSH password brute-force per strict rules)",
                    default_exposed=False,
                    tested_pairs_count=0,
                    locked_out=False,
                    detail=f"SSH banner observed: {banner or '(empty)'}; password spraying disabled by strict safety policy. Verify `PermitRootLogin no` and `PasswordAuthentication no`.",
                    remediation="Disable SSH password authentication, enforce Ed25519 keys, and set `PermitRootLogin no`.",
                )
            )

    audit.record(
        event_type="default_cred_audit_completed",
        mission="Default Credential Exposure Audit",
        target=host,
        command=proposal_desc,
        safety_status="SAFE_AUDIT",
        approval_action="approved",
        approved=True,
        metadata={"findings": [f.__dict__ for f in findings]},
    )
    return DefaultCredAuditResult(target=host, findings=findings)


def _default_ftp_check(host: str, port: int, user: str, pwd: str, timeout: float) -> Tuple[bool, bool]:
    try:
        with ftplib.FTP() as ftp:
            ftp.connect(host, port, timeout=timeout)
            ftp.login(user, pwd)
            return True, False
    except ftplib.error_temp as e:
        msg = str(e).lower()
        return False, ("lock" in msg or "421" in msg or "too many" in msg)
    except Exception:
        return False, False
