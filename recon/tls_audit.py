"""
Sayanox Framework - TLS / SSL Certificate & Cipher Hygiene Auditor
Safely inspects authorized HTTPS/TLS endpoints for certificate expiration,
self-signed certificates, SAN coverage, and deprecated TLS protocol versions (TLS 1.0 / 1.1).
Purely read-only inspection using Python stdlib `ssl`/`socket` with injectable connector for testing.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter


DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


@dataclass
class TLSAuditResult:
    host: str
    port: int
    tls_available: bool
    protocol_version: str = ""
    cipher_name: str = ""
    cert_subject: str = ""
    cert_issuer: str = ""
    san_hosts: List[str] = field(default_factory=list)
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    is_expired: bool = False
    is_self_signed: bool = False
    deprecated_protocol: bool = False
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _flatten_cert_dn(dn_tuples: Any) -> str:
    if not dn_tuples:
        return ""
    parts = []
    for rdn in dn_tuples:
        for item in rdn:
            if isinstance(item, tuple) and len(item) >= 2:
                parts.append(f"{item[0]}={item[1]}")
    return ", ".join(parts)


def parse_san_entries(cert_dict: Dict[str, Any]) -> List[str]:
    sans: List[str] = []
    for item in cert_dict.get("subjectAltName", []) or []:
        if isinstance(item, tuple) and len(item) == 2 and item[0].lower() in ("dns", "ip address"):
            sans.append(str(item[1]).lower())
    return sans


def evaluate_tls_certificate(
    host: str,
    port: int,
    protocol_version: str,
    cipher_name: str,
    cert_dict: Dict[str, Any],
    now: Optional[datetime] = None,
) -> TLSAuditResult:
    """Analyze parsed TLS session & certificate metadata and produce defensive security findings."""
    cur_time = now or datetime.now(timezone.utc)
    subject = _flatten_cert_dn(cert_dict.get("subject"))
    issuer = _flatten_cert_dn(cert_dict.get("issuer"))
    sans = parse_san_entries(cert_dict)
    not_after_raw = cert_dict.get("notAfter", "")

    days_left: Optional[int] = None
    is_expired = False
    if not_after_raw:
        try:
            # OpenSSL ASN.1 format: 'Jun 15 12:00:00 2027 GMT'
            dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = int((dt - cur_time).total_seconds() // 86400)
            is_expired = days_left < 0
        except Exception:
            try:
                dt = datetime.fromisoformat(str(not_after_raw).replace("Z", "+00:00"))
                days_left = int((dt - cur_time).total_seconds() // 86400)
                is_expired = days_left < 0
            except Exception:
                pass

    is_self_signed = bool(subject and issuer and subject == issuer)
    deprecated = any(d.lower() == (protocol_version or "").strip().lower() for d in DEPRECATED_PROTOCOLS)

    findings: List[Dict[str, Any]] = []
    target_label = f"{host}:{port}"

    if is_expired:
        findings.append({
            "id": f"TLS-EXP-{host}",
            "title": "Expired TLS/SSL Certificate",
            "vuln_type": "tls_expired",
            "target": target_label,
            "severity": "HIGH",
            "cvss_score": 7.4,
            "description": f"TLS certificate expired {abs(days_left or 0)} day(s) ago ({not_after_raw}).",
            "evidence": f"notAfter={not_after_raw}, days_until_expiry={days_left}",
            "remediation": "Renew and deploy a valid certificate from a trusted Certificate Authority (or Let's Encrypt ACME).",
        })
    elif days_left is not None and days_left <= 21:
        findings.append({
            "id": f"TLS-SOON-{host}",
            "title": "TLS/SSL Certificate Expiring Soon",
            "vuln_type": "tls_expiring_soon",
            "target": target_label,
            "severity": "MEDIUM",
            "cvss_score": 5.3,
            "description": f"TLS certificate expires in {days_left} day(s) ({not_after_raw}).",
            "evidence": f"notAfter={not_after_raw}, days_until_expiry={days_left}",
            "remediation": "Renew certificate ahead of expiration and automate renewal.",
        })

    if is_self_signed:
        findings.append({
            "id": f"TLS-SELF-{host}",
            "title": "Self-Signed TLS/SSL Certificate",
            "vuln_type": "tls_self_signed",
            "target": target_label,
            "severity": "MEDIUM",
            "cvss_score": 5.9,
            "description": "Server presents a self-signed certificate (subject matches issuer), preventing chain-of-trust verification.",
            "evidence": f"subject={subject}; issuer={issuer}",
            "remediation": "Deploy a certificate signed by a trusted internal/public CA.",
        })

    if deprecated:
        findings.append({
            "id": f"TLS-DEP-{host}",
            "title": f"Deprecated TLS Protocol Negotiated ({protocol_version})",
            "vuln_type": "weak_tls_protocol",
            "target": target_label,
            "severity": "HIGH",
            "cvss_score": 7.5,
            "description": f"Endpoint negotiated deprecated protocol {protocol_version}.",
            "evidence": f"protocol={protocol_version}, cipher={cipher_name}",
            "remediation": "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 with modern cipher suites.",
        })

    return TLSAuditResult(
        host=host,
        port=port,
        tls_available=True,
        protocol_version=protocol_version,
        cipher_name=cipher_name,
        cert_subject=subject,
        cert_issuer=issuer,
        san_hosts=sans,
        not_after=str(not_after_raw) if not_after_raw else None,
        days_until_expiry=days_left,
        is_expired=is_expired,
        is_self_signed=is_self_signed,
        deprecated_protocol=deprecated,
        findings=findings,
    )


def _default_tls_probe(host: str, port: int, timeout: float) -> Tuple[str, str, Dict[str, Any]]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            proto = ssock.version() or ""
            cipher_info = ssock.cipher()
            cipher_name = cipher_info[0] if cipher_info else ""
            cert = ssock.getpeercert() or {}
            return proto, cipher_name, cert


def audit_tls(
    target: str,
    port: Optional[int] = None,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    timeout: float = 6.0,
    tls_probe_fn: Optional[Callable[[str, int, float], Tuple[str, str, Dict[str, Any]]]] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> TLSAuditResult:
    """
    Perform a safe, read-only TLS/SSL certificate and protocol audit on an authorized target.
    """
    ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return TLSAuditResult(host=target, port=port or 443, tls_available=False, errors=[scope_msg])

    _, host = validate_target(target)
    resolved_port = port or (443 if not target.lower().startswith("http://") or target.lower().startswith("https://") else 80)
    if target.lower().startswith("http://") and port is None:
        return TLSAuditResult(
            host=host,
            port=resolved_port,
            tls_available=False,
            errors=["Target uses plain http:// (TLS not enabled)."],
        )

    limiter = rate_limiter or RateLimiter(min_delay=0.2)
    limiter.wait()
    prober = tls_probe_fn or _default_tls_probe
    try:
        proto, cipher_name, cert_dict = prober(host, resolved_port, timeout)
        return evaluate_tls_certificate(host, resolved_port, proto, cipher_name, cert_dict)
    except Exception as e:
        return TLSAuditResult(host=host, port=resolved_port, tls_available=False, errors=[f"TLS inspection failed: {e}"])
