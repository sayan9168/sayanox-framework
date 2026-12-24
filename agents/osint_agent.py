"""
Sayanox Framework - Passive Lightweight OSINT & Threat Intelligence Agent
Phone-safe, passive-only intelligence gathering for domains and IPs:
  - Domain registration & DNSSEC hygiene (RDAP/WHOIS)
  - Current DNS & Wayback archive lookup (optional)
  - Reverse DNS (PTR) & IP/ASN/Cloud Provider classification (stdlib socket + ipaddress)
  - Passive subdomain enumeration & CNAME takeover risk check

STRICT RULES: Passive-only by default, external targets require explicit `authorized=True`, rate-limited, audit logged.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from core.safety import check_target_authorization, validate_target
from core.throttle import RateLimiter
from recon.dns_archive import lookup_dns_and_archive
from recon.whois_audit import audit_domain_registration


CLOUD_IP_HINTS = {
    "amazon": "AWS / Amazon Cloud",
    "google": "Google Cloud Platform (GCP)",
    "cloudflare": "Cloudflare Edge Network",
    "microsoft": "Microsoft Azure / Cloud",
    "digitalocean": "DigitalOcean",
    "linode": "Linode / Akamai Cloud",
    "ovh": "OVHcloud",
}


def reverse_dns_lookup(ip_or_host: str) -> List[str]:
    """Perform a lightweight stdlib PTR reverse DNS lookup (zero external binaries)."""
    try:
        host, aliases, _ = socket.gethostbyaddr(ip_or_host)
        names = [host] + list(aliases)
        return sorted({n.lower() for n in names if n})
    except Exception:
        return []


def classify_ip_metadata(target: str) -> Dict[str, Any]:
    """Classify an IP or resolve domain to IPs and infer scope & PTR/cloud hints using pure stdlib."""
    valid, norm = validate_target(target)
    if not valid:
        return {"valid": False, "error": norm}

    ips: List[str] = []
    if norm in ("localhost", "localhost.localdomain", "::1"):
        ips = ["127.0.0.1"]
    else:
        try:
            ipaddress.ip_address(norm)
            ips = [norm]
        except ValueError:
            try:
                infos = socket.getaddrinfo(norm, None)
                ips = sorted({item[4][0] for item in infos if item[4]})
            except Exception:
                ips = []

    ip_details: List[Dict[str, Any]] = []
    for ip_str in ips[:6]:
        ptrs = reverse_dns_lookup(ip_str)
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            scope = "loopback" if ip_obj.is_loopback else "private_lan" if ip_obj.is_private else "public"
            ver = f"IPv{ip_obj.version}"
        except ValueError:
            scope, ver = "unknown", "unknown"
        blob = " ".join(ptrs).lower()
        cloud_hint = next((label for kw, label in CLOUD_IP_HINTS.items() if kw in blob), "Unknown / Unclassified")
        ip_details.append({
            "ip": ip_str,
            "version": ver,
            "scope": scope,
            "ptr_records": ptrs,
            "provider_hint": cloud_hint,
        })
    return {"valid": True, "target": norm, "ips": ip_details}


class OSINTAgent:
    """Phone-safe passive OSINT & infrastructure intelligence specialist agent."""

    name = "osint"
    description = "Passive OSINT Agent: WHOIS/RDAP, DNS/Wayback history, PTR/IP classification (phone-safe, passive-only)."
    cpu_cost = "low"
    ram_mb_estimate = 10.0
    phone_safe = True
    passive_only_capable = True

    def __init__(
        self,
        rate_limiter: Optional[RateLimiter] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.rate_limiter = rate_limiter or RateLimiter(min_delay=0.4)
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def gather_passive_intel(
        self,
        target: str,
        authorized: bool = False,
        allowed_targets: Optional[Sequence[str]] = None,
        include_archive: bool = True,
        http_get: Optional[Callable[..., object]] = None,
        run_fn: Optional[Callable[..., object]] = None,
    ) -> Dict[str, Any]:
        """Gather strictly passive infrastructure intelligence for an authorized target."""
        ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
        if not ok:
            return {"agent": self.name, "target": target, "allowed": False, "error": scope_msg}

        _, host = validate_target(target)
        ip_meta = classify_ip_metadata(host)

        # Only run WHOIS/RDAP on domain names (not raw IPs)
        whois_info = None
        try:
            ipaddress.ip_address(host)
        except ValueError:
            whois_res = audit_domain_registration(
                host,
                authorized=authorized,
                allowed_targets=allowed_targets,
                http_get=http_get,
                run_fn=run_fn,
                rate_limiter=self.rate_limiter,
                audit_logger=self.audit_logger,
            )
            whois_info = whois_res.__dict__

        dns_res = lookup_dns_and_archive(
            host,
            authorized=authorized,
            allowed_targets=allowed_targets,
            include_archive=include_archive,
            tool_manager=None if run_fn else None,
            run_fn=run_fn,
            http_get=http_get,
            rate_limiter=self.rate_limiter,
        )

        return {
            "agent": self.name,
            "target": host,
            "allowed": True,
            "scope": scope_msg,
            "ip_intelligence": ip_meta,
            "whois_hygiene": whois_info,
            "dns_and_archive": dns_res.__dict__,
        }
