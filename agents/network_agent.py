"""
Sayanox Framework - Defensive Network & Firewall Rule Advisor Agent (`network`)
Produces safe, non-destructive, least-privilege firewall & reverse-proxy hardening
rule templates (UFW, iptables, Nginx rate-limiting) for local Linux / Kali NetHunter
/ Termux hosts.

STRICT RULES: Strictly advisory text generation only — NEVER runs `ufw`/`iptables` or
modifies host firewall rules automatically!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


PROFILES: Dict[str, Dict[str, Any]] = {
    "web_server": {
        "description": "Hardened Linux/Kali web server exposing HTTPS (443) and restricted SSH",
        "ufw_rules": [
            "ufw default deny incoming",
            "ufw default allow outgoing",
            "ufw allow 443/tcp comment 'HTTPS'",
            "ufw allow 22/tcp comment 'Restricted SSH (prefer trusted IP/CIDR)'",
            "ufw --force enable  # Review rules above before applying manually!",
        ],
        "iptables_rules": [
            "iptables -P INPUT DROP",
            "iptables -P FORWARD DROP",
            "iptables -P OUTPUT ACCEPT",
            "iptables -A INPUT -i lo -j ACCEPT",
            "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "iptables -A INPUT -p tcp --dport 443 -m connlimit --connlimit-above 40 -j REJECT",
            "iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m limit --limit 6/min -j ACCEPT",
        ],
        "notes": ["Bind databases (3306/5432/6379) strictly to 127.0.0.1; never expose publicly."],
    },
    "ssh_host": {
        "description": "Bastion / remote SSH host hardened against brute-force and port scanning",
        "ufw_rules": [
            "ufw default deny incoming",
            "ufw allow from <YOUR_TRUSTED_IP>/32 to any port 22 proto tcp comment 'Admin SSH only'",
        ],
        "iptables_rules": [
            "iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m limit --limit 4/min --limit-burst 4 -j ACCEPT",
            "iptables -A INPUT -p tcp --dport 22 -j DROP",
        ],
        "notes": ["Also enforce `PermitRootLogin no` and `PasswordAuthentication no` in sshd_config."],
    },
    "database_local": {
        "description": "Local workstation / Termux / Kali machine hosting local dev databases & LLM server",
        "ufw_rules": [
            "ufw default deny incoming",
            "ufw allow in on lo",
        ],
        "iptables_rules": [
            "iptables -A INPUT -i lo -j ACCEPT",
            "iptables -A INPUT -p tcp --dports 3306,5432,6379,8080 ! -s 127.0.0.1 -j DROP",
        ],
        "notes": ["Ensure local llama.cpp (`127.0.0.1:8080`) and Redis/MySQL bind strictly to loopback 127.0.0.1."],
    },
    "termux_dev": {
        "description": "Android / Termux phone defensive network hygiene (no root required)",
        "ufw_rules": [],
        "iptables_rules": [],
        "notes": [
            "Termux runs unprivileged without kernel iptables control — bind all dev servers to 127.0.0.1 only.",
            "Disable SSH daemon (`sshd`) in Termux when not actively needed, or restrict to SSH keys (`~/.ssh/authorized_keys`).",
            "Avoid running public-facing services over untrusted public Wi-Fi.",
        ],
    },
}


class NetworkFirewallAdvisorAgent:
    """Defensive firewall & network hardening rule advisor (advisory text only, zero execution)."""

    name = "network"
    description = "Defensive least-privilege firewall (UFW/iptables) & network hardening advisor."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True
    passive_only_capable = True

    def __init__(self, audit_logger: Optional[AuditLogger] = None) -> None:
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def recommend_rules(self, profile: str = "termux_dev") -> Dict[str, Any]:
        key = (profile or "termux_dev").strip().lower()
        if key not in PROFILES:
            return {
                "ok": False,
                "error": f"Unknown profile '{profile}'. Available: {', '.join(sorted(PROFILES.keys()))}",
            }
        spec = PROFILES[key]
        self.audit_logger.record(
            event_type="firewall_advice_generated",
            mission="Defensive Firewall Rule Advisor",
            target=key,
            command=f"network_advice {key}",
            safety_status="SAFE_ADVISORY_ONLY",
            approved=True,
        )
        return {
            "ok": True,
            "profile": key,
            "description": spec["description"],
            "ufw_recommendations": list(spec["ufw_rules"]),
            "iptables_recommendations": list(spec["iptables_rules"]),
            "nginx_rate_limit_hint": "limit_req_zone $binary_remote_addr zone=sayanox_rl:10m rate=10r/s;",
            "hardening_notes": list(spec["notes"]),
            "strict_safety_note": "Advisory recommendations only. Review carefully before applying manually to avoid locking yourself out of SSH.",
        }
