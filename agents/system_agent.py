"""
Sayanox Framework - System & Host Hardening Agent (Termux / Kali NetHunter / Linux First)
Audits the local device/host security posture in a lightweight, phone-safe way:
  - SSH daemon configuration hygiene (`/etc/ssh/sshd_config`, `PermitRootLogin`, `PasswordAuthentication`)
  - Local listening TCP ports (`/proc/net/tcp` — zero subprocesses on Linux/Termux!)
  - Firewall posture detection (`ufw` / `nftables` / `iptables`)
  - Sensitive file permissions (`~/.ssh`, `.env`, vault files)
  - Battery, RAM, and storage safety posture

STRICT RULES: Read-only inspection of own local host, hardcoded blocklist enforced, audit logged.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from core.platform_compat import detect_platform
from core.system_monitor import ResourceSnapshot, get_resource_snapshot
from vuln.host_hardening_audit import audit_local_host_hardening


class SystemHardeningAgent:
    """Phone-safe local host & system hardening specialist agent."""

    name = "system"
    description = "Local device & host hardening auditor (Termux, Kali NetHunter, Linux: SSH, local ports, firewall, permissions, resources)."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True

    def __init__(self, audit_logger: Optional[AuditLogger] = None) -> None:
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def run_audit(
        self,
        workspace_dir: Optional[str] = None,
        sshd_config_path: str = "/etc/ssh/sshd_config",
    ) -> Dict[str, Any]:
        """Run a lightweight, read-only local host hardening audit."""
        plat = detect_platform()
        res = audit_local_host_hardening(
            workspace_dir=workspace_dir or os.getcwd(),
            sshd_config_path=sshd_config_path,
            audit_logger=self.audit_logger,
        )
        snap = get_resource_snapshot()
        return {
            "agent": self.name,
            "platform": plat.distro,
            "is_termux": plat.is_termux,
            "overall_hardening_score": res.score,
            "checks_passed": res.checks_passed,
            "checks_total": res.checks_total,
            "findings": res.findings,
            "recommendations": res.recommendations,
            "resources": {
                "cpu_percent": snap.cpu_percent,
                "ram_percent": snap.ram_percent,
                "battery_percent": snap.battery_percent,
            },
        }
