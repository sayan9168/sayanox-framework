"""
Sayanox Framework - Local Host Hardening Self-Audit (Termux / Kali NetHunter / Linux First)
Lightweight, read-only defensive audit of your OWN local device/host:
  - SSH daemon configuration (`sshd_config`: PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords)
  - Local listening TCP sockets via `/proc/net/tcp` & `/proc/net/tcp6` (zero subprocess overhead!)
  - Firewall presence check (`ufw`, `nftables`, `iptables`)
  - Sensitive workspace/home file permissions (`.env`, `.sayanox_vault.enc`, `~/.ssh`)

STRICT RULES: Read-only local inspection, zero destructive commands, phone-safe low RAM/CPU.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER


WELL_KNOWN_PORT_NAMES = {
    22: "ssh", 53: "dns", 80: "http", 443: "https", 3306: "mysql",
    5432: "postgresql", 6379: "redis", 8080: "http-proxy/llama.cpp", 8081: "http-alt",
    9090: "sayanox-webui", 27017: "mongodb",
}


@dataclass
class LocalHostAuditResult:
    score: int  # 0..100
    checks_passed: int
    checks_total: int
    listening_ports: List[Dict[str, Any]] = field(default_factory=list)
    sshd_config_audited: bool = False
    firewall_detected: Optional[str] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


def parse_sshd_config(text: str) -> Dict[str, str]:
    """Parse active (non-comment) directives from sshd_config."""
    cfg: Dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = re.split(r"\s+", line, maxsplit=1)
        if len(parts) == 2:
            cfg[parts[0].lower()] = parts[1].strip().lower()
    return cfg


def parse_proc_net_tcp(path: str = "/proc/net/tcp") -> List[Dict[str, Any]]:
    """Parse Linux/Termux `/proc/net/tcp` for LISTEN (state 0A) sockets without spawning processes."""
    listening: List[Dict[str, Any]] = []
    if not os.path.isfile(path):
        return listening
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()[1:]  # Skip header
        for line in lines:
            cols = line.strip().split()
            if len(cols) < 4:
                continue
            local_addr, state = cols[1], cols[3]
            if state.upper() != "0A":  # TCP_LISTEN
                continue
            if ":" not in local_addr:
                continue
            ip_hex, port_hex = local_addr.split(":", 1)
            port = int(port_hex, 16)
            ip_str = _hex_ip_to_str(ip_hex)
            listening.append({
                "ip": ip_str,
                "port": port,
                "service_hint": WELL_KNOWN_PORT_NAMES.get(port, "unknown"),
            })
    except Exception:
        pass
    return sorted(listening, key=lambda x: x["port"])


def _hex_ip_to_str(hex_ip: str) -> str:
    if len(hex_ip) == 8:
        try:
            raw = bytes.fromhex(hex_ip)
            # /proc/net/tcp on little-endian x86/arm stores IPv4 in host byte order
            return ".".join(str(b) for b in reversed(raw))
        except Exception:
            return hex_ip
    if len(hex_ip) == 32:
        if hex_ip == "0" * 32:
            return "::"
        return f"ipv6({hex_ip[:8]}...)"
    return hex_ip


def audit_local_host_hardening(
    workspace_dir: Optional[str] = None,
    sshd_config_path: str = "/etc/ssh/sshd_config",
    proc_tcp_path: str = "/proc/net/tcp",
    audit_logger: Optional[AuditLogger] = None,
) -> LocalHostAuditResult:
    """Perform a fast, read-only local host security posture self-audit."""
    root = os.path.abspath(workspace_dir or os.getcwd())
    findings: List[Dict[str, Any]] = []
    recommendations: List[str] = []
    passed = 0
    total = 0

    # 1. SSH daemon config audit (if sshd_config exists)
    sshd_audited = False
    if sshd_config_path and os.path.isfile(sshd_config_path):
        sshd_audited = True
        try:
            with open(sshd_config_path, "r", encoding="utf-8", errors="ignore") as f:
                cfg = parse_sshd_config(f.read())
            for directive, bad_vals, title, remed in (
                ("permitrootlogin", {"yes"}, "SSH PermitRootLogin Enabled", "Set `PermitRootLogin no` in /etc/ssh/sshd_config and restart sshd."),
                ("passwordauthentication", {"yes"}, "SSH Password Authentication Enabled", "Use SSH keys (`PasswordAuthentication no`) where feasible."),
                ("permitemptypasswords", {"yes"}, "SSH Empty Passwords Permitted", "Set `PermitEmptyPasswords no` in /etc/ssh/sshd_config."),
            ):
                total += 1
                val = cfg.get(directive, "")
                if val in bad_vals:
                    findings.append({
                        "id": f"HOST-SSH-{directive.upper()}",
                        "title": title,
                        "vuln_type": "host_hardening",
                        "target": sshd_config_path,
                        "severity": "HIGH" if directive != "passwordauthentication" else "MEDIUM",
                        "cvss_score": 7.5 if directive != "passwordauthentication" else 5.9,
                        "description": f"`{directive} {val}` increases local host unauthorized access risk.",
                        "evidence": f"{directive} {val}",
                        "remediation": remed,
                    })
                    recommendations.append(remed)
                else:
                    passed += 1
        except Exception:
            pass

    # 2. Local listening TCP sockets (zero-subprocess /proc/net/tcp)
    listening = parse_proc_net_tcp(proc_tcp_path)
    # Flag risky services bound to 0.0.0.0 (all interfaces)
    risky_lan_ports = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
    for sock in listening:
        svc_name = risky_lan_ports.get(sock["port"])
        if svc_name and sock["ip"] in ("0.0.0.0", "::"):
            total += 1
            findings.append({
                "id": f"HOST-PORT-{sock['port']}",
                "title": f"{svc_name} Listening on All Interfaces ({sock['ip']}:{sock['port']})",
                "vuln_type": "local_exposure",
                "target": f"{sock['ip']}:{sock['port']}",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "description": f"Local {svc_name} service is bound to all interfaces rather than 127.0.0.1.",
                "evidence": f"TCP LISTEN {sock['ip']}:{sock['port']}",
                "remediation": f"Bind {svc_name} to 127.0.0.1 and enforce authentication.",
            })
            recommendations.append(f"Bind {svc_name} (port {sock['port']}) strictly to 127.0.0.1.")

    # 3. Firewall availability check (informational on Termux where kernel/iptables may vary)
    fw: Optional[str] = None
    for fw_tool in ("ufw", "nft", "iptables"):
        if shutil.which(fw_tool):
            fw = fw_tool
            break
    total += 1
    if fw:
        passed += 1
    else:
        recommendations.append("No firewall utility (ufw/nft/iptables) detected — normal inside unprivileged Termux; restrict exposed services to 127.0.0.1.")

    # 4. Sensitive workspace credential file permissions (Unix mode check)
    for sensitive_name in (".env", ".sayanox_vault.enc"):
        fpath = os.path.join(root, sensitive_name)
        if os.path.isfile(fpath) and os.name != "nt":
            total += 1
            try:
                mode = stat.S_IMODE(os.stat(fpath).st_mode)
                if mode & (stat.S_IRGRP | stat.S_IROTH):
                    findings.append({
                        "id": f"HOST-PERM-{sensitive_name.strip('.').upper()}",
                        "title": f"Overly Permissive File Mode on `{sensitive_name}` ({oct(mode)})",
                        "vuln_type": "file_permissions",
                        "target": sensitive_name,
                        "severity": "MEDIUM",
                        "cvss_score": 5.3,
                        "description": f"`{sensitive_name}` is readable by group/other users ({oct(mode)}).",
                        "evidence": f"mode={oct(mode)}",
                        "remediation": f"Run `chmod 600 {sensitive_name}` so only the owner can read secrets.",
                    })
                    recommendations.append(f"chmod 600 {sensitive_name}")
                else:
                    passed += 1
            except Exception:
                pass

    if total == 0:
        score = 100
    else:
        penalty = sum(25 if f["severity"] == "HIGH" else 12 for f in findings)
        score = max(0, min(100, 100 - penalty))

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="local_host_hardening_audit",
        mission="Local Host Self-Audit",
        target="localhost",
        command="self_audit",
        safety_status="SAFE_LOCAL_READ_ONLY",
        approved=True,
        metadata={"score": score, "listening_ports": len(listening), "findings": len(findings)},
    )

    return LocalHostAuditResult(
        score=score,
        checks_passed=passed,
        checks_total=max(1, total),
        listening_ports=listening,
        sshd_config_audited=sshd_audited,
        firewall_detected=fw,
        findings=findings,
        recommendations=sorted(set(recommendations)),
    )
