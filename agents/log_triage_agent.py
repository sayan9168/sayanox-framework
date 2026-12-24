"""
Sayanox Framework - Phone-Safe Local Security Log Triage Agent (Read-Only)
Analyzes local security logs (`auth.log`, `secure`, Nginx/Apache `access.log`, syslog)
in bounded streaming chunks (max 5 MB / 5000 lines) so even large log files never
freeze or spike RAM on an Android/Termux phone.

STRICT RULES: Strictly read-only local file analysis, bounded memory streaming,
secret/IP redaction where appropriate, zero external calls, audit logged.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MB bounded streaming cap
MAX_LOG_LINES = 5000

SSH_FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)")
SSH_ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F:.]+)")
NGINX_ACCESS_RE = re.compile(r'^([0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(\S+)\s+(\S+)\s+[^"]+"\s+(\d{3})\s+\d+\s+"[^"]*"\s+"([^"]*)"')
SUSPICIOUS_PATH_TOKENS = ("/.env", "/.git", "/wp-login.php", "/phpmyadmin", "/etc/passwd", "/../", "/shell", "/admin/config")
SUSPICIOUS_UA_TOKENS = ("sqlmap", "nikto", "masscan", "zgrab", "gobuster", "dirbuster", "hydra", "nuclei")


@dataclass
class LogTriageReport:
    file_path: str
    log_type: str  # auth/ssh, http_access, generic
    lines_analyzed: int
    truncated: bool
    top_suspicious_ips: List[Dict[str, Any]] = field(default_factory=list)
    failed_ssh_total: int = 0
    suspicious_http_hits: int = 0
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def triage_log_file(
    file_path: str,
    max_lines: int = MAX_LOG_LINES,
    failed_ssh_threshold: int = 5,
    audit_logger: Optional[AuditLogger] = None,
) -> LogTriageReport:
    """Stream and triage a local log file safely within strict phone-friendly memory bounds."""
    if not file_path or not os.path.isfile(file_path):
        return LogTriageReport(file_path=file_path or "", log_type="unknown", lines_analyzed=0, truncated=False, errors=[f"Log file not found: {file_path}"])

    failed_ssh_by_ip: Counter = Counter()
    failed_users: Counter = Counter()
    accepted_ssh_by_ip: Counter = Counter()
    http_status_by_ip: Counter = Counter()
    http_err_4xx_5xx: Counter = Counter()
    suspicious_paths: List[str] = []
    suspicious_uas: Counter = Counter()

    lines_read = 0
    bytes_read = 0
    truncated = False
    detected_http = 0
    detected_ssh = 0

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if lines_read >= max_lines or bytes_read >= MAX_LOG_BYTES:
                    truncated = True
                    break
                lines_read += 1
                bytes_read += len(line)
                s = line.strip()
                if not s:
                    continue

                m_ssh_f = SSH_FAILED_RE.search(s)
                if m_ssh_f:
                    detected_ssh += 1
                    user, ip = m_ssh_f.group(1), m_ssh_f.group(2)
                    failed_ssh_by_ip[ip] += 1
                    failed_users[user] += 1
                    continue

                m_ssh_a = SSH_ACCEPTED_RE.search(s)
                if m_ssh_a:
                    detected_ssh += 1
                    accepted_ssh_by_ip[m_ssh_a.group(2)] += 1
                    continue

                m_http = NGINX_ACCESS_RE.search(s)
                if m_http:
                    detected_http += 1
                    ip, method, path, status_s, ua = m_http.groups()
                    code = int(status_s)
                    http_status_by_ip[ip] += 1
                    if code >= 400:
                        http_err_4xx_5xx[(ip, code)] += 1
                    path_low = path.lower()
                    if any(tok in path_low for tok in SUSPICIOUS_PATH_TOKENS):
                        suspicious_paths.append(f"{ip} -> {method} {path} ({code})")
                    ua_low = ua.lower()
                    if any(tok in ua_low for tok in SUSPICIOUS_UA_TOKENS):
                        suspicious_uas[ua[:80]] += 1
    except Exception as e:
        return LogTriageReport(file_path=file_path, log_type="unknown", lines_analyzed=lines_read, truncated=truncated, errors=[str(e)])

    log_type = "auth/ssh" if detected_ssh >= detected_http and detected_ssh > 0 else ("http_access" if detected_http > 0 else "generic")
    findings: List[Dict[str, Any]] = []

    # Detect repeated failed SSH logins (defensive brute-force awareness — read-only detection only!)
    for ip, cnt in failed_ssh_by_ip.most_common(5):
        if cnt >= failed_ssh_threshold:
            findings.append({
                "id": f"LOG-SSH-BURST-{ip}",
                "title": f"Repeated Failed SSH Logins from {ip} ({cnt} failures)",
                "severity": "HIGH" if cnt >= 15 else "MEDIUM",
                "detail": f"Observed {cnt} failed SSH attempts from {ip} in {os.path.basename(file_path)}.",
                "remediation": "Review firewall/fail2ban rules, disable PasswordAuthentication, and enforce SSH keys.",
            })

    if suspicious_paths:
        findings.append({
            "id": "LOG-HTTP-SUSPICIOUS-PATHS",
            "title": f"Suspicious Sensitive Path Requests Observed ({len(suspicious_paths)} hits)",
            "severity": "MEDIUM",
            "detail": "; ".join(suspicious_paths[:5]),
            "remediation": "Verify sensitive paths (`.env`, `.git`, `/admin`) are blocked at the web server / WAF layer.",
        })

    if suspicious_uas:
        findings.append({
            "id": "LOG-HTTP-SCANNER-UA",
            "title": f"Security Scanner User-Agent(s) Observed ({len(suspicious_uas)} distinct)",
            "severity": "LOW",
            "detail": "; ".join(f"{ua} ({c})" for ua, c in suspicious_uas.most_common(3)),
            "remediation": "Confirm whether these requests were authorized audits; apply rate-limiting on public endpoints.",
        })

    top_ips = [{"ip": ip, "events": cnt, "failed_ssh": failed_ssh_by_ip.get(ip, 0)} for ip, cnt in (failed_ssh_by_ip + http_status_by_ip).most_common(10)]

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="local_log_triage",
        mission="Local Security Log Triage",
        target=file_path,
        command=f"triage_log {os.path.basename(file_path)}",
        safety_status="SAFE_LOCAL_READ_ONLY",
        approved=True,
        metadata={"log_type": log_type, "lines": lines_read, "findings": len(findings)},
    )
    return LogTriageReport(
        file_path=file_path,
        log_type=log_type,
        lines_analyzed=lines_read,
        truncated=truncated,
        top_suspicious_ips=top_ips,
        failed_ssh_total=sum(failed_ssh_by_ip.values()),
        suspicious_http_hits=len(suspicious_paths),
        findings=findings,
    )
