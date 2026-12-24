"""
Sayanox Framework - Defensive Server & Config Hardening Linter (Read-Only)
Pure-Python static linter for common server/service configuration files:
  - Nginx (`nginx.conf`, `*.conf` with `server {`)
  - Apache (`apache2.conf`, `httpd.conf`, `.htaccess`)
  - OpenSSH (`sshd_config`)
  - Environment files (`.env`)

STRICT RULES: Strictly read-only local file inspection, bounded file size (256 KB),
zero modifications, zero external dependencies — instant on Termux phones.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List


MAX_CONFIG_BYTES = 262_144


@dataclass
class ConfigLintResult:
    file_path: str
    config_type: str  # nginx, apache, sshd, dotenv, unknown
    findings: List[Dict[str, Any]] = field(default_factory=list)
    passed: int = 0
    errors: List[str] = field(default_factory=list)


def detect_config_type(file_path: str, content: str) -> str:
    base = os.path.basename(file_path).lower()
    low = (content or "").lower()
    if base == "sshd_config" or "permitrootlogin" in low or "passwordauthentication" in low:
        return "sshd"
    if base == ".env" or base.startswith(".env."):
        return "dotenv"
    if "server {" in low or "listen 443" in low or "proxy_pass" in low:
        return "nginx"
    if "<virtualhost" in low or "servertokens" in low or "allowoverride" in low or base == ".htaccess":
        return "apache"
    return "unknown"


def lint_config_text(file_path: str, content: str) -> ConfigLintResult:
    ctype = detect_config_type(file_path, content)
    low = (content or "").lower()
    findings: List[Dict[str, Any]] = []
    passed = 0

    if ctype == "nginx":
        if "server_tokens off" in low:
            passed += 1
        else:
            findings.append({
                "id": "CFG-NGINX-SERVER-TOKENS",
                "title": "Nginx `server_tokens off` Not Configured",
                "severity": "LOW",
                "line_hint": "http {} / server {}",
                "remediation": "Add `server_tokens off;` inside the `http {}` or `server {}` block.",
            })
        for hdr, directive in (
            ("strict-transport-security", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'),
            ("x-content-type-options", 'add_header X-Content-Type-Options "nosniff" always;'),
            ("x-frame-options", 'add_header X-Frame-Options "DENY" always;'),
        ):
            if hdr in low:
                passed += 1
            else:
                findings.append({
                    "id": f"CFG-NGINX-MISSING-{hdr.upper()}",
                    "title": f"Missing Security Header `{hdr}` in Nginx Config",
                    "severity": "MEDIUM",
                    "line_hint": "server {}",
                    "remediation": f"Add `{directive}` inside HTTPS `server {{}}` blocks.",
                })
        if re.search(r"ssl_protocols[^;]*(tlsv1(\.0|\b)|sslv[23])", low):
            findings.append({
                "id": "CFG-NGINX-WEAK-TLS",
                "title": "Deprecated TLS/SSL Protocol Enabled in Nginx",
                "severity": "HIGH",
                "line_hint": "ssl_protocols",
                "remediation": "Set `ssl_protocols TLSv1.2 TLSv1.3;` and disable SSLv2/SSLv3/TLSv1.0/TLSv1.1.",
            })
        else:
            passed += 1

    elif ctype == "apache":
        if "servertokens prod" in low:
            passed += 1
        else:
            findings.append({
                "id": "CFG-APACHE-SERVERTOKENS",
                "title": "Apache `ServerTokens Prod` Not Set",
                "severity": "LOW",
                "line_hint": "apache2.conf",
                "remediation": "Set `ServerTokens Prod` and `ServerSignature Off`.",
            })
        if "options -indexes" in low or re.search(r"^\s*options\b.*-indexes", low, flags=re.MULTILINE):
            passed += 1
        elif re.search(r"^\s*options\b.*\bindexes\b", low, flags=re.MULTILINE):
            findings.append({
                "id": "CFG-APACHE-DIR-LISTING",
                "title": "Apache Directory Listing (`Indexes`) Enabled",
                "severity": "MEDIUM",
                "line_hint": "Options Indexes",
                "remediation": "Disable directory browsing with `Options -Indexes`.",
            })
        if "sslprotocol" in low and re.search(r"sslprotocol.*(?:\+|all).*sslv[23]|tlsv1\.0", low):
            findings.append({
                "id": "CFG-APACHE-WEAK-TLS",
                "title": "Deprecated TLS Protocol Configured in Apache",
                "severity": "HIGH",
                "line_hint": "SSLProtocol",
                "remediation": "Set `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
            })
        else:
            passed += 1

    elif ctype == "sshd":
        from vuln.host_hardening_audit import parse_sshd_config
        cfg = parse_sshd_config(content)
        for k, bad, sev, msg, remed in (
            ("permitrootlogin", {"yes"}, "HIGH", "SSH PermitRootLogin enabled", "Set `PermitRootLogin no`."),
            ("permitemptypasswords", {"yes"}, "HIGH", "SSH PermitEmptyPasswords enabled", "Set `PermitEmptyPasswords no`."),
            ("passwordauthentication", {"yes"}, "MEDIUM", "SSH PasswordAuthentication enabled", "Prefer SSH keys with `PasswordAuthentication no`."),
        ):
            if cfg.get(k) in bad:
                findings.append({"id": f"CFG-SSH-{k.upper()}", "title": msg, "severity": sev, "line_hint": k, "remediation": remed})
            else:
                passed += 1

    elif ctype == "dotenv":
        for ln_no, raw in enumerate(content.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k_up = k.strip().upper()
            v_clean = v.strip().strip('"').strip("'")
            if k_up in ("DEBUG", "APP_DEBUG", "FLASK_DEBUG") and v_clean.lower() in ("true", "1", "yes"):
                findings.append({
                    "id": f"CFG-ENV-DEBUG-{ln_no}",
                    "title": f"Debug Mode Enabled (`{k_up}={v_clean}`)",
                    "severity": "MEDIUM",
                    "line_hint": f"line {ln_no}",
                    "remediation": f"Set `{k_up}=false` in production environments.",
                })
            if any(tok in k_up for tok in ("SECRET", "PASSWORD", "KEY", "TOKEN")) and len(v_clean) > 0:
                if v_clean.lower() in ("changeme", "secret", "password", "123456", "admin"):
                    findings.append({
                        "id": f"CFG-ENV-WEAK-SECRET-{ln_no}",
                        "title": f"Placeholder / Weak Secret Value in `{k_up}`",
                        "severity": "HIGH",
                        "line_hint": f"line {ln_no}",
                        "remediation": f"Replace `{k_up}` with a high-entropy random secret stored via SecureVault.",
                    })
        if not findings:
            passed += 1

    return ConfigLintResult(file_path=file_path, config_type=ctype, findings=findings, passed=passed)


def lint_config_file(file_path: str) -> ConfigLintResult:
    """Safely read and lint a local server/service config file (read-only)."""
    if not os.path.isfile(file_path):
        return ConfigLintResult(file_path=file_path, config_type="unknown", errors=[f"File not found: {file_path}"])
    try:
        if os.path.getsize(file_path) > MAX_CONFIG_BYTES:
            return ConfigLintResult(file_path=file_path, config_type="unknown", errors=[f"File exceeds {MAX_CONFIG_BYTES // 1024} KB cap."])
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(MAX_CONFIG_BYTES)
        return lint_config_text(file_path, content)
    except Exception as e:
        return ConfigLintResult(file_path=file_path, config_type="unknown", errors=[str(e)])
