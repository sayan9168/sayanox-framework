"""
Sayanox Framework - Platform-Specific Self-Learning Remediation Advisor
Enriches security findings with concrete, copy-ready defensive hardening configurations
tailored to Nginx, Apache, Caddy, Linux/OpenSSH, Cloudflare/WAF, and general web servers,
plus optional local LLM explanation when online.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class RemediationGuidance:
    finding_id: str
    title: str
    platform: str  # "nginx", "apache", "caddy", "linux_ssh", "dns_email", "general"
    summary: str
    config_snippet: str
    verification_step: str


HARDENING_PLAYBOOKS: Dict[str, Dict[str, Dict[str, str]]] = {
    "strict-transport-security": {
        "nginx": {
            "snippet": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
            "verify": "curl -sI https://<host>/ | grep -i strict-transport-security",
        },
        "apache": {
            "snippet": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
            "verify": "curl -sI https://<host>/ | grep -i strict-transport-security",
        },
        "caddy": {
            "snippet": "header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"",
            "verify": "curl -sI https://<host>/ | grep -i strict-transport-security",
        },
    },
    "content-security-policy": {
        "nginx": {
            "snippet": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'\" always;",
            "verify": "curl -sI https://<host>/ | grep -i content-security-policy",
        },
        "apache": {
            "snippet": 'Header always set Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'"',
            "verify": "curl -sI https://<host>/ | grep -i content-security-policy",
        },
    },
    "x-frame-options": {
        "nginx": {
            "snippet": "add_header X-Frame-Options \"DENY\" always;",
            "verify": "curl -sI https://<host>/ | grep -i x-frame-options",
        },
        "apache": {
            "snippet": 'Header always set X-Frame-Options "DENY"',
            "verify": "curl -sI https://<host>/ | grep -i x-frame-options",
        },
    },
    "x-content-type-options": {
        "nginx": {
            "snippet": 'add_header X-Content-Type-Options "nosniff" always;',
            "verify": "curl -sI https://<host>/ | grep -i x-content-type-options",
        },
        "apache": {
            "snippet": 'Header always set X-Content-Type-Options "nosniff"',
            "verify": "curl -sI https://<host>/ | grep -i x-content-type-options",
        },
    },
    "server_disclosure": {
        "nginx": {
            "snippet": "server_tokens off;",
            "verify": "curl -sI https://<host>/ | grep -i '^server:'",
        },
        "apache": {
            "snippet": "ServerTokens Prod\nServerSignature Off",
            "verify": "curl -sI https://<host>/ | grep -i '^server:'",
        },
        "linux_ssh": {
            "snippet": "# /etc/ssh/sshd_config\nPermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3",
            "verify": "sshd -T | grep -E 'permitrootlogin|passwordauthentication'",
        },
    },
    "spf_dmarc": {
        "dns_email": {
            "snippet": 'example.com. IN TXT "v=spf1 mx -all"\n_dmarc.example.com. IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com"',
            "verify": "dig +short TXT <domain> && dig +short TXT _dmarc.<domain>",
        },
    },
    "cors": {
        "nginx": {
            "snippet": r"# Only echo strictly allowlisted origins — never reflect arbitrary Origin with credentials" "\n"
                        r"if ($http_origin ~^https://(app|portal)\.example\.com$) {" "\n"
                        r"    add_header Access-Control-Allow-Origin $http_origin always;" "\n"
                        r"    add_header Vary Origin always;" "\n"
                        r"}",
            "verify": "curl -sI -H 'Origin: https://untrusted.invalid' https://<host>/ | grep -i access-control-allow-origin",
        },
    },
    "ssh_hardening": {
        "linux_ssh": {
            "snippet": "# /etc/ssh/sshd_config\nPermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3",
            "verify": "sshd -T | grep -E 'permitrootlogin|passwordauthentication'",
        },
    },
}


def _infer_platform_hint(finding: Dict[str, Any], preferred_platform: Optional[str]) -> str:
    if preferred_platform:
        return preferred_platform.strip().lower()
    blob = f"{finding.get('title', '')} {finding.get('evidence', '')} {finding.get('description', '')}".lower()
    if "nginx" in blob:
        return "nginx"
    if "apache" in blob or "httpd" in blob:
        return "apache"
    if "caddy" in blob:
        return "caddy"
    if "ssh" in blob or "openssh" in blob:
        return "linux_ssh"
    if "spf" in blob or "dmarc" in blob or "dns" in blob:
        return "dns_email"
    return "nginx"  # sensible default web server config example


def advise_remediation(
    finding: Dict[str, Any],
    platform: Optional[str] = None,
) -> RemediationGuidance:
    """
    Produce concrete, defensive, platform-tailored remediation guidance for a finding.
    """
    fid = str(finding.get("id", "SX-FINDING"))
    title = str(finding.get("title", finding.get("vuln_type", "Security Finding")))
    vtype = str(finding.get("vuln_type", "")).lower()
    blob = f"{fid} {title} {vtype}".lower()
    plat = _infer_platform_hint(finding, platform)

    # Match specific playbook key
    matched_key: Optional[str] = None
    for key in HARDENING_PLAYBOOKS:
        if key.replace("_", "-") in blob or key in blob:
            matched_key = key
            break
    if not matched_key:
        if "ssh" in blob or plat == "linux_ssh":
            matched_key = "ssh_hardening"
        elif "server" in blob or "disclosure" in blob or "debug" in blob:
            matched_key = "server_disclosure"
        elif "spf" in blob or "dmarc" in blob or "email" in blob:
            matched_key = "spf_dmarc"
        elif "cors" in blob:
            matched_key = "cors"

    base_summary = str(finding.get("remediation") or "Apply vendor security updates and harden service configuration.")
    if matched_key:
        plat_map = HARDENING_PLAYBOOKS[matched_key]
        chosen_plat = plat if plat in plat_map else next(iter(plat_map.keys()))
        entry = plat_map[chosen_plat]
        return RemediationGuidance(
            finding_id=fid,
            title=title,
            platform=chosen_plat,
            summary=base_summary,
            config_snippet=entry["snippet"],
            verification_step=entry["verify"],
        )

    return RemediationGuidance(
        finding_id=fid,
        title=title,
        platform=plat,
        summary=base_summary,
        config_snippet=f"# Review vendor security advisory and restrict exposure for {title}",
        verification_step="Re-run authorized Sayanox audit (`--assess` or `--http-audit`) to confirm remediation.",
    )


def enrich_findings_with_remediation(
    findings: Sequence[Dict[str, Any]],
    platform: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Attach concrete platform-specific remediation snippets to every finding dictionary."""
    enriched: List[Dict[str, Any]] = []
    for f in findings:
        item = dict(f)
        guide = advise_remediation(item, platform=platform)
        item["remediation_guidance"] = guide.__dict__
        enriched.append(item)
    return enriched
