"""
Sayanox Framework - Offline STRIDE Threat Modeling Agent (`threat_model`)
Phone-friendly static threat modeling specialist over a bounded local workspace directory:
  - Discovers workspace assets (Python/JS scripts, web configs, data stores, secrets/vaults, network surfaces)
  - Maps concrete STRIDE threats (Spoofing, Tampering, Repudiation, Information Disclosure, DoS, Elevation of Privilege)
  - Emits defensive trust-boundary & hardening recommendations + ready-to-save Markdown DFD/threat report
  - Strictly read-only, zero network calls, bounded file count (max 40) for Termux / Android phones!
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from agents.coding_agent import resolve_workspace_path


MAX_THREAT_FILES = 40
MAX_THREAT_BYTES = 131_072  # 128 KB per file


@dataclass
class STRIDEThreatItem:
    category: str  # Spoofing | Tampering | Repudiation | Information Disclosure | Denial of Service | Elevation of Privilege
    asset: str
    threat: str
    severity: str  # LOW | MEDIUM | HIGH
    mitigation: str


@dataclass
class ThreatModelReport:
    target_dir: str
    files_analyzed: int
    detected_assets: Dict[str, List[str]] = field(default_factory=dict)
    threats: List[STRIDEThreatItem] = field(default_factory=list)
    trust_boundaries: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    markdown: str = ""


class ThreatModelAgent:
    """Offline STRIDE Threat Modeling Specialist Agent."""

    def __init__(self, workspace_root: Optional[str] = None) -> None:
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())

    def analyze_workspace(self, rel_dir: str = ".", app_description: str = "") -> ThreatModelReport:
        """Analyze a bounded workspace directory and produce a defensive STRIDE threat model."""
        if rel_dir == ".":
            abs_dir, norm_rel = self.workspace_root, "."
        else:
            allowed, abs_dir, norm_rel = resolve_workspace_path(rel_dir, self.workspace_root)
            if not allowed:
                return ThreatModelReport(target_dir=rel_dir, files_analyzed=0, errors=[f"STRICT RULE: {norm_rel}"])

        if not os.path.isdir(abs_dir):
            return ThreatModelReport(target_dir=norm_rel, files_analyzed=0, errors=[f"Directory not found: {norm_rel}"])

        skip_dirs = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "logs", "reports", "node_modules"}
        assets: Dict[str, List[str]] = {
            "network_endpoints": [],
            "storage_and_secrets": [],
            "config_and_web": [],
            "external_commands": [],
            "auth_and_sessions": [],
        }
        scanned = 0

        for dirpath, dirnames, filenames in os.walk(abs_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not d.startswith(".sayanox_"))
            for fn in sorted(filenames):
                if scanned >= MAX_THREAT_FILES:
                    break
                rel = os.path.relpath(os.path.join(dirpath, fn), abs_dir)
                low_name = fn.lower()

                if any(k in low_name for k in (".env", "vault", "secret", "cred", "policy", "backup")):
                    assets["storage_and_secrets"].append(rel)
                if any(k in low_name for k in ("nginx", "apache", "caddy", "sshd", "docker", "compose", "requirements", "package.json")):
                    assets["config_and_web"].append(rel)

                if fn.endswith((".py", ".js", ".ts", ".sh", ".yaml", ".yml", ".json", ".toml", ".conf")):
                    fp = os.path.join(dirpath, fn)
                    try:
                        if os.path.getsize(fp) > MAX_THREAT_BYTES:
                            continue
                        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read(MAX_THREAT_BYTES)
                        scanned += 1
                    except Exception:
                        continue

                    if re.search(r"\b(http\.server|flask|fastapi|uvicorn|socket\.socket|requests\.(get|post)|urllib\.request)\b", content):
                        assets["network_endpoints"].append(rel)
                    if re.search(r"\b(sqlite3|json\.dump|open\(.*[\"']w|SecureVault|hashlib|fernet)\b", content):
                        assets["storage_and_secrets"].append(rel)
                    if re.search(r"\b(subprocess\.|os\.system|os\.popen|shell\s*=\s*True)\b", content):
                        assets["external_commands"].append(rel)
                    if re.search(r"\b(token|jwt|session|password|passphrase|oauth|hmac|auth)\b", content, re.IGNORECASE):
                        assets["auth_and_sessions"].append(rel)
            if scanned >= MAX_THREAT_FILES:
                break

        # Deduplicate & cap each asset bucket for mobile readability
        assets = {k: sorted(set(v))[:12] for k, v in assets.items()}

        boundaries = [
            "User / Operator CLI & REPL -> Application Core (requires explicit HITL confirmation)",
            "Application Core -> Local Filesystem & Vault Storage (workspace-confined, encrypted at rest)",
            "Application Core -> External Network / Authorized Targets (strict allowlist, rate-limited)",
        ]
        if assets["external_commands"]:
            boundaries.append("Application Core -> OS Subprocess / External Tools (hardcoded blocklist enforcement)")

        threats: List[STRIDEThreatItem] = []
        if assets["auth_and_sessions"]:
            threats.append(STRIDEThreatItem(
                category="Spoofing",
                asset=", ".join(assets["auth_and_sessions"][:3]),
                threat="Weak session identifiers, unverified tokens, or missing authentication allow identity spoofing.",
                severity="HIGH",
                mitigation="Enforce cryptographically random tokens, constant-time verification, and explicit HITL gating.",
            ))
        if assets["network_endpoints"]:
            threats.append(STRIDEThreatItem(
                category="Tampering",
                asset=", ".join(assets["network_endpoints"][:3]),
                threat="Unvalidated external network inputs or plaintext transport could allow request/config tampering.",
                severity="HIGH",
                mitigation="Validate and authorize all targets strictly, enforce TLS, and reject shell metacharacters.",
            ))
        if assets["storage_and_secrets"]:
            threats.append(STRIDEThreatItem(
                category="Repudiation",
                asset=", ".join(assets["storage_and_secrets"][:3]),
                threat="Unrecorded changes to files, findings, or configurations could obscure audit trails.",
                severity="MEDIUM",
                mitigation="Maintain SHA-256 hash-chained append-only JSONL audit logs for every sensitive operation.",
            ))
            threats.append(STRIDEThreatItem(
                category="Information Disclosure",
                asset=", ".join(assets["storage_and_secrets"][:3]),
                threat="Secrets in plain-text configs, verbose error traces, or exported reports could leak sensitive data.",
                severity="HIGH",
                mitigation="Store API keys in SecureVault (0600 encrypted), redact secrets in logs/reports, and validate config files.",
            ))
        if assets["network_endpoints"]:
            threats.append(STRIDEThreatItem(
                category="Denial of Service",
                asset=", ".join(assets["network_endpoints"][:3]),
                threat="Unbounded loops, rapid scans, or large file reads can exhaust phone RAM/CPU or overload targets.",
                severity="MEDIUM",
                mitigation="Apply PowerGovernor limits, strict rate limiting, bounded file sizes (256 KB), and cooperative yields.",
            ))
        if assets["external_commands"]:
            threats.append(STRIDEThreatItem(
                category="Elevation of Privilege",
                asset=", ".join(assets["external_commands"][:3]),
                threat="Unsanitized subprocess calls or shell interpolation can lead to command execution with host user privileges.",
                severity="HIGH",
                mitigation="Pass argument lists with shell=False, enforce hardcoded destructive-command blocklist, and require HITL.",
            ))
        if not threats:
            threats.append(STRIDEThreatItem(
                category="Information Disclosure",
                asset=norm_rel,
                threat="Workspace files may contain unreviewed configuration or metadata if left unaudited.",
                severity="LOW",
                mitigation="Run pre-commit secret scans, config validation, and keep permissions restricted to the current user.",
            ))

        lines = [
            f"# STRIDE Threat Model: `{norm_rel}`",
            "",
            f"- **Files Analyzed:** {scanned}",
            f"- **Custom Context:** {app_description or 'Local phone-first workspace security review'}",
            "",
            "## Detected Assets",
        ]
        for k, vals in assets.items():
            lines.append(f"- **{k.replace('_', ' ').title()}** ({len(vals)}): " + (", ".join(f"`{v}`" for v in vals[:5]) if vals else "_none detected_"))

        lines.extend(["", "## Trust Boundaries"])
        for b in boundaries:
            lines.append(f"- {b}")

        lines.extend(["", "## STRIDE Threats & Defensive Mitigations", ""])
        lines.append("| Category | Asset | Severity | Threat | Defensive Mitigation |")
        lines.append("|---|---|---|---|---|")
        for t in threats:
            lines.append(f"| {t.category} | `{t.asset}` | **{t.severity}** | {t.threat} | {t.mitigation} |")

        return ThreatModelReport(
            target_dir=norm_rel,
            files_analyzed=scanned,
            detected_assets=assets,
            threats=threats,
            trust_boundaries=boundaries,
            markdown="\n".join(lines),
        )
