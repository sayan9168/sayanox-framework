"""
Sayanox Framework - Dependency & SBOM Supply-Chain Audit Agent (Phone-Safe, Local-First)
Audits local project dependency manifests (`requirements.txt`, `package.json`, `pyproject.toml`)
against Sayanox's offline local CVE database (`config/cve_db.json`) and dependency hygiene rules
(unpinned versions, wildcard specs, outdated direct references) with zero heavy RAM usage.

STRICT RULES: Read-only local manifest inspection, bounded file size, audit logged.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from vuln.cve_mapper import map_service_to_cves


@dataclass
class DependencyItem:
    name: str
    version: str
    constraint: str
    source_file: str
    pinned: bool


@dataclass
class SBOMAuditResult:
    manifest_path: str
    ecosystem: str  # "python", "node", "unknown"
    dependencies: List[DependencyItem] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*([=><~!^]+)?\s*([0-9][A-Za-z0-9a-zA-Z.*+-]*)?")


def parse_requirements_txt(content: str, source_file: str = "requirements.txt") -> List[DependencyItem]:
    items: List[DependencyItem] = []
    for raw in (content or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or line.startswith("http"):
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        name = m.group(1).lower()
        op = (m.group(2) or "").strip()
        ver = (m.group(3) or "").strip()
        pinned = op == "==" and bool(ver) and "*" not in ver
        items.append(DependencyItem(name=name, version=ver, constraint=op or "unpinned", source_file=source_file, pinned=pinned))
    return items


def parse_package_json(content: str, source_file: str = "package.json") -> List[DependencyItem]:
    items: List[DependencyItem] = []
    try:
        data = json.loads(content or "{}")
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            spec_str = str(spec).strip()
            ver = re.sub(r"^[\^~>=<v\s]+", "", spec_str)
            pinned = bool(ver) and "*" not in spec_str and spec_str[0].isdigit()
            items.append(DependencyItem(name=name.lower(), version=ver, constraint=spec_str, source_file=source_file, pinned=pinned))
    return items


def audit_sbom_manifest(
    manifest_path: str,
    workspace_root: Optional[str] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> SBOMAuditResult:
    """
    Read and audit a local `requirements.txt` or `package.json` file against local CVE DB
    and dependency pinning hygiene best practices.
    """
    from agents.coding_agent import resolve_workspace_path

    if workspace_root:
        allowed, abs_path, info = resolve_workspace_path(manifest_path, workspace_root)
        if not allowed:
            return SBOMAuditResult(manifest_path=manifest_path, ecosystem="unknown", errors=[info])
    else:
        abs_path = os.path.abspath(manifest_path)
        info = manifest_path

    if not os.path.isfile(abs_path):
        return SBOMAuditResult(manifest_path=info, ecosystem="unknown", errors=[f"Manifest file not found: {info}"])
    if os.path.getsize(abs_path) > 262_144:
        return SBOMAuditResult(manifest_path=info, ecosystem="unknown", errors=["Manifest file exceeds 256 KB phone-safe read limit."])

    with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    fname = os.path.basename(abs_path).lower()
    if fname == "package.json":
        eco = "node"
        deps = parse_package_json(content, source_file=info)
    elif fname in ("requirements.txt", "requirements-dev.txt") or fname.endswith(".txt"):
        eco = "python"
        deps = parse_requirements_txt(content, source_file=info)
    else:
        eco = "unknown"
        deps = parse_requirements_txt(content, source_file=info)

    findings: List[Dict[str, Any]] = []
    for dep in deps:
        # 1. Check local offline CVE DB for direct service/runtime matches (e.g. openssh, django/urllib3 hints, redis, php)
        if dep.version:
            cves = map_service_to_cves(dep.name, dep.version)
            for cve in cves:
                findings.append({
                    "id": f"SBOM-{cve.cve_id}-{dep.name.upper()}",
                    "title": f"Dependency `{dep.name}=={dep.version}` matches {cve.cve_id}",
                    "vuln_type": "dependency_cve",
                    "target": info,
                    "severity": cve.severity,
                    "cvss_score": cve.cvss_score,
                    "description": cve.description,
                    "evidence": f"{dep.name} {dep.constraint} {dep.version} in {info}",
                    "remediation": cve.remediation,
                })
        # 2. Flag unpinned dependencies (supply-chain reproducibility risk)
        if not dep.pinned:
            findings.append({
                "id": f"SBOM-UNPINNED-{dep.name.upper()}",
                "title": f"Unpinned Dependency Version (`{dep.name}`)",
                "vuln_type": "dependency_hygiene",
                "target": info,
                "severity": "LOW",
                "cvss_score": 2.6,
                "description": f"Dependency `{dep.name}` uses non-exact specifier `{dep.constraint}{dep.version}`.",
                "evidence": f"{dep.name}{dep.constraint}{dep.version} in {info}",
                "remediation": f"Pin exact tested version for reproducible supply-chain builds (e.g. `{dep.name}==<version>`).",
            })

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="sbom_audit",
        mission="Local SBOM Dependency Audit",
        target=info,
        command=f"sbom_audit {info}",
        safety_status="SAFE_LOCAL_READ_ONLY",
        approved=True,
        metadata={"ecosystem": eco, "dependencies": len(deps), "findings": len(findings)},
    )
    return SBOMAuditResult(manifest_path=info, ecosystem=eco, dependencies=deps, findings=findings)


class DependencyAuditAgent:
    """Local SBOM & supply-chain dependency audit specialist agent."""

    name = "dependency"
    description = "Dependency & SBOM Audit Agent: offline vulnerability and version-pin check for requirements.txt / package.json."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True

    def __init__(self, workspace_root: Optional[str] = None, audit_logger: Optional[AuditLogger] = None) -> None:
        self.workspace_root = workspace_root or os.getcwd()
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def audit(self, manifest_path: str) -> Dict[str, Any]:
        res = audit_sbom_manifest(manifest_path, workspace_root=self.workspace_root, audit_logger=self.audit_logger)
        return res.__dict__
