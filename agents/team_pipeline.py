"""
Sayanox Framework - Phone-Friendly Multi-Agent Team Audit Pipeline
Orchestrates a lightweight, strictly read-only local defensive audit across multiple
specialist agents in sequence with PowerGovernor resource checks & cooperative yields:
  1. DependencyAuditAgent (offline local SBOM check)
  2. CodingAgent (AST & security lint on key workspace files)
  3. SystemHardeningAgent (local Termux/Linux host hardening)
  4. ComplianceAuditAgent (OWASP 2021 / CIS v8 compliance mapping)
  5. DefenseHardeningAgent (prioritized remediation playbook)

Designed specifically for phones (`ultra_light` / `balanced`): bounded file count,
cooperative yield between every agent, zero external network calls, zero file writes.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from agents.coding_agent import CodingAgent
from agents.compliance_agent import ComplianceAuditAgent
from agents.defense_agent import DefenseHardeningAgent
from agents.dependency_agent import DependencyAuditAgent
from agents.system_agent import SystemHardeningAgent
from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.power_manager import PowerGovernor


def run_local_team_audit(
    workspace_dir: Optional[str] = None,
    power_governor: Optional[PowerGovernor] = None,
    audit_logger: Optional[AuditLogger] = None,
    max_py_files: int = 5,
) -> Dict[str, Any]:
    """Run a phone-safe multi-agent defensive team audit on a local workspace directory."""
    root = os.path.abspath(workspace_dir or os.getcwd())
    gov = power_governor or PowerGovernor()
    audit = audit_logger or DEFAULT_AUDIT_LOGGER

    assessment = gov.assess(estimated_ram_mb=16.0, cpu_heavy=False)
    if not assessment.can_proceed:
        return {
            "ok": False,
            "error": "PowerGovernor paused multi-agent team audit: " + "; ".join(assessment.reasons),
            "recommendations": assessment.recommendations,
        }

    stages: List[Dict[str, Any]] = []
    all_findings: List[Dict[str, Any]] = []

    # Stage 1: DependencyAuditAgent (SBOM)
    gov.cooperative_yield()
    dep_agent = DependencyAuditAgent(workspace_root=root, audit_logger=audit)
    sbom_res = dep_agent.audit("requirements.txt")
    sbom_findings = sbom_res.get("findings", []) if isinstance(sbom_res, dict) else []
    all_findings.extend(sbom_findings)
    stages.append({
        "agent": "dependency",
        "ok": not bool(sbom_res.get("errors")),
        "findings_count": len(sbom_findings),
        "dependencies_checked": len(sbom_res.get("dependencies", [])),
    })

    # Stage 2: CodingAgent (bounded AST lint on up to max_py_files top-level/workspace .py files)
    gov.cooperative_yield()
    coding = CodingAgent(workspace_root=root, audit_logger=audit)
    py_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", ".venv", "venv", "__pycache__", ".pytest_cache"))
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                py_files.append(os.path.relpath(os.path.join(dirpath, fn), root))
                if len(py_files) >= max_py_files:
                    break
        if len(py_files) >= max_py_files:
            break

    code_issues_count = 0
    code_reviews: List[Dict[str, Any]] = []
    for rel in py_files:
        rev = coding.review_file(rel)
        code_reviews.append({"file": rel, "valid_syntax": rev.get("valid_syntax", True), "issues": len(rev.get("issues", []))})
        for iss in rev.get("issues", []):
            if iss.get("severity") in ("HIGH", "MEDIUM"):
                code_issues_count += 1
                all_findings.append({
                    "id": f"CODE-{iss.get('rule')}-{rel}",
                    "title": f"Code issue ({iss.get('rule')}) in {rel}:L{iss.get('line')}",
                    "vuln_type": iss.get("rule", "insecure_code"),
                    "severity": iss.get("severity", "MEDIUM"),
                    "description": iss.get("message", ""),
                    "remediation": iss.get("suggestion", "Refactor safely."),
                })
    stages.append({
        "agent": "coding",
        "ok": True,
        "files_reviewed": len(code_reviews),
        "significant_issues": code_issues_count,
    })

    # Stage 3: SystemHardeningAgent (local host self-audit)
    gov.cooperative_yield()
    sys_res = SystemHardeningAgent(audit_logger=audit).run_audit(workspace_dir=root)
    sys_findings = sys_res.get("findings", [])
    all_findings.extend(sys_findings)
    stages.append({
        "agent": "system",
        "ok": True,
        "host_score": sys_res.get("overall_hardening_score"),
        "findings_count": len(sys_findings),
    })

    # Stage 4: ComplianceAuditAgent (OWASP 2021 / CIS v8)
    gov.cooperative_yield()
    comp_rep = ComplianceAuditAgent(audit_logger=audit).evaluate_findings(all_findings, target=os.path.basename(root) or root)
    stages.append({
        "agent": "compliance",
        "ok": True,
        "compliance_score": comp_rep.compliance_score,
        "owasp_pass": f"{comp_rep.owasp_pass_count}/{comp_rep.owasp_total}",
    })

    # Stage 5: DefenseHardeningAgent (tailored playbook)
    gov.cooperative_yield()
    playbook = DefenseHardeningAgent().build_hardening_playbook(findings=all_findings, platform="nginx")
    stages.append({
        "agent": "defense",
        "ok": True,
        "hardening_items": playbook.get("hardening_items_count", 0),
    })

    audit.record(
        event_type="multi_agent_team_audit",
        mission="Local Multi-Agent Defensive Team Audit",
        target=root,
        command="team_audit",
        safety_status="SAFE_LOCAL_READ_ONLY",
        approved=True,
        metadata={"agents_run": len(stages), "total_findings": len(all_findings), "profile": assessment.effective_profile.name},
    )

    return {
        "ok": True,
        "workspace": root,
        "power_profile": assessment.effective_profile.name,
        "total_findings": len(all_findings),
        "compliance_score": comp_rep.compliance_score,
        "stages": stages,
        "findings": all_findings[:30],
    }
