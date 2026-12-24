"""
Sayanox Framework - One-Command 5-Second Phone Quick Check (`--quick-check`)
Designed specifically for Termux / Android / Kali NetHunter operators who want an
instant <1s health & safety check of their environment in one command:
  - PowerGovernor resource status (CPU / RAM / Battery / Profile)
  - Tamper-evident audit log SHA-256 hash chain verification
  - Strict YAML policy file validity & HITL enforcement check
  - Local phone/workspace quick security hygiene summary
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict, Optional

from core.audit import DEFAULT_AUDIT_LOG
from core.audit_integrity import verify_audit_log
from core.doctor import run_doctor_diagnostics
from core.policy import DEFAULT_POLICY_PATH, load_policy
from core.power_manager import PowerGovernor


def run_phone_quick_check(
    workspace_root: Optional[str] = None,
    audit_log_path: str = DEFAULT_AUDIT_LOG,
    policy_path: str = DEFAULT_POLICY_PATH,
) -> Dict[str, Any]:
    """Run a fast, zero-network, phone-friendly health & safety check in <1 second."""
    t0 = time.monotonic()
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    cwd_root = os.path.abspath(workspace_root or os.getcwd())
    # If invoked outside a Sayanox checkout (e.g. from ~ or /tmp), resolve config/plugins from repo_root
    root = cwd_root if os.path.isdir(os.path.join(cwd_root, "config")) else repo_root

    gov = PowerGovernor()
    assessment = gov.assess(estimated_ram_mb=8.0, cpu_heavy=False)

    eff_audit = audit_log_path if os.path.isabs(audit_log_path) else os.path.join(root, audit_log_path) if not os.path.isfile(audit_log_path) else audit_log_path
    eff_policy = policy_path if os.path.isabs(policy_path) else os.path.join(root, policy_path) if not os.path.isfile(policy_path) else policy_path

    audit_rep = verify_audit_log(eff_audit)
    policy = load_policy(eff_policy)
    doc = run_doctor_diagnostics(workspace_dir=root, skip_llm=True)

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    overall_ok = bool(
        audit_rep.valid
        and policy.require_hitl
        and doc.overall_healthy
        and assessment.can_proceed
    )

    checks = [
        {"check": "Power & Resource Governor", "ok": assessment.can_proceed, "detail": f"Profile={assessment.effective_profile.name}, CPU={assessment.snapshot.cpu_percent}%, RAM={assessment.snapshot.ram_percent}%"},
        {"check": "Tamper-Evident Audit Chain", "ok": audit_rep.valid, "detail": f"{audit_rep.hashed_entries}/{audit_rep.total_entries} hashed entries valid"},
        {"check": "Strict Policy & HITL Guard", "ok": policy.require_hitl, "detail": f"Policy v{policy.policy_version} active (HITL enforced)"},
        {"check": "Workspace Doctor Health", "ok": doc.overall_healthy, "detail": f"Healthy={doc.overall_healthy}"},
    ]

    return {
        "ok": overall_ok,
        "elapsed_ms": elapsed_ms,
        "checks": checks,
        "power_profile": assessment.effective_profile.name,
        "recommendations": assessment.recommendations,
    }
