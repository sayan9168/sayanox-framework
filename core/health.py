"""
Sayanox Framework - Startup Health Check
Verifies llama.cpp / local OpenAI-compatible API availability, security rules readiness,
audit log writability, resource health, and installed tools before starting any mission.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.llm_client import get_llm_config, health_check as llm_health_check
from core.platform_compat import PlatformInfo, detect_platform
from core.safety import check_command_safety
from core.system_monitor import ResourceGuardDecision, evaluate_resources, get_resource_snapshot


@dataclass
class StartupHealthReport:
    healthy_for_mission: bool
    llm_online: bool
    llm_details: Dict[str, Any]
    safety_ready: bool
    audit_writable: bool
    platform: PlatformInfo
    resources: ResourceGuardDecision
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def run_startup_health_check(
    require_llm: bool = True,
    llm_session: Optional[Any] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> StartupHealthReport:
    """
    Perform comprehensive startup health verification:
      1. Verify hardcoded safety blocklist is active and working
      2. Verify audit log directory/file is writable
      3. Check local llama.cpp / OpenAI-compatible LLM availability
      4. Inspect CPU/RAM/Battery resource posture
      5. Detect Termux / Kali NetHunter / Linux environment
    """
    plat = detect_platform()
    warnings: List[str] = []
    errors: List[str] = []

    # 1. Hardcoded safety self-test
    safety_ok = (
        not check_command_safety("rm -rf /").safe
        and not check_command_safety("shutdown now").safe
        and not check_command_safety("dd if=/dev/zero of=/dev/sda").safe
    )
    if not safety_ok:
        errors.append("CRITICAL: Hardcoded safety blocklist self-check failed!")

    # 2. Audit log writability check
    audit = audit_logger or DEFAULT_AUDIT_LOGGER
    audit_writable = True
    try:
        parent = os.path.dirname(os.path.abspath(audit.log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.path.exists(audit.log_path) and not os.access(audit.log_path, os.W_OK):
            audit_writable = False
            errors.append(f"Audit log is not writable: {audit.log_path}")
    except Exception as e:
        audit_writable = False
        errors.append(f"Audit log path check failed: {e}")

    # 3. Resource & battery check
    resources = evaluate_resources(get_resource_snapshot())
    if resources.should_pause:
        warnings.append("System resource thresholds currently exceeded: " + "; ".join(resources.reasons))
    elif resources.low_resource_mode:
        warnings.append("Running in low-resource mode (reduced concurrency & lightweight tool fallbacks).")

    # 4. Local LLM health check
    llm_details = llm_health_check(detailed=True, session=llm_session)
    llm_online = bool(llm_details.get("online"))
    if not llm_online:
        cfg = get_llm_config()
        msg = (
            f"Local LLM server is not reachable at {cfg['base_url']} "
            f"({llm_details.get('error') or 'connection failed'})"
        )
        if require_llm:
            errors.append(msg)
        else:
            warnings.append(msg + " (offline/utility mode)")

    healthy = safety_ok and audit_writable and (llm_online or not require_llm)
    return StartupHealthReport(
        healthy_for_mission=healthy,
        llm_online=llm_online,
        llm_details=llm_details,
        safety_ready=safety_ok,
        audit_writable=audit_writable,
        platform=plat,
        resources=resources,
        warnings=warnings,
        errors=errors,
    )
