"""
Sayanox Framework - Self-Diagnostics, Environment Check & Auto-Repair Doctor
Inspects Termux, Kali NetHunter, and standard Linux readiness:
  - Python version & required/optional packages
  - Directory/file permissions (`logs/`, `config/`, `plugins/`)
  - Hardcoded safety blocklist & strict policy integrity
  - Tamper-evident audit log hash-chain verification
  - Local LLM server connectivity (`llama.cpp` / Ollama)
  - System resources (CPU/RAM/Battery) & free disk space
Provides platform-specific fix commands and optional `--fix-safe` directory creation.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER
from core.audit_integrity import verify_audit_log
from core.health import run_startup_health_check
from core.platform_compat import detect_platform
from core.policy import load_policy


@dataclass
class DoctorCheck:
    name: str
    status: str  # "PASS", "WARN", "FAIL"
    detail: str
    fix_hint: str = ""


@dataclass
class DoctorReport:
    platform: str
    overall_healthy: bool
    checks: List[DoctorCheck] = field(default_factory=list)
    fixes_applied: List[str] = field(default_factory=list)


def run_doctor_diagnostics(
    fix_safe: bool = False,
    skip_llm: bool = False,
    workspace_dir: Optional[str] = None,
) -> DoctorReport:
    """
    Run full Sayanox environment diagnostics and optionally create missing safe runtime directories.
    """
    root = os.path.abspath(workspace_dir or os.getcwd())
    plat = detect_platform(data_dir=root)
    checks: List[DoctorCheck] = []
    fixes_applied: List[str] = []

    # 1. Python runtime check
    py_ver = sys.version_info
    if py_ver >= (3, 8):
        checks.append(DoctorCheck("Python Version", "PASS", f"Python {py_ver.major}.{py_ver.minor}.{py_ver.micro}"))
    else:
        checks.append(DoctorCheck("Python Version", "FAIL", f"Python {py_ver.major}.{py_ver.minor} is too old (need 3.8+)", "Upgrade Python to 3.8+."))

    # 2. Required & optional Python dependencies
    for pkg, required in (("requests", True), ("yaml", True), ("psutil", False), ("cryptography", False), ("pytest", False)):
        installed = importlib.util.find_spec(pkg) is not None
        label = "Required" if required else "Optional"
        if installed:
            checks.append(DoctorCheck(f"Package: {pkg}", "PASS", f"{label} package '{pkg}' available"))
        else:
            pip_cmd = "pip install" if plat.is_termux else "pip3 install"
            checks.append(
                DoctorCheck(
                    f"Package: {pkg}",
                    "FAIL" if required else "WARN",
                    f"{label} package '{pkg}' not installed",
                    f"{pip_cmd} {pkg}" if not required else f"{pip_cmd} -r requirements.txt",
                )
            )

    # 3. Runtime directories & permissions
    for rel_dir in ("logs", "config", "plugins"):
        full = os.path.join(root, rel_dir)
        if os.path.isdir(full):
            checks.append(DoctorCheck(f"Directory: {rel_dir}/", "PASS", f"Exists ({full})"))
        elif fix_safe:
            os.makedirs(full, exist_ok=True)
            fixes_applied.append(f"Created directory {full}")
            checks.append(DoctorCheck(f"Directory: {rel_dir}/", "PASS", f"Created ({full})"))
        else:
            status = "WARN" if rel_dir == "logs" else "FAIL"
            checks.append(DoctorCheck(f"Directory: {rel_dir}/", status, f"Missing: {full}", f"mkdir -p {rel_dir}"))

    # 4. Hardcoded safety blocklist & strict policy
    health = run_startup_health_check(require_llm=False, audit_logger=DEFAULT_AUDIT_LOGGER)
    if health.safety_ready:
        checks.append(DoctorCheck("Hardcoded Safety Blocklist", "PASS", "Destructive command blocklist self-test passed"))
    else:
        checks.append(DoctorCheck("Hardcoded Safety Blocklist", "FAIL", "Safety blocklist self-test FAILED"))

    policy_path = os.path.join(root, "config", "policy.yaml")
    pol = load_policy(policy_path if os.path.isfile(policy_path) else None)
    checks.append(DoctorCheck("Strict Policy Engine", "PASS", f"Policy v{pol.policy_version} loaded (require_hitl={pol.require_hitl}, passive_only={pol.passive_only})"))

    # 5. Audit log integrity
    audit_rep = verify_audit_log(DEFAULT_AUDIT_LOGGER.log_path)
    if not audit_rep.exists:
        checks.append(DoctorCheck("Audit Log Integrity", "PASS", "Audit log not yet created (will be initialized on first mission)"))
    elif audit_rep.valid:
        checks.append(DoctorCheck("Audit Log Integrity", "PASS", f"Hash chain valid ({audit_rep.hashed_entries}/{audit_rep.total_entries} hashed entries)"))
    else:
        checks.append(DoctorCheck("Audit Log Integrity", "FAIL", f"Tampering detected on lines: {audit_rep.tampered_lines}"))

    # 6. Local LLM status
    if health.llm_online:
        checks.append(DoctorCheck("Local LLM Server", "PASS", f"Online at {health.llm_details.get('endpoint')} ({health.llm_details.get('provider')})"))
    else:
        status = "WARN" if skip_llm else "FAIL"
        hint = "pkg install llama-cpp" if plat.is_termux else "Start llama.cpp: ./llama-server -m model.gguf --port 8080"
        checks.append(DoctorCheck("Local LLM Server", status, f"Offline ({health.llm_details.get('endpoint')})", hint))

    # 7. Disk space & resources
    try:
        free_gb = shutil.disk_usage(root).free / (1024 ** 3)
        if free_gb >= 1.0:
            checks.append(DoctorCheck("Disk Space", "PASS", f"{free_gb:.2f} GB free"))
        else:
            checks.append(DoctorCheck("Disk Space", "WARN", f"Low disk space: {free_gb:.2f} GB free", "Free disk space before running scans/reports."))
    except Exception:
        pass

    snap = health.resources.snapshot
    checks.append(
        DoctorCheck(
            "System Resources",
            "WARN" if health.resources.should_pause else "PASS",
            f"CPU {snap.cpu_percent:.1f}% | RAM {snap.ram_percent:.1f}% ({snap.backend}) | Battery: {snap.battery_percent if snap.battery_percent is not None else 'N/A'}",
        )
    )

    overall = not any(c.status == "FAIL" for c in checks)
    return DoctorReport(platform=plat.distro, overall_healthy=overall, checks=checks, fixes_applied=fixes_applied)
