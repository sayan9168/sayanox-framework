"""
Sayanox Framework - Configurable Strict Policy Engine (Policy-as-Code)
Loads organizational/operator guardrails from config/policy.yaml and validates
every command, tool, rate limit, and scope decision against strict policy invariants.

STRICT INVARIANTS (cannot be weakened by policy YAML):
  - Hardcoded destructive blocklist is ALWAYS enforced.
  - Human-in-the-Loop approval is ALWAYS required for active commands (`require_hitl` cannot be false).
  - Default credential checks NEVER exceed 2 factory-default pairs (no credential stuffing).
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from core.safety import SafetyVerdict, check_command_safety, check_target_authorization


DEFAULT_POLICY_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "policy.yaml")

HARD_MAX_THREADS = 8
HARD_MAX_DIR_PATHS = 100
HARD_MAX_DEFAULT_CRED_PAIRS = 2


DEFAULT_CODING_TOOLS = ["python3", "python", "pytest", "git", "ls", "cat", "pwd", "grep", "find", "echo", "wc", "head", "tail", "diff", "date", "hostname", "which"]
DEFAULT_SYSTEM_TOOLS = ["uname", "id", "whoami", "uptime", "df", "free", "ps", "ss", "netstat", "ip", "ls", "cat", "pwd", "git", "python3", "python", "pytest", "echo", "grep", "find", "wc", "head", "tail", "diff", "date", "hostname", "which"]


@dataclass
class StrictPolicy:
    policy_version: str = "4.0"
    passive_only: bool = False
    require_hitl: bool = True
    auto_approve_safe: bool = False
    require_external_authorization: bool = True
    strict_audit_hash_chain: bool = True
    phone_mode: bool = False
    power_profile: str = "balanced"
    allowed_tools: Dict[str, List[str]] = field(default_factory=lambda: {
        "recon": ["subfinder", "amass", "dnsx", "whois", "whatweb", "nmap", "rustscan", "dig", "nslookup"],
        "exploit": ["nmap", "sqlmap", "nikto", "whatweb"],
        "osint": ["whois", "dig", "nslookup"],
        "coding": list(DEFAULT_CODING_TOOLS),
        "system": list(DEFAULT_SYSTEM_TOOLS),
        "analyst": [],
        "defense": [],
        "dependency": [],
        "report": [],
    })
    max_requests_per_minute: int = 30
    min_active_delay_seconds: float = 0.5
    max_threads: int = 4
    max_dir_paths: int = 40
    max_default_cred_pairs: int = 2
    allowed_targets: List[str] = field(default_factory=list)
    ci_fail_on_severity: str = "HIGH"


def load_policy(policy_path: Optional[str] = None) -> StrictPolicy:
    """
    Load policy configuration from YAML, clamping limits against hard safety invariants.
    """
    path = os.path.abspath(policy_path or os.environ.get("SAYANOX_POLICY_FILE") or DEFAULT_POLICY_PATH)
    raw: Dict[str, Any] = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or {}
            if isinstance(loaded, dict):
                raw = loaded
        except Exception:
            raw = {}

    limits = raw.get("limits") if isinstance(raw.get("limits"), dict) else {}
    allowed_tools_raw = raw.get("allowed_tools") if isinstance(raw.get("allowed_tools"), dict) else {}

    allowed_tools = {
        "recon": [str(t).lower() for t in allowed_tools_raw.get("recon", ["subfinder", "amass", "dnsx", "whois", "whatweb", "nmap", "rustscan", "dig", "nslookup"])],
        "exploit": [str(t).lower() for t in allowed_tools_raw.get("exploit", ["nmap", "sqlmap", "nikto", "whatweb"])],
        "osint": [str(t).lower() for t in allowed_tools_raw.get("osint", ["whois", "dig", "nslookup"])],
        "coding": [str(t).lower() for t in allowed_tools_raw.get("coding", list(DEFAULT_CODING_TOOLS))],
        "system": [str(t).lower() for t in allowed_tools_raw.get("system", list(DEFAULT_SYSTEM_TOOLS))],
        "analyst": [str(t).lower() for t in allowed_tools_raw.get("analyst", [])],
        "defense": [str(t).lower() for t in allowed_tools_raw.get("defense", [])],
        "dependency": [str(t).lower() for t in allowed_tools_raw.get("dependency", [])],
        "report": [str(t).lower() for t in allowed_tools_raw.get("report", [])],
    }

    # Clamp bounds so YAML cannot disable hard safety invariants
    max_threads = max(1, min(int(limits.get("max_threads", 4)), HARD_MAX_THREADS))
    max_dir_paths = max(1, min(int(limits.get("max_dir_paths", 40)), HARD_MAX_DIR_PATHS))
    max_default_cred_pairs = max(1, min(int(limits.get("max_default_cred_pairs", 2)), HARD_MAX_DEFAULT_CRED_PAIRS))
    min_delay = max(0.0, float(limits.get("min_active_delay_seconds", 0.5)))
    max_rpm = max(1, min(int(limits.get("max_requests_per_minute", 30)), 120))

    allowed_targets_raw = raw.get("allowed_targets") or []
    allowed_targets = [str(t).strip().lower() for t in allowed_targets_raw if str(t).strip()]

    return StrictPolicy(
        policy_version=str(raw.get("policy_version", "4.0")),
        passive_only=bool(raw.get("passive_only", False)),
        require_hitl=True,  # HARD INVARIANT: interactive HITL available; auto_approve_safe handles Work Mode
        auto_approve_safe=bool(raw.get("auto_approve_safe", False)),
        require_external_authorization=bool(raw.get("require_external_authorization", True)),
        strict_audit_hash_chain=bool(raw.get("strict_audit_hash_chain", True)),
        phone_mode=bool(raw.get("phone_mode", False)),
        power_profile=str(raw.get("power_profile", "balanced")).lower(),
        allowed_tools=allowed_tools,
        max_requests_per_minute=max_rpm,
        min_active_delay_seconds=min_delay,
        max_threads=max_threads,
        max_dir_paths=max_dir_paths,
        max_default_cred_pairs=max_default_cred_pairs,
        allowed_targets=allowed_targets,
        ci_fail_on_severity=str(raw.get("ci_fail_on_severity", "HIGH")).upper(),
    )


def evaluate_command_against_policy(
    command: str,
    policy: StrictPolicy,
    agent_role: str = "recon",
) -> Tuple[bool, str, SafetyVerdict]:
    """
    Validate a proposed command against BOTH the hardcoded blocklist AND the active YAML strict policy.
    Returns (allowed, reason, verdict).
    """
    verdict = check_command_safety(command)
    if not verdict.safe:
        return False, "HARDCODED BLOCKLIST: " + "; ".join(verdict.reasons), verdict

    if policy.passive_only and verdict.is_active:
        return (
            False,
            f"POLICY VIOLATION: Policy is set to passive_only=true; active command '{command}' is prohibited.",
            verdict,
        )

    role = (agent_role or "recon").strip().lower()
    allowed = policy.allowed_tools.get(role)
    if allowed is not None and verdict.safe:
        first_token = _primary_token(command)
        if first_token and first_token not in allowed:
            return (
                False,
                f"POLICY VIOLATION: Tool '{first_token}' is not in policy allowed_tools for role '{role}' ({allowed}).",
                verdict,
            )

    return True, f"Complies with strict policy v{policy.policy_version} (HITL still required).", verdict


def evaluate_target_against_policy(
    target: str,
    policy: StrictPolicy,
    authorized: bool = False,
    extra_allowed_targets: Optional[Sequence[str]] = None,
) -> Tuple[bool, str]:
    """Validate target against policy allowed_targets + authorization requirements."""
    combined_scope: List[str] = list(policy.allowed_targets)
    if extra_allowed_targets:
        combined_scope.extend([str(t).strip().lower() for t in extra_allowed_targets if str(t).strip()])
    require_auth = authorized if policy.require_external_authorization else True
    return check_target_authorization(target, authorized=require_auth, allowed_targets=combined_scope or None)


def _primary_token(command: str) -> str:
    tokens = command.strip().split()
    skip = {"sudo", "env", "nohup", "nice", "timeout"}
    for tok in tokens:
        low = tok.lower()
        if low in skip or "=" in low:
            continue
        return low
    return ""
