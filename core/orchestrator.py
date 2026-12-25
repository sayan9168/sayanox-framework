"""
Sayanox Framework - Autonomous Multi-Agent Orchestrator
Routes missions to specialized agents (Recon, Exploit/Safe PoC, Report, or Plugin agents),
supports multi-step workflows, and strictly enforces:
  - Hardcoded blocklist
  - Target authorization scope checks
  - Human-in-the-Loop approval (`y/n/review`)
  - Rate limiting & throttling
  - Audit logging & context-aware persistent memory
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from core.llm_client import ask_ai
from core.llm_optimizer import heuristic_route_mission
from core.memory import get_recent_lessons, get_recent_history, learn_from_session
from core.model_router import offline_generate_command
from core.policy import StrictPolicy, evaluate_command_against_policy, load_policy
from core.power_manager import PowerGovernor
from core.prompts import DEFAULT_PROMPT_MANAGER, PromptManager
from core.recovery import classify_tool_error
from core.safety import (
    ApprovalDecision,
    SafetyVerdict,
    check_command_safety,
    check_target_authorization,
    extract_target_hint,
    human_in_the_loop_approve,
)
from core.throttle import DEFAULT_ACTIVE_RATE_LIMITER, RateLimiter
from core.utils import clean_command
from core.work_mode import is_work_mode_active, try_execute_direct_work_mission


@dataclass
class MissionResult:
    """Structured outcome of running a mission through the orchestrator."""
    mission: str
    category: str
    target: Optional[str] = None
    command: Optional[str] = None
    approved: bool = False
    approval_action: str = ""
    output: str = ""
    report: Optional[str] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    safety_verdict: Optional[SafetyVerdict] = None
    audit_entries: List[Dict[str, Any]] = field(default_factory=list)


def route_mission(
    mission: str,
    ask_fn: Optional[Callable[..., str]] = None,
    prompt_manager: Optional[PromptManager] = None,
    use_llm: bool = True,
    small_model: bool = True,
    extra_agents: Optional[Sequence[str]] = None,
) -> str:
    """
    Autonomously route a user mission to recon, exploit, report, or a registered plugin agent.
    Uses local LLM with prompt-configured router plus deterministic fallback for small-model reliability.
    """
    pm = prompt_manager or DEFAULT_PROMPT_MANAGER
    known_categories = ["recon", "exploit", "report"] + [a.lower() for a in (extra_agents or [])]

    # First check if a registered custom plugin agent explicitly matches
    lower_mission = (mission or "").lower()
    if extra_agents:
        for agent_name in extra_agents:
            if agent_name.lower() in lower_mission:
                return agent_name.lower()

    if use_llm:
        caller = ask_fn if ask_fn is not None else ask_ai
        system_prompt = pm.get("router", small_model=small_model)
        raw = caller(mission, system_prompt=system_prompt, temp=0.0, max_tokens=32).lower().strip()
        if raw and not raw.startswith("[error]"):
            for cat in known_categories:
                if cat in raw.split() or raw == cat:
                    return cat

    return heuristic_route_mission(mission)


def _builtin_tool_fallback(cmd: str) -> Optional[str]:
    """Pure-Python built-in fallback when external CLI recon binaries (nmap/whois/nslookup/whatweb) are absent."""
    low = (cmd or "").strip().lower()
    target = extract_target_hint(cmd)
    try:
        if low.startswith("nmap ") and target:
            from recon.port_scanner import scan_ports
            from core.throttle import RateLimiter
            sc = scan_ports(target, authorized=True, low_resource=True, rate_limiter=RateLimiter(min_delay=0.0))
            ports = [f"  - {p.port}/{p.service} ({p.banner or p.version or 'open'})" for p in sc.ports] or ["  (no open common ports)"]
            return f"[BUILTIN FALLBACK: pure-Python TCP Port Scan on {target}]\n" + "\n".join(ports)
        if (low.startswith("nslookup ") or low.startswith("dig ") or low.startswith("host ")) and target:
            from core.work_mode import _pure_python_dns_lookup
            dr = _pure_python_dns_lookup(target)
            if dr["ok"]:
                return f"[BUILTIN FALLBACK: pure-Python DNS Lookup for {target}] " + ", ".join(dr["addresses"])
        if low.startswith("whois ") and target:
            from recon.whois_audit import audit_domain_registration
            wr = audit_domain_registration(target, authorized=True)
            return f"[BUILTIN FALLBACK: pure-Python RDAP/WHOIS Audit for {target}]\n{wr.__dict__}"
        if low.startswith("whatweb ") and target:
            from recon.http_audit import audit_http_security
            url = f"http://{target}" if not target.startswith("http") else target
            hr = audit_http_security(url, authorized=True)
            return f"[BUILTIN FALLBACK: pure-Python HTTP Security Audit for {target}]\n{hr.__dict__}"
    except Exception as e:
        return f"[BUILTIN FALLBACK ERROR] {e}"
    return None


def execute_approved_command(
    cmd: str,
    timeout: int = 180,
    rate_limiter: Optional[RateLimiter] = None,
    is_active: bool = False,
) -> tuple[int, str]:
    """
    Execute an approved command, strictly re-verifying the hardcoded blocklist right before launch.
    """
    verdict = check_command_safety(cmd)
    if not verdict.safe:
        return -1, f"[SAFETY BLOCK] Refused execution: {'; '.join(verdict.reasons)}"

    if is_active or verdict.is_active:
        limiter = rate_limiter if rate_limiter is not None else DEFAULT_ACTIVE_RATE_LIMITER
        limiter.wait()

    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = result.stdout or ""
        err = result.stderr or ""
        combined = (out + "\n" + err).strip() or "(no output)"
        if result.returncode != 0 and ("not found" in err.lower() or "not recognized" in err.lower()):
            fb = _builtin_tool_fallback(cmd)
            if fb is not None:
                return 0, fb
        return int(result.returncode), combined
    except subprocess.TimeoutExpired:
        return 124, f"[TIMEOUT] Command exceeded {timeout} seconds"
    except Exception as e:
        return -1, f"[ERROR] {e}"


class MultiAgentOrchestrator:
    """
    Coordinates routing, specialized agent execution, safety gates, throttling, audit logging,
    and persistent memory across Sayanox agents.
    """

    def __init__(
        self,
        ask_fn: Optional[Callable[..., str]] = None,
        prompt_manager: Optional[PromptManager] = None,
        audit_logger: Optional[AuditLogger] = None,
        rate_limiter: Optional[RateLimiter] = None,
        memory_file: Optional[str] = None,
        policy: Optional[StrictPolicy] = None,
        power_governor: Optional[PowerGovernor] = None,
    ) -> None:
        self.ask_fn = ask_fn or ask_ai
        self.prompt_manager = prompt_manager or DEFAULT_PROMPT_MANAGER
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER
        self.rate_limiter = rate_limiter or DEFAULT_ACTIVE_RATE_LIMITER
        self.memory_file = memory_file
        self.policy = policy or load_policy()
        self.power_governor = power_governor
        self._custom_agents: Dict[str, Callable[[str], str]] = {}

    def register_agent(self, name: str, handler: Callable[[str], str]) -> None:
        """Register a modular custom agent without modifying core orchestrator code."""
        key = name.strip().lower()
        if not key:
            raise ValueError("Agent name must be non-empty.")
        self._custom_agents[key] = handler

    def list_agents(self) -> List[str]:
        return ["recon", "exploit", "report"] + sorted(self._custom_agents.keys())

    def run(
        self,
        mission: str,
        authorized: bool = False,
        allowed_targets: Optional[Sequence[str]] = None,
        non_interactive: bool = False,
        input_fn: Callable[[str], str] = input,
        target: Optional[str] = None,
        auto_install_tools: bool = False,
        small_model: bool = True,
        llm_enabled: bool = True,
        learn_memory: bool = True,
        work_mode: Optional[bool] = None,
    ) -> MissionResult:
        """
        Execute a mission end-to-end through strict routing, safety, HITL (or Safe Work Mode),
        execution, reporting, audit logging, and memory update.
        """
        work_on = is_work_mode_active(self.policy, work_mode=work_mode)
        if self.power_governor is not None:
            gov_check = self.power_governor.assess(estimated_ram_mb=16.0, cpu_heavy=False)
            if not gov_check.can_proceed:
                return MissionResult(
                    mission=mission,
                    category="governor",
                    target=target,
                    approved=False,
                    approval_action="resource_paused",
                    output="[PHONE GUARD PAUSED] " + "; ".join(gov_check.reasons),
                )
            if gov_check.effective_profile.prefer_builtin_fallbacks:
                small_model = True
                self.power_governor.cooperative_yield()

        # Direct everyday local/dev/authorized work missions ("list files", "git status", "check ports on 127.0.0.1", "run tests", etc.)
        direct_res = try_execute_direct_work_mission(
            mission=mission,
            authorized=authorized,
            allowed_targets=allowed_targets,
            auto_approve_safe=work_on,
            non_interactive=non_interactive,
            input_fn=input_fn,
            policy=self.policy,
            audit_logger=self.audit_logger,
        )
        if direct_res is not None:
            return MissionResult(
                mission=mission,
                category=direct_res.get("category", "workspace"),
                target=direct_res.get("target") or target,
                command=direct_res.get("command"),
                approved=bool(direct_res.get("approved", False)),
                approval_action=str(direct_res.get("action", "direct_local")),
                output=str(direct_res.get("output", "")),
            )

        extracted_target = target or extract_target_hint(mission)
        category = route_mission(
            mission,
            ask_fn=self.ask_fn,
            prompt_manager=self.prompt_manager,
            use_llm=llm_enabled,
            small_model=small_model,
            extra_agents=list(self._custom_agents.keys()),
        )
        audit_entries: List[Dict[str, Any]] = []
        audit_entries.append(
            self.audit_logger.record(
                event_type="mission_received",
                mission=mission,
                target=extracted_target,
                metadata={"category": category, "authorized_flag": authorized},
            )
        )

        # Report category uses persistent history + report agent
        if category == "report":
            from agents.report_agent import generate_report

            history = get_recent_history(limit=5, target=extracted_target, memory_file=self.memory_file)
            report_text = generate_report(history, mission, ask_fn=self.ask_fn, prompt_manager=self.prompt_manager)
            audit_entries.append(
                self.audit_logger.record(
                    event_type="report_generated",
                    mission=mission,
                    target=extracted_target,
                    safety_status="SAFE_TEXT_ONLY",
                    output_preview=report_text[:300],
                )
            )
            if learn_memory:
                learn_from_session(mission, [{"command": "(report)", "approved": True, "output": report_text[:500]}], target=extracted_target, memory_file=self.memory_file)
            return MissionResult(
                mission=mission,
                category="report",
                target=extracted_target,
                approved=True,
                approval_action="text_only",
                report=report_text,
                audit_entries=audit_entries,
            )

        # Generate command from the selected specialist agent (or safe offline engine if LLM offline)
        if category in self._custom_agents:
            cmd = self._custom_agents[category](mission)
        elif not llm_enabled:
            cmd = offline_generate_command(mission, category=category)
        elif category == "exploit":
            from agents.exploit_agent import generate_command as exploit_cmd

            cmd = exploit_cmd(
                mission,
                ask_fn=self.ask_fn,
                prompt_manager=self.prompt_manager,
                auto_install=auto_install_tools,
                small_model=small_model,
                memory_file=self.memory_file,
            )
        else:
            from agents.recon_agent import generate_command as recon_cmd

            cmd = recon_cmd(
                mission,
                ask_fn=self.ask_fn,
                prompt_manager=self.prompt_manager,
                auto_install=auto_install_tools,
                small_model=small_model,
                memory_file=self.memory_file,
            )

        if not cmd:
            verdict = check_command_safety("")
            audit_entries.append(
                self.audit_logger.record(
                    event_type="command_generation_failed",
                    mission=mission,
                    target=extracted_target,
                    safety_status="EMPTY_OR_BLOCKED",
                    approved=False,
                )
            )
            return MissionResult(
                mission=mission,
                category=category,
                target=extracted_target,
                approved=False,
                approval_action="no_safe_command",
                output="[SAYANOX] No safe command generated. Aborting.",
                safety_verdict=verdict,
                audit_entries=audit_entries,
            )

        # Evaluate strict hardcoded blocklist + policy-as-code first
        policy_ok, policy_msg, verdict = evaluate_command_against_policy(cmd, self.policy, agent_role=category)
        if not policy_ok:
            audit_entries.append(
                self.audit_logger.record(
                    event_type="policy_blocked",
                    mission=mission,
                    target=extracted_target,
                    command=cmd,
                    safety_status="BLOCKED",
                    approved=False,
                    output_preview=policy_msg,
                )
            )
            return MissionResult(
                mission=mission,
                category=category,
                target=extracted_target,
                command=cmd,
                approved=False,
                approval_action="auto_blocked",
                output=f"[SAYANOX] {policy_msg}",
                safety_verdict=verdict,
                audit_entries=audit_entries,
            )
        effective_target = extracted_target or verdict.target
        audit_entries.append(
            self.audit_logger.record(
                event_type="command_proposed",
                mission=mission,
                target=effective_target,
                command=cmd,
                safety_status="SAFE" if verdict.safe else "BLOCKED",
                metadata={"risk_level": verdict.risk_level, "reasons": verdict.reasons},
            )
        )
        if not verdict.safe:
            return MissionResult(
                mission=mission,
                category=category,
                target=effective_target,
                command=cmd,
                approved=False,
                approval_action="auto_blocked",
                output="[SAYANOX] Command failed strict safety check. Aborting.",
                safety_verdict=verdict,
                audit_entries=audit_entries,
            )

        # Strict target authorization check (enforce allowlist / external target authorization for active scans)
        scope_note = ""
        if effective_target and (verdict.is_active or allowed_targets):
            scope_ok, scope_note = check_target_authorization(
                effective_target,
                authorized=authorized,
                allowed_targets=allowed_targets,
            )
            if not scope_ok:
                audit_entries.append(
                    self.audit_logger.record(
                        event_type="scope_denied",
                        mission=mission,
                        target=effective_target,
                        command=cmd,
                        safety_status="SCOPE_DENIED",
                        approved=False,
                        output_preview=scope_note,
                    )
                )
                return MissionResult(
                    mission=mission,
                    category=category,
                    target=effective_target,
                    command=cmd,
                    approved=False,
                    approval_action="scope_denied",
                    output=scope_note,
                    safety_verdict=verdict,
                    audit_entries=audit_entries,
                )

        # Human-in-the-Loop approval (y/n/review) OR auto-approve safe command in Work Mode
        decision: ApprovalDecision = human_in_the_loop_approve(
            cmd,
            input_fn=input_fn,
            non_interactive=non_interactive,
            scope_note=scope_note,
            auto_approve_safe=work_on,
        )
        audit_entries.append(
            self.audit_logger.record(
                event_type="hitl_decision",
                mission=mission,
                target=effective_target,
                command=decision.command,
                safety_status="SAFE" if decision.verdict.safe else "BLOCKED",
                approval_action=decision.action,
                approved=decision.approved,
                output_preview=decision.note,
            )
        )

        output = ""
        if decision.approved:
            exit_code, output = execute_approved_command(
                decision.command,
                rate_limiter=self.rate_limiter,
                is_active=decision.verdict.is_active,
            )
            recovery = classify_tool_error(decision.command, output) if exit_code != 0 else None
            audit_entries.append(
                self.audit_logger.record(
                    event_type="command_executed",
                    mission=mission,
                    target=effective_target,
                    command=decision.command,
                    safety_status="SAFE",
                    approval_action=decision.action,
                    approved=True,
                    exit_code=exit_code,
                    output_preview=output[:500],
                    metadata={"recovery": recovery.__dict__ if recovery else None},
                )
            )
            if recovery and recovery.can_recover:
                output += f"\n[RECOVERY SUGGESTION] {recovery.suggested_action}"
        else:
            output = decision.note

        if learn_memory:
            learn_from_session(
                mission,
                [{"command": decision.command, "approved": decision.approved, "output": output}],
                target=effective_target,
                memory_file=self.memory_file,
            )

        return MissionResult(
            mission=mission,
            category=category,
            target=effective_target,
            command=decision.command,
            approved=decision.approved,
            approval_action=decision.action,
            output=output,
            safety_verdict=decision.verdict,
            audit_entries=audit_entries,
        )
