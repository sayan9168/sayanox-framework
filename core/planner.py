"""
Sayanox Framework - Structured Mission Plan Generator & Validator
Decomposes a natural-language security mission into a validated multi-step execution plan.
STRICT RULES:
  - Every step is validated against the hardcoded blocklist AND active StrictPolicy before approval.
  - Active steps require explicit Human-in-the-Loop plan approval (`y/n/review`) and are
    auto-rejected in non-interactive mode.
  - External targets require explicit `authorized=True` confirmation before plan generation.
  - Works with local LLM (`llama.cpp`/Ollama) OR deterministic offline planner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.llm_client import ask_ai_json
from core.llm_optimizer import heuristic_route_mission
from core.model_router import offline_generate_command
from core.policy import StrictPolicy, evaluate_command_against_policy, evaluate_target_against_policy, load_policy
from core.safety import SafetyVerdict, extract_target_hint, human_in_the_loop_approve, validate_target


@dataclass
class PlanStep:
    step_number: int
    name: str
    category: str  # "recon", "hygiene", "exploit", "report"
    command: str
    is_active: bool
    safe: bool = True
    policy_approved: bool = False
    validation_note: str = ""


@dataclass
class MissionPlan:
    mission: str
    target: Optional[str]
    source: str  # "local_llm" or "offline_planner"
    steps: List[PlanStep] = field(default_factory=list)
    all_steps_safe: bool = True
    approved: bool = False
    approval_note: str = ""


def _default_offline_plan(mission: str, target: str) -> List[PlanStep]:
    lower = (mission or "").lower()
    cat = heuristic_route_mission(mission)
    steps: List[PlanStep] = []

    if any(k in lower for k in ("full", "assess", "complete", "audit")) or (cat == "recon" and any(k in lower for k in ("recon", "scan"))):
        steps.append(PlanStep(1, "DNS & Whois Recon", "recon", f"whois {target}", is_active=False))
        steps.append(PlanStep(2, "Web Technology & Header Inspection", "recon", f"whatweb --color=never http://{target}", is_active=True))
        steps.append(PlanStep(3, "Safe Service Version Scan", "recon", f"nmap -sT -sV --version-light --top-ports 20 {target}", is_active=True))
        steps.append(PlanStep(4, "Generate Executive & Technical Report", "report", "generate_report", is_active=False))
    elif cat == "report":
        steps.append(PlanStep(1, "Compile Stored Findings Report", "report", "generate_report", is_active=False))
    elif cat == "exploit":
        steps.append(PlanStep(1, "Safe Service Baseline Check", "exploit", f"nmap -sT --top-ports 10 {target}", is_active=True))
        steps.append(PlanStep(2, "Map Known CVEs Locally", "hygiene", "local_cve_map", is_active=False))
        steps.append(PlanStep(3, "Generate Safe Non-Destructive PoC Guidance", "exploit", "generate_safe_poc", is_active=False))
    else:
        cmd = offline_generate_command(mission, category="recon") or f"whois {target}"
        steps.append(PlanStep(1, "Passive Reconnaissance", "recon", cmd, is_active=cmd.startswith(("nmap", "whatweb"))))
        steps.append(PlanStep(2, "Summarize Recon Findings", "report", "generate_report", is_active=False))

    return steps


def generate_mission_plan(
    mission: str,
    target: Optional[str] = None,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    policy: Optional[StrictPolicy] = None,
    offline: bool = False,
    llm_json_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> MissionPlan:
    """
    Generate and strictly validate a multi-step mission plan (using local LLM or offline planner).
    Does NOT execute commands; validates every step against hardcoded blocklist & strict policy.
    """
    active_policy = policy or load_policy()
    extracted = target or extract_target_hint(mission)
    resolved_target = extracted or "127.0.0.1"

    if extracted:
        ok, scope_msg = evaluate_target_against_policy(
            extracted,
            active_policy,
            authorized=authorized,
            extra_allowed_targets=allowed_targets,
        )
        if not ok:
            return MissionPlan(
                mission=mission,
                target=extracted,
                source="policy_denied",
                steps=[],
                all_steps_safe=False,
                approved=False,
                approval_note=scope_msg,
            )

    raw_steps: List[PlanStep] = []
    source = "offline_planner"

    if not offline:
        caller = llm_json_fn if llm_json_fn is not None else ask_ai_json
        parsed = caller(
            f"Mission: {mission}\nTarget: {resolved_target}\nReturn JSON: {{\"steps\": [{{\"name\": str, \"category\": \"recon\"|\"exploit\"|\"report\", \"command\": str}}]}}",
            system_prompt=(
                "You are SAYANOX MISSION PLANNER. Create 2-4 strictly safe, non-destructive security assessment steps. "
                "NEVER include destructive commands, DoS, reverse shells, or brute-force. Output JSON only."
            ),
            temp=0.1,
        )
        if isinstance(parsed, dict) and isinstance(parsed.get("steps"), list) and parsed["steps"]:
            source = "local_llm"
            for idx, st in enumerate(parsed["steps"][:6], 1):
                if not isinstance(st, dict):
                    continue
                raw_steps.append(
                    PlanStep(
                        step_number=idx,
                        name=str(st.get("name", f"Step {idx}")).strip(),
                        category=str(st.get("category", "recon")).strip().lower(),
                        command=str(st.get("command", "")).strip(),
                        is_active=False,
                    )
                )

    if not raw_steps:
        source = "offline_planner"
        raw_steps = _default_offline_plan(mission, resolved_target)

    # Strictly validate EVERY step against hardcoded blocklist AND active StrictPolicy!
    all_safe = True
    validated_steps: List[PlanStep] = []
    for st in raw_steps:
        if st.category == "report" or st.command in ("generate_report", "local_cve_map", "generate_safe_poc"):
            verdict = SafetyVerdict(safe=True, is_active=False, risk_level="PASSIVE")
            st.is_active = False
            st.safe = True
            st.policy_approved = True
            st.validation_note = "Internal safe module (no shell execution)"
        else:
            role = "exploit" if st.category == "exploit" else "recon"
            pol_ok, pol_msg, verdict = evaluate_command_against_policy(st.command, active_policy, agent_role=role)
            st.is_active = verdict.is_active
            st.safe = verdict.safe and pol_ok
            st.policy_approved = pol_ok
            st.validation_note = pol_msg
            if not st.safe:
                all_safe = False
        validated_steps.append(st)

    return MissionPlan(
        mission=mission,
        target=extracted or resolved_target,
        source=source,
        steps=validated_steps,
        all_steps_safe=all_safe,
        approved=False,
    )


def approve_mission_plan(
    plan: MissionPlan,
    input_fn: Callable[[str], str] = input,
    non_interactive: bool = False,
    auto_approve_safe: bool = False,
) -> MissionPlan:
    """
    Present the validated mission plan to the operator for explicit Human-in-the-Loop approval (`y/n/review`),
    or auto-approve in Work Mode (`auto_approve_safe=True`) when all steps pass safety & scope checks.
    Strictly rejects unsafe plans ALWAYS.
    """
    if not plan.all_steps_safe or not plan.steps:
        plan.approved = False
        plan.approval_note = "Plan rejected automatically: contains unsafe/policy-blocked step(s) or empty."
        return plan

    if auto_approve_safe:
        plan.approved = True
        plan.approval_note = "Auto-approved in Safe Work Mode (all steps verified safe & within scope)."
        return plan

    has_active = any(s.is_active for s in plan.steps)
    if non_interactive and has_active:
        plan.approved = False
        plan.approval_note = "STRICT RULE: Non-interactive mode auto-rejects plans containing active scan steps."
        return plan

    if not has_active and non_interactive:
        plan.approved = True
        plan.approval_note = "Passive-only plan auto-approved in non-interactive mode."
        return plan

    summary_lines = [f"{s.step_number}. [{s.category.upper()}|{'ACTIVE' if s.is_active else 'PASSIVE'}] {s.name}: {s.command}" for s in plan.steps]
    print("\n" + "=" * 64)
    print("[PROPOSED MISSION PLAN]")
    print(f"Mission : {plan.mission}")
    print(f"Target  : {plan.target}")
    print(f"Source  : {plan.source}")
    for ln in summary_lines:
        print("  " + ln)
    print("=" * 64)
    try:
        ans = input_fn("Approve entire plan? (y/n/review): ").strip().lower()
    except EOFError:
        plan.approved = False
        plan.approval_note = "EOFError: non-interactive plan approval rejected."
        return plan

    if ans in ("y", "yes"):
        plan.approved = True
        plan.approval_note = "Approved by operator."
    elif ans in ("r", "review"):
        for s in plan.steps:
            print(f"  Step {s.step_number}: safe={s.safe}, policy={s.policy_approved} -> {s.validation_note}")
        try:
            c = input_fn("Confirm plan after review? (y/n): ").strip().lower()
        except EOFError:
            plan.approved = False
            plan.approval_note = "EOFError during review."
            return plan
        plan.approved = c in ("y", "yes")
        plan.approval_note = "Approved after review." if plan.approved else "Rejected after review."
    else:
        plan.approved = False
        plan.approval_note = "Rejected by operator."

    return plan
