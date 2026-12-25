"""
Sayanox Framework - Fast Safe Work Mode & Real Local Task Executor (`--work-mode`, `--exec`)
Makes Sayanox genuinely DO real everyday development, system, and authorized security work
("Kaj") smoothly on Termux, Kali NetHunter, and Linux without constant confirmation prompts:

  1. `run_safe_command(...)`:
     Executes safe local/dev/recon commands inside the workspace.
     - In Work Mode (`auto_approve_safe=True`): runs immediately without nagging `Approve? (y/n)`.
     - In Strict Mode (`auto_approve_safe=False`): asks `Approve? (y/n/review)` interactively.
     - HARD INVARIANT: Hardcoded destructive/abusive blocklist ALWAYS blocks execution even in Work Mode!

  2. `try_execute_direct_work_mission(...)`:
     Handles natural-language work tasks directly and returns real, actionable output:
     - Workspace file listing ("list files", "ls", "show workspace")
     - Git inspection ("git status", "git log", "git diff", "git branch")
     - Run unit tests ("run tests", "pytest")
     - Instant health / quick check ("quick check", "health check", "doctor")
     - Real pure-Python TCP port scan fallback ("check ports on 127.0.0.1") — works without nmap!
     - Real pure-Python DNS lookup fallback ("dns lookup example.com") — works without dig/nslookup!
     - Real pure-Python HTTP header check ("check headers http://127.0.0.1:...") — works without whatweb!
     - Live system resource info ("system info", "cpu ram", "disk space", "uptime")

  3. Hard Safety Boundaries Preserved:
     - Destructive OS/filesystem commands, reverse shells, DoS floods, brute-force/credential stuffing,
       and destructive SQL are ALWAYS blocked.
     - Active probing against external public hosts STILL requires explicit `--authorized` confirmation
       and respects `--scope` allowlists.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.policy import StrictPolicy, evaluate_command_against_policy, load_policy
from core.safety import (
    ApprovalDecision,
    check_target_authorization,
    extract_target_hint,
    human_in_the_loop_approve,
)
from recon.port_scanner import scan_ports


@dataclass
class CommandExecResult:
    ok: bool
    approved: bool
    action: str
    command: str
    exit_code: int
    output: str
    mode: str = "strict"
    reasons: List[str] = field(default_factory=list)


def is_work_mode_active(policy: Optional[StrictPolicy] = None, work_mode: Optional[bool] = None) -> bool:
    """Resolve effective Work Mode flag (explicit CLI/REPL override takes precedence)."""
    if work_mode is not None:
        return bool(work_mode)
    if policy is not None:
        return bool(getattr(policy, "auto_approve_safe", False))
    return bool(getattr(load_policy(), "auto_approve_safe", False))


def run_safe_command(
    command: str,
    cwd: Optional[str] = None,
    auto_approve_safe: bool = False,
    non_interactive: bool = False,
    input_fn: Callable[[str], str] = input,
    policy: Optional[StrictPolicy] = None,
    agent_role: str = "system",
    timeout: int = 60,
    audit_logger: Optional[AuditLogger] = None,
) -> CommandExecResult:
    """
    Validate, approve (auto in Work Mode or interactive y/n), and execute a safe command in `cwd`.
    Destructive/abusive commands are ALWAYS blocked regardless of Work Mode.
    """
    pol = policy or load_policy()
    audit = audit_logger or DEFAULT_AUDIT_LOGGER
    work_on = is_work_mode_active(pol, work_mode=auto_approve_safe)

    pol_ok, pol_msg, verdict = evaluate_command_against_policy(command, pol, agent_role=agent_role)
    if not pol_ok:
        audit.record(
            event_type="work_command_blocked",
            mission="Direct Command Execution",
            target=cwd or ".",
            command=command,
            safety_status="BLOCKED",
            approved=False,
            output_preview=pol_msg,
        )
        return CommandExecResult(
            ok=False,
            approved=False,
            action="auto_blocked",
            command=command,
            exit_code=1,
            output=pol_msg,
            mode="work" if work_on else "strict",
            reasons=[pol_msg],
        )

    decision: ApprovalDecision = human_in_the_loop_approve(
        command,
        input_fn=input_fn,
        non_interactive=non_interactive,
        scope_note="Safe local/workspace execution",
        auto_approve_safe=work_on,
    )
    audit.record(
        event_type="work_command_approval",
        mission="Direct Command Execution",
        target=cwd or ".",
        command=decision.command,
        safety_status="SAFE" if decision.verdict.safe else "BLOCKED",
        approval_action=decision.action,
        approved=decision.approved,
        output_preview=decision.note,
    )
    if not decision.approved:
        return CommandExecResult(
            ok=False,
            approved=False,
            action=decision.action,
            command=decision.command,
            exit_code=1,
            output=decision.note,
            mode="work" if work_on else "strict",
            reasons=[decision.note],
        )

    work_dir = os.path.abspath(cwd or os.getcwd())
    try:
        argv = shlex.split(decision.command)
        if not argv:
            return CommandExecResult(
                ok=False,
                approved=False,
                action="empty_command",
                command=decision.command,
                exit_code=1,
                output="Empty command.",
                mode="work" if work_on else "strict",
                reasons=["Empty command."],
            )
        proc = subprocess.run(
            argv,
            shell=False,
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip() or "(no output)"
        if len(out) > 8000:
            out = out[:8000] + "\n...[truncated]"
        audit.record(
            event_type="work_command_executed",
            mission="Direct Command Execution",
            target=work_dir,
            command=decision.command,
            safety_status="SAFE",
            approval_action=decision.action,
            approved=True,
            exit_code=int(proc.returncode),
            output_preview=out[:400],
        )
        return CommandExecResult(
            ok=(proc.returncode == 0),
            approved=True,
            action=decision.action,
            command=decision.command,
            exit_code=int(proc.returncode),
            output=out,
            mode="work" if work_on else "strict",
        )
    except subprocess.TimeoutExpired:
        return CommandExecResult(
            ok=False,
            approved=True,
            action=decision.action,
            command=decision.command,
            exit_code=124,
            output=f"[TIMEOUT] Command exceeded {timeout}s.",
            mode="work" if work_on else "strict",
        )
    except Exception as e:
        return CommandExecResult(
            ok=False,
            approved=True,
            action=decision.action,
            command=decision.command,
            exit_code=1,
            output=f"[ERROR] {e}",
            mode="work" if work_on else "strict",
        )


def _list_workspace_entries(cwd: str) -> str:
    skip = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "logs", "reports", "node_modules", ".sayanox_sessions", ".sayanox_kb", ".sayanox_code_backups"}
    entries = []
    for name in sorted(os.listdir(cwd)):
        if name in skip:
            continue
        full = os.path.join(cwd, name)
        if os.path.isdir(full):
            entries.append(f"[DIR]  {name}/")
        else:
            try:
                sz = os.path.getsize(full)
            except Exception:
                sz = 0
            entries.append(f"[FILE] {name} ({sz} bytes)")
    return f"Workspace ({cwd}) — {len(entries)} visible item(s):\n" + "\n".join(entries[:80])


def _pure_python_dns_lookup(host: str) -> Dict[str, Any]:
    try:
        infos = socket.getaddrinfo(host, None)
        addrs = sorted({item[4][0] for item in infos if item and item[4]})
        return {"ok": True, "host": host, "addresses": addrs}
    except Exception as e:
        return {"ok": False, "host": host, "error": str(e)}


def _pure_python_http_headers(target: str, authorized: bool, allowed_targets: Optional[Sequence[str]]) -> Dict[str, Any]:
    from recon.http_audit import audit_http_security
    url = target if target.lower().startswith(("http://", "https://")) else f"https://{target}"
    res = audit_http_security(url, authorized=authorized, allowed_targets=allowed_targets)
    return {
        "target": res.target,
        "status_code": res.status_code,
        "grade": getattr(res, "grade", ""),
        "findings": [f.__dict__ if hasattr(f, "__dict__") else f for f in getattr(res, "findings", [])],
        "errors": getattr(res, "errors", []),
    }


def try_execute_direct_work_mission(
    mission: str,
    cwd: Optional[str] = None,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    auto_approve_safe: bool = False,
    non_interactive: bool = False,
    input_fn: Callable[[str], str] = input,
    policy: Optional[StrictPolicy] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> Optional[Dict[str, Any]]:
    """
    Attempt to directly execute common everyday coding, workspace, system, and authorized
    local security work tasks without getting stuck on missing external tools or irrelevant
    `whois 127.0.0.1` fallbacks. Returns None if mission should go to standard orchestrator.
    """
    text = (mission or "").strip()
    low = text.lower()
    work_dir = os.path.abspath(cwd or os.getcwd())
    audit = audit_logger or DEFAULT_AUDIT_LOGGER

    # 1. List workspace files
    if re.search(r"^(list|show)\s+(all\s+)?files\b|^ls\b|workspace\s+files|files\s+in\s+workspace", low):
        out = _list_workspace_entries(work_dir)
        audit.record("direct_work_executed", "List Workspace Files", target=work_dir, command="list_files", safety_status="SAFE_LOCAL", approved=True)
        return {"handled": True, "category": "workspace", "command": "list_files", "approved": True, "action": "direct_local", "output": out}

    # 2. Safe read-only git inspection (status / log / diff / branch)
    m_git = re.search(r"\bgit\s+(status|log(?:\s+-n\s+\d+)?|diff|branch)\b", low)
    if m_git or low in ("git status", "check git", "show git status"):
        git_cmd = m_git.group(0) if m_git else "git status"
        res = run_safe_command(git_cmd, cwd=work_dir, auto_approve_safe=True, non_interactive=non_interactive, input_fn=input_fn, policy=policy, agent_role="coding", audit_logger=audit)
        return {"handled": True, "category": "coding", "command": res.command, "approved": res.approved, "action": res.action, "output": res.output, "exit_code": res.exit_code}

    # 3. Run unit tests (pytest)
    if re.search(r"\b(run\s+(unit\s+)?tests?|run\s+pytest)\b|^pytest\b", low):
        res = run_safe_command("pytest -q", cwd=work_dir, auto_approve_safe=auto_approve_safe, non_interactive=non_interactive, input_fn=input_fn, policy=policy, agent_role="coding", audit_logger=audit)
        return {"handled": True, "category": "coding", "command": res.command, "approved": res.approved, "action": res.action, "output": res.output, "exit_code": res.exit_code}

    # 4. Quick check / health check
    if re.search(r"\b(quick\s+check|health\s+check|system\s+health|doctor)\b", low) and not extract_target_hint(text):
        from core.quick_check import run_phone_quick_check
        qc = run_phone_quick_check(workspace_root=work_dir)
        lines = [f"[QUICK CHECK] OK={qc['ok']} ({qc['elapsed_ms']} ms, profile={qc['power_profile']})"]
        for chk in qc["checks"]:
            lines.append(f"  [{'PASS' if chk['ok'] else 'FAIL'}] {chk['check']}: {chk['detail']}")
        return {"handled": True, "category": "system", "command": "quick-check", "approved": True, "action": "direct_local", "output": "\n".join(lines)}

    # 5. Live system resources / info
    if re.search(r"\b(system\s+info|cpu\s+ram|resource\s+status|disk\s+space|show\s+resources)\b", low):
        from core.system_monitor import get_resource_snapshot
        snap = get_resource_snapshot()
        df_out = subprocess.run(["df", "-h", work_dir], capture_output=True, text=True, timeout=5).stdout.strip() if shutil.which("df") else ""
        out = (
            f"CPU: {snap.cpu_percent}% | RAM: {snap.ram_percent}% ({snap.ram_used_mb}/{snap.ram_total_mb} MB) "
            f"| Battery: {snap.battery_percent}% | Backend: {snap.backend}"
            + (f"\n\n{df_out}" if df_out else "")
        )
        return {"handled": True, "category": "system", "command": "system_info", "approved": True, "action": "direct_local", "output": out}

    # 6. Local / authorized TCP port scan (works even WITHOUT nmap installed!)
    if re.search(r"\b(check\s+ports?|scan\s+ports?|port\s+scan|open\s+ports?)\b", low):
        target = extract_target_hint(text) or "127.0.0.1"
        ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
        if not ok:
            return {"handled": True, "category": "recon", "target": target, "command": f"scan_ports {target}", "approved": False, "action": "scope_denied", "output": scope_msg}
        if shutil.which("nmap") and ("--nmap" in low):
            res = run_safe_command(f"nmap -sT --top-ports 20 {target}", cwd=work_dir, auto_approve_safe=auto_approve_safe, non_interactive=non_interactive, input_fn=input_fn, policy=policy, agent_role="recon", audit_logger=audit)
            return {"handled": True, "category": "recon", "target": target, "command": res.command, "approved": res.approved, "action": res.action, "output": res.output, "exit_code": res.exit_code}
        from core.throttle import RateLimiter
        delay = 0.0 if is_work_mode_active(policy, work_mode=auto_approve_safe) else 0.05
        scan = scan_ports(target, authorized=authorized, allowed_targets=allowed_targets, low_resource=True, rate_limiter=RateLimiter(min_delay=delay), audit_logger=audit)
        open_lines = [f"  - {p.port}/{p.service} ({p.banner or p.version or 'open'})" for p in scan.ports] or ["  (no common open ports found)"]
        out = f"Pure-Python TCP Port Scan on {target} ({scan.scanner_used}):\n" + "\n".join(open_lines)
        return {"handled": True, "category": "recon", "target": target, "command": f"python_scan_ports {target}", "approved": True, "action": "direct_builtin_scan", "output": out}

    # 7. Pure-Python DNS lookup (works even WITHOUT dig/nslookup!)
    if re.search(r"\b(dns\s+lookup|resolve\s+domain|check\s+dns)\b", low):
        target = extract_target_hint(text)
        if not target:
            return {"handled": True, "category": "recon", "command": "dns_lookup", "approved": False, "action": "need_target", "output": "Please specify a domain or IP (e.g., 'dns lookup example.com')."}
        ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
        if not ok:
            return {"handled": True, "category": "recon", "target": target, "command": f"dns_lookup {target}", "approved": False, "action": "scope_denied", "output": scope_msg}
        dns_res = _pure_python_dns_lookup(target)
        out = f"DNS Lookup for {target}: " + (", ".join(dns_res["addresses"]) if dns_res["ok"] else f"Error: {dns_res['error']}")
        return {"handled": True, "category": "recon", "target": target, "command": f"dns_lookup {target}", "approved": True, "action": "direct_builtin_dns", "output": out}

    # 8. Pure-Python HTTP Security Header Audit
    if re.search(r"\b(check\s+headers?|http\s+audit|security\s+headers?)\b", low):
        target = extract_target_hint(text) or "127.0.0.1"
        ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
        if not ok:
            return {"handled": True, "category": "recon", "target": target, "command": f"http_audit {target}", "approved": False, "action": "scope_denied", "output": scope_msg}
        hres = _pure_python_http_headers(target, authorized=authorized, allowed_targets=allowed_targets)
        return {"handled": True, "category": "recon", "target": target, "command": f"http_audit {target}", "approved": True, "action": "direct_builtin_http", "output": str(hres)}

    # 9. Safe natural-language shell command execution: "run command <cmd>" / "exec <cmd>"
    m_run = re.match(r"^(?:run\s+command|exec)\s+(.+)$", text, flags=re.IGNORECASE)
    if m_run:
        raw_cmd = m_run.group(1).strip()
        res = run_safe_command(raw_cmd, cwd=work_dir, auto_approve_safe=auto_approve_safe, non_interactive=non_interactive, input_fn=input_fn, policy=policy, agent_role="system", audit_logger=audit)
        return {"handled": True, "category": "system", "command": res.command, "approved": res.approved, "action": res.action, "output": res.output, "exit_code": res.exit_code}

    return None
