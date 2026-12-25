"""
Sayanox Framework - Interactive Safety-First Mission Console (REPL)
Provides an interactive terminal session for running missions, managing strict target scope
allowlists, executing safe recon/audits, reviewing findings, and generating reports while
strictly enforcing every safety rule (blocklist, scope guard, HITL y/n/review, policy, audit).
"""

from __future__ import annotations

import json
import os
from typing import Callable, List, Optional

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from core.orchestrator import MultiAgentOrchestrator
from core.policy import StrictPolicy, load_policy
from core.prompts import DEFAULT_PROMPT_MANAGER
from core.safety import validate_target


REPL_HELP = """
Sayanox Interactive Console Commands (Strict Rules Always Enforced):
  scope show                  - Show current strict allowed_targets scope
  scope add <target>          - Add an authorized target to strict scope
  scope clear                 - Clear scope allowlist
  authorize on|off            - Toggle explicit authorization confirmation for session
  policy                      - Show active strict security policy
  prompts                     - List configured YAML prompt keys
  prompt <key>                - Display a configured system prompt
  run <mission text>          - Dispatch mission via Multi-Agent Orchestrator
  work-mode on|off            - Toggle Safe Work Mode (auto-approve safe commands, no prompt nagging)
  exec <command>              - Execute a safe local/system command directly inside workspace
  offline on|off              - Toggle offline heuristic command generation
  agents                      - List all built-in & plugin specialist agents
  power                       - Show phone-friendly power profile & CPU/RAM/battery status
  phone on|off                - Toggle strict ultra-light phone-friendly mode
  dashboard                   - Render lightweight terminal security dashboard
  kb <query>                  - Search local offline Knowledge Base
  chat <question>             - Ask Security Analyst Agent about saved findings
  code-review <file.py>       - Coding Agent: instant AST & security lint on workspace file
  team-audit                  - Run phone-safe multi-agent local defensive team audit
  compliance                  - Run offline OWASP Top 10 (2021) & CIS v8 compliance audit
  triage-log <file>           - Bounded-memory read-only local security log triage
  regex <pattern>             - Explain regex pattern & check for ReDoS risk
  cve-search <query>          - Instant offline search over local config/cve_db.json
  quick-check                 - 5-second phone health, policy, power & audit chain check
  threat-model [dir]          - Threat Model Agent: offline STRIDE threat model for workspace
  docs [dir]                  - Docs Agent: offline workspace Markdown documentation generator
  poc-explain <topic>         - Safe PoC Explainer Agent: non-destructive plain-language guide
  network-advice [profile]    - Network Firewall Advisor Agent: advisory-only UFW/iptables/Nginx rules
  validate-file <file>        - Validate local JSON/YAML/TOML/.env syntax & secret exposure
  hash-file <file>            - Compute streaming SHA-256/SHA-512 hash of local file
  defang <indicator>          - Safely defang URL/domain/IP for reports
  refang <indicator>          - Restore defanged URL/domain/IP
  search-all <query>          - Universal bounded local search (sessions + audit + KB)
  code-snapshots [file]       - List Coding Agent workspace code backup snapshots
  audit [n]                   - Show last n audit entries
  findings                    - Show current session findings count & titles
  report [file.md]            - Render Markdown report for session findings
  help                        - Show this help message
  exit | quit                 - Exit interactive console
""".strip()


class SayanoxREPL:
    """Interactive mission console preserving strict safety rules across every command."""

    def __init__(
        self,
        orchestrator: Optional[MultiAgentOrchestrator] = None,
        policy: Optional[StrictPolicy] = None,
        audit_logger: Optional[AuditLogger] = None,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ) -> None:
        self.policy = policy or load_policy()
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER
        self.orchestrator = orchestrator or MultiAgentOrchestrator(audit_logger=self.audit_logger)
        self.input_fn = input_fn
        self.output_fn = output_fn
        self.allowed_targets: List[str] = list(self.policy.allowed_targets)
        self.authorized: bool = False
        self.offline_mode: bool = False
        self.phone_mode: bool = bool(getattr(self.policy, "phone_mode", False))
        self.work_mode: bool = bool(getattr(self.policy, "auto_approve_safe", False))
        self.session_findings: List[dict] = []
        self.running: bool = True

    def handle_line(self, raw_line: str) -> bool:
        """
        Process a single REPL line. Returns False when exiting (`exit`/`quit`), True otherwise.
        """
        line = (raw_line or "").strip()
        if not line:
            return True

        parts = line.split()
        cmd = parts[0].lower()
        rest = line[len(parts[0]):].strip()

        if cmd in ("exit", "quit"):
            self.running = False
            self.output_fn("[SAYANOX] Console closed.")
            return False

        if cmd == "help":
            self.output_fn(REPL_HELP)
            return True

        if cmd == "scope":
            sub = parts[1].lower() if len(parts) > 1 else "show"
            if sub == "show":
                self.output_fn(f"[SCOPE] Allowed targets: {self.allowed_targets or '(none - external targets require --authorized)'}")
            elif sub == "add" and len(parts) > 2:
                candidate = parts[2]
                valid, norm = validate_target(candidate)
                if not valid:
                    self.output_fn(f"[SCOPE ERROR] Invalid target rejected: {norm}")
                else:
                    if norm not in self.allowed_targets:
                        self.allowed_targets.append(norm)
                    self.output_fn(f"[SCOPE] Added '{norm}'. Current scope: {self.allowed_targets}")
            elif sub == "clear":
                self.allowed_targets.clear()
                self.output_fn("[SCOPE] Scope allowlist cleared.")
            else:
                self.output_fn("[SCOPE] Usage: scope show | scope add <target> | scope clear")
            return True

        if cmd == "authorize":
            val = parts[1].lower() if len(parts) > 1 else ""
            if val in ("on", "true", "yes"):
                self.authorized = True
                self.output_fn("[STRICT RULE] Session authorization enabled (you confirm explicit ownership / written permission for scoped targets).")
            elif val in ("off", "false", "no"):
                self.authorized = False
                self.output_fn("[STRICT RULE] Session authorization disabled.")
            else:
                self.output_fn(f"[AUTHORIZE] Current authorized flag: {self.authorized}. Usage: authorize on|off")
            return True

        if cmd == "policy":
            self.output_fn(json.dumps(self.policy.__dict__, indent=2))
            return True

        if cmd == "prompts":
            self.output_fn("Configured prompts: " + ", ".join(DEFAULT_PROMPT_MANAGER.list_keys()))
            return True

        if cmd == "prompt" and rest:
            self.output_fn(DEFAULT_PROMPT_MANAGER.get(rest))
            return True

        if cmd == "offline":
            val = parts[1].lower() if len(parts) > 1 else ""
            if val in ("on", "true", "1"):
                self.offline_mode = True
                self.output_fn("[MODE] Offline heuristic mode enabled.")
            elif val in ("off", "false", "0"):
                self.offline_mode = False
                self.output_fn("[MODE] Local LLM mode enabled.")
            else:
                self.output_fn(f"[MODE] offline_mode={self.offline_mode}")
            return True

        if cmd == "work-mode":
            val = parts[1].lower() if len(parts) > 1 else ""
            if val in ("on", "true", "1"):
                self.work_mode = True
                self.output_fn("[WORK MODE] ON — Safe local/authorized commands run automatically (destructive/abusive blocklist & external auth stay enforced).")
            elif val in ("off", "false", "0"):
                self.work_mode = False
                self.output_fn("[WORK MODE] OFF — Strict interactive y/n/review prompts enabled.")
            else:
                self.output_fn(f"[WORK MODE] work_mode={self.work_mode}")
            return True

        if cmd == "exec" and rest:
            from core.work_mode import run_safe_command
            res = run_safe_command(
                rest,
                auto_approve_safe=self.work_mode,
                input_fn=self.input_fn,
                policy=self.policy,
                agent_role="system",
                audit_logger=self.audit_logger,
            )
            self.output_fn(f"[EXEC:{res.mode.upper()}] exit={res.exit_code} action={res.action}\n{res.output}")
            return True

        if cmd == "agents":
            from agents.registry import AgentRegistry
            reg = AgentRegistry()
            for a in reg.list_agents():
                self.output_fn(f"  - {a['name']:12s} [{a['cpu_cost']:6s} | ~{a['ram_mb_estimate']}MB] {a['role']}")
            return True

        if cmd == "power":
            from core.power_manager import PowerGovernor
            gov = PowerGovernor("ultra_light" if self.phone_mode else getattr(self.policy, "power_profile", "balanced"))
            self.output_fn(json.dumps(gov.status_summary(), indent=2))
            return True

        if cmd == "phone":
            val = parts[1].lower() if len(parts) > 1 else ""
            if val in ("on", "true", "1"):
                self.phone_mode = True
                self.output_fn("[PHONE MODE] Enabled ultra_light profile (max 1 thread, low RAM/battery guard).")
            elif val in ("off", "false", "0"):
                self.phone_mode = False
                self.output_fn("[PHONE MODE] Disabled (balanced profile active).")
            else:
                self.output_fn(f"[PHONE MODE] phone_mode={self.phone_mode}")
            return True

        if cmd == "dashboard":
            from core.session import SessionManager
            from reporting.terminal_dashboard import render_terminal_dashboard
            self.output_fn(render_terminal_dashboard(findings=self.session_findings if self.session_findings else None, session_manager=SessionManager()))
            return True

        if cmd == "kb" and rest:
            from core.knowledge_base import LocalKnowledgeBase
            kb = LocalKnowledgeBase()
            kb.load()
            hits = kb.search(rest, top_k=3)
            if not hits:
                self.output_fn("[KB] No matching local knowledge base documents.")
            else:
                for h in hits:
                    self.output_fn(f"  [{h.score:.2f}] {h.title} ({h.source_path})\n    {h.snippet}")
            return True

        if cmd == "chat" and rest:
            from agents.analyst_agent import SecurityAnalystAgent
            ans = SecurityAnalystAgent().chat(rest, max_tokens=128 if self.phone_mode else 256)
            self.output_fn(ans.get("answer", str(ans)))
            return True

        if cmd == "code-review" and rest:
            from agents.coding_agent import CodingAgent
            res = CodingAgent().review_file(rest)
            self.output_fn(json.dumps(res, indent=2))
            return True

        if cmd == "team-audit":
            from agents.team_pipeline import run_local_team_audit
            res = run_local_team_audit(power_governor=PowerGovernor("ultra_light" if self.phone_mode else getattr(self.policy, "power_profile", "balanced")))
            self.output_fn(json.dumps({k: v for k, v in res.items() if k != "findings"}, indent=2))
            return True

        if cmd == "compliance":
            from agents.compliance_agent import ComplianceAuditAgent
            from core.memory import get_stored_findings
            rep = ComplianceAuditAgent().evaluate_findings(self.session_findings or get_stored_findings())
            self.output_fn(rep.summary)
            for c in rep.controls:
                self.output_fn(f"  [{c.status:4s}] {c.code} {c.name} ({c.cis_mapping})")
            return True

        if cmd == "triage-log" and rest:
            from agents.log_triage_agent import triage_log_file
            rep = triage_log_file(rest)
            self.output_fn(json.dumps(rep.__dict__, indent=2))
            return True

        if cmd == "regex" and rest:
            from core.regex_explainer import explain_regex_pattern
            rx = explain_regex_pattern(rest)
            self.output_fn(f"Pattern: {rx.pattern} | Valid: {rx.valid} | Groups: {rx.groups_count} | ReDoS Risk: {rx.redos_warning}")
            for t in rx.tokens_explained[:20]:
                self.output_fn(f"  {t['token']:10s} -> {t['meaning']}")
            return True

        if cmd == "cve-search":
            from vuln.cve_local_tool import search_local_cves
            res = search_local_cves(rest)
            self.output_fn(json.dumps(res, indent=2))
            return True

        if cmd == "quick-check":
            from core.quick_check import run_phone_quick_check
            qc = run_phone_quick_check()
            self.output_fn(f"[QUICK CHECK] OK={qc['ok']} ({qc['elapsed_ms']} ms, profile={qc['power_profile']})")
            for chk in qc["checks"]:
                self.output_fn(f"  [{'PASS' if chk['ok'] else 'FAIL'}] {chk['check']}: {chk['detail']}")
            return True

        if cmd == "threat-model":
            from agents.threat_model_agent import ThreatModelAgent
            rep = ThreatModelAgent().analyze_workspace(rest or ".")
            self.output_fn(rep.markdown)
            return True

        if cmd == "docs":
            from agents.docs_agent import DocsGeneratorAgent
            res = DocsGeneratorAgent().generate_docs_markdown(project_name=rest or None)
            self.output_fn(res["markdown"])
            return True

        if cmd == "poc-explain" and rest:
            from agents.poc_agent import SafePoCExplainerAgent
            ex = SafePoCExplainerAgent().explain(rest)
            self.output_fn(f"{ex['title']} [{ex['severity']}]\n{ex['plain_explanation']}\nRemediation:\n  - " + "\n  - ".join(ex["remediation_steps"]))
            return True

        if cmd == "network-advice":
            from agents.network_agent import NetworkFirewallAdvisorAgent
            adv = NetworkFirewallAdvisorAgent().recommend_rules(profile=rest or "web_server")
            self.output_fn(json.dumps(adv, indent=2))
            return True

        if cmd == "validate-file" and rest:
            from core.config_validator import validate_config_file
            vr = validate_config_file(rest)
            self.output_fn(json.dumps(vr.__dict__, indent=2))
            return True

        if cmd == "hash-file" and rest:
            from vuln.forensic_utils import compute_file_hash
            self.output_fn(json.dumps(compute_file_hash(rest), indent=2))
            return True

        if cmd == "defang" and rest:
            from vuln.forensic_utils import defang_indicator
            self.output_fn(f"[DEFANGED] {defang_indicator(rest)}")
            return True

        if cmd == "refang" and rest:
            from vuln.forensic_utils import refang_indicator
            self.output_fn(f"[REFANGED] {refang_indicator(rest)}")
            return True

        if cmd == "search-all" and rest:
            from core.universal_search import search_everywhere_locally
            self.output_fn(json.dumps(search_everywhere_locally(rest), indent=2))
            return True

        if cmd == "code-snapshots":
            from core.code_snapshots import list_code_snapshots
            self.output_fn(json.dumps(list_code_snapshots(rel_path=rest or None), indent=2))
            return True

        if cmd == "audit":
            n = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
            self.output_fn(json.dumps(self.audit_logger.read_entries(limit=n), indent=2))
            return True

        if cmd == "findings":
            if not self.session_findings:
                self.output_fn("[FINDINGS] No findings recorded in this session yet.")
            else:
                for idx, f in enumerate(self.session_findings, 1):
                    self.output_fn(f"  {idx}. [{f.get('severity', 'INFO')}] {f.get('title', f.get('id', 'Finding'))}")
            return True

        if cmd == "report":
            from reporting.markdown_report import render_markdown_report, write_markdown_report

            target_file = rest.strip()
            md = render_markdown_report(self.session_findings, target=", ".join(self.allowed_targets) or "Session Scope")
            if target_file:
                write_markdown_report(self.session_findings, target_file, target=", ".join(self.allowed_targets) or "Session Scope")
                self.output_fn(f"[REPORT] Saved Markdown report to {target_file}")
            else:
                self.output_fn(md)
            return True

        # Anything starting with `run ` or any free-form mission text
        mission_text = rest if cmd == "run" and rest else line
        result = self.orchestrator.run(
            mission_text,
            authorized=self.authorized,
            allowed_targets=self.allowed_targets or None,
            non_interactive=False,
            input_fn=self.input_fn,
            llm_enabled=not self.offline_mode,
            work_mode=self.work_mode,
        )
        if result.report:
            self.output_fn(result.report)
        elif result.command:
            self.output_fn(f"[{result.category.upper()}] Command: {result.command} | Approved: {result.approved} ({result.approval_action})")
            if result.output:
                self.output_fn(result.output[:1500])
        else:
            self.output_fn(result.output)
        return True

    def run_forever(self) -> None:
        """Start the interactive Sayanox REPL loop."""
        self.output_fn("Sayanox Interactive Console (type 'help' for commands, 'exit' to quit).")
        while self.running:
            try:
                line = self.input_fn("sayanox> ")
            except EOFError:
                self.output_fn("\n[SAYANOX] EOF received. Exiting safely.")
                break
            if not self.handle_line(line):
                break
