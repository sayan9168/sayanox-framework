"""
Sayanox Framework - Unified Multi-Agent Registry & Phone-Safe Dispatcher
Central catalog and dispatcher for all Sayanox agents:
  - Built-in specialist agents:
      * recon      (Passive & safe reconnaissance)
      * exploit    (Authorized non-destructive Safe PoC validation)
      * report     (Executive summary & Markdown/HTML/SARIF reporting)
      * coding     (Lightweight Coding Agent: AST lint, explain, generate, safe workspace patches)
      * system     (Local Termux / Kali NetHunter / Linux host hardening auditor)
      * analyst    (Security Analyst & Conversational Chat over saved sessions)
      * defense    (Blue-team defensive hardening playbook generator)
      * dependency (Local offline SBOM / requirements.txt / package.json auditor)
      * osint      (Phone-safe passive OSINT & infrastructure intelligence)
  - Plus all dynamically discovered modular plugin agents from `plugins/`!

Includes lightweight keyword routing + phone-resource suitability checks before execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from agents.analyst_agent import SecurityAnalystAgent
from agents.coding_agent import CodingAgent
from agents.compliance_agent import ComplianceAuditAgent
from agents.defense_agent import DefenseHardeningAgent
from agents.dependency_agent import DependencyAuditAgent
from agents.docs_agent import DocsGeneratorAgent
from agents.log_triage_agent import triage_log_file
from agents.network_agent import NetworkFirewallAdvisorAgent
from agents.osint_agent import OSINTAgent
from agents.poc_agent import SafePoCExplainerAgent
from agents.system_agent import SystemHardeningAgent
from agents.threat_model_agent import ThreatModelAgent
from core.plugin_manager import PluginManager
from core.power_manager import PowerGovernor


@dataclass
class AgentDescriptor:
    name: str
    role: str
    description: str
    cpu_cost: str  # "low", "medium", "high"
    ram_mb_estimate: float
    phone_safe: bool
    passive_only_capable: bool
    capabilities: List[str]


BUILTIN_AGENT_DESCRIPTORS: Dict[str, AgentDescriptor] = {
    "coding": AgentDescriptor(
        name="coding",
        role="Software Engineering & Secure Coding Assistant",
        description="Static AST review, defensive security lint, code explanation/generation, and HITL-gated safe workspace patches.",
        cpu_cost="low",
        ram_mb_estimate=12.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["code_review", "security_lint", "code_explain", "code_generate", "safe_patch"],
    ),
    "system": AgentDescriptor(
        name="system",
        role="Local Host & Mobile Device Hardening Agent",
        description="Phone-safe Termux / Kali NetHunter / Linux self-audit (SSH config, local ports, firewall, permissions, battery/RAM).",
        cpu_cost="low",
        ram_mb_estimate=8.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["host_hardening", "ssh_audit", "local_ports", "firewall_check", "resource_check"],
    ),
    "analyst": AgentDescriptor(
        name="analyst",
        role="Security Analyst & Conversational Chat Agent",
        description="Explains saved session findings, correlates risks, and answers follow-up questions offline or via local LLM.",
        cpu_cost="low",
        ram_mb_estimate=10.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["session_analysis", "finding_qa", "risk_correlation", "plain_language_summary"],
    ),
    "defense": AgentDescriptor(
        name="defense",
        role="Defensive Blue-Team Hardening Agent",
        description="Generates tailored defensive hardening configs & playbooks (Nginx, Apache, Caddy, SSH, DNS/Email, WAF/CORS).",
        cpu_cost="low",
        ram_mb_estimate=8.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["hardening_playbook", "config_snippets", "remediation_roadmap"],
    ),
    "dependency": AgentDescriptor(
        name="dependency",
        role="Supply-Chain & Local SBOM Audit Agent",
        description="Offline local vulnerability and version-pin audit for requirements.txt and package.json.",
        cpu_cost="low",
        ram_mb_estimate=8.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["sbom_audit", "dependency_cve", "pin_hygiene"],
    ),
    "osint": AgentDescriptor(
        name="osint",
        role="Passive Lightweight OSINT & Threat Intel Agent",
        description="Phone-safe passive domain/IP/WHOIS/RDAP/DNS/PTR/Wayback intelligence gathering.",
        cpu_cost="low",
        ram_mb_estimate=10.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["passive_osint", "whois_rdap", "ptr_ip_intel", "dns_archive"],
    ),
    "compliance": AgentDescriptor(
        name="compliance",
        role="Offline OWASP Top 10 & CIS v8 Compliance Agent",
        description="Maps local/session security findings offline to OWASP Top 10 (2021) and CIS Controls v8.",
        cpu_cost="low",
        ram_mb_estimate=8.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["owasp_2021", "cis_v8", "compliance_score"],
    ),
    "log_triage": AgentDescriptor(
        name="log_triage",
        role="Local Security Log Triage Agent",
        description="Bounded-memory read-only analysis of local auth.log, SSHD, and Nginx/Apache access logs.",
        cpu_cost="low",
        ram_mb_estimate=10.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["auth_log_triage", "ssh_burst_detection", "http_anomaly_triage"],
    ),
    "threat_model": AgentDescriptor(
        name="threat_model",
        role="Offline STRIDE Threat Modeling Agent",
        description="Bounded static workspace code/doc analyzer generating defensive STRIDE threat models and trust-boundary advice.",
        cpu_cost="low",
        ram_mb_estimate=8.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["stride_threat_model", "asset_discovery", "trust_boundary_review"],
    ),
    "docs": AgentDescriptor(
        name="docs",
        role="Offline Workspace Documentation Agent",
        description="Bounded static workspace Markdown & README documentation generator with HITL-gated writes.",
        cpu_cost="low",
        ram_mb_estimate=8.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["readme_generator", "markdown_docs", "workspace_overview"],
    ),
    "poc": AgentDescriptor(
        name="poc",
        role="Safe Non-Destructive PoC & Remediation Explainer",
        description="Plain-language educational Safe PoC explanations, defensive validation checklists, and fix guidance (strictly non-destructive).",
        cpu_cost="low",
        ram_mb_estimate=6.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["safe_poc_explain", "remediation_guide", "owasp_checklist"],
    ),
    "network": AgentDescriptor(
        name="network",
        role="Defensive Network & Firewall Rule Advisor",
        description="Advisory-only UFW, iptables, and Nginx allowlisting/rate-limiting rule generator (zero automatic firewall execution).",
        cpu_cost="low",
        ram_mb_estimate=6.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["ufw_advice", "iptables_advice", "nginx_ratelimit_advice"],
    ),
    "recon": AgentDescriptor(
        name="recon",
        role="Reconnaissance Specialist Agent",
        description="Authorized passive & safe reconnaissance (subdomains, ports, tech stack, HTTP/TLS/DNS audits).",
        cpu_cost="medium",
        ram_mb_estimate=20.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["subdomains", "ports", "tech_detect", "tls_audit", "http_audit"],
    ),
    "exploit": AgentDescriptor(
        name="exploit",
        role="Authorized Safe PoC Validation Agent",
        description="Strictly non-destructive authorized PoC validation & CVE mapping (NO DoS, NO credential stuffing).",
        cpu_cost="medium",
        ram_mb_estimate=18.0,
        phone_safe=True,
        passive_only_capable=False,
        capabilities=["safe_poc", "cve_mapping", "waf_canary", "dir_discovery"],
    ),
    "report": AgentDescriptor(
        name="report",
        role="Security Reporting & Executive Summary Agent",
        description="Generates Markdown, HTML5, JSON, SARIF 2.1.0 reports and executive summaries.",
        cpu_cost="low",
        ram_mb_estimate=10.0,
        phone_safe=True,
        passive_only_capable=True,
        capabilities=["markdown_report", "html_report", "json_export", "sarif_export", "executive_summary"],
    ),
}


def route_to_agent_name(task: str, available: Optional[Sequence[str]] = None) -> str:
    """Fast, zero-CPU keyword router selecting the most appropriate specialist agent for a mission."""
    low = (task or "").lower()
    allowed = set(available) if available else set(BUILTIN_AGENT_DESCRIPTORS.keys())

    rules = [
        ("coding", ("code", "python", "script", "refactor", "bug", "lint", "ast", "function", "patch", "implement", "coding agent", "pytest", "unit test")),
        ("docs", ("readme", "generate docs", "documentation", "docs agent", "write docs", "markdown docs")),
        ("threat_model", ("stride", "threat model", "threat modeling", "dfd", "trust boundary", "attack surface model")),
        ("network", ("ufw", "iptables", "firewall rule", "nginx limit", "rate limit config", "network advisor", "port allowlist")),
        ("poc", ("safe poc explain", "explain poc", "how does sqli work", "explain xss", "safe poc", "poc explainer")),
        ("dependency", ("sbom", "requirement", "package.json", "depend", "supply chain", "pip")),
        ("compliance", ("compliance", "owasp", "cis", "iso", "gdpr", "pci", "checklist")),
        ("log_triage", ("auth.log", "access.log", "triage log", "ssh brute", "log triage", "syslog")),
        ("system", ("self-audit", "host harden", "termux", "sshd", "firewall", "local host", "system harden", "device")),
        ("analyst", ("explain finding", "why is", "chat", "what should i fix", "analyze session", "bujhao", "explain vuln")),
        ("defense", ("harden", "playbook", "blue team", "nginx config", "apache config", "csp", "remediation config", "defense")),
        ("osint", ("osint", "whois", "rdap", "wayback", "archive", "ptr", "asn", "takeover")),
        ("report", ("report", "summary", "executive", "sarif", "html report", "posture score", "dashboard")),
        ("exploit", ("poc", "cve", "waf", "sqli", "xss", "rce", "default cred", "dir-discover", "vuln")),
        ("recon", ("recon", "subdomain", "port", "nmap", "tls", "ssl", "header", "http", "cors", "dns")),
    ]
    for agent_name, keywords in rules:
        if agent_name in allowed and any(k in low for k in keywords):
            return agent_name
    return "analyst" if "analyst" in allowed else "recon"


class AgentRegistry:
    """
    Manages all built-in specialist agents + modular plugin agents with phone-safe
    resource checks before dispatching work.
    """

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        power_governor: Optional[PowerGovernor] = None,
        plugin_manager: Optional[PluginManager] = None,
    ) -> None:
        self.workspace_root = workspace_root
        self.power_governor = power_governor or PowerGovernor()
        self.plugin_manager = plugin_manager or PluginManager()
        self.plugin_manager.discover_and_load()

        self._agents: Dict[str, Any] = {
            "coding": CodingAgent(workspace_root=self.workspace_root),
            "system": SystemHardeningAgent(),
            "analyst": SecurityAnalystAgent(),
            "defense": DefenseHardeningAgent(),
            "dependency": DependencyAuditAgent(workspace_root=self.workspace_root),
            "osint": OSINTAgent(),
            "compliance": ComplianceAuditAgent(),
            "threat_model": ThreatModelAgent(workspace_root=self.workspace_root),
            "docs": DocsGeneratorAgent(workspace_root=self.workspace_root),
            "poc": SafePoCExplainerAgent(),
            "network": NetworkFirewallAdvisorAgent(),
        }
        self._descriptors: Dict[str, AgentDescriptor] = dict(BUILTIN_AGENT_DESCRIPTORS)

        # Register loaded plugin agents dynamically too
        for pinfo in self.plugin_manager.list_plugins():
            if pinfo.loaded and pinfo.kind == "agent":
                self._descriptors[pinfo.name] = AgentDescriptor(
                    name=pinfo.name,
                    role="Modular Plugin Agent",
                    description=pinfo.description,
                    cpu_cost="low",
                    ram_mb_estimate=8.0,
                    phone_safe=True,
                    passive_only_capable=True,
                    capabilities=["plugin_agent"],
                )

    def list_agents(self) -> List[Dict[str, Any]]:
        """Return metadata for every registered agent (built-in + plugin) and current phone suitability."""
        gov = self.power_governor.assess(estimated_ram_mb=8.0)
        items: List[Dict[str, Any]] = []
        for name in sorted(self._descriptors.keys()):
            d = self._descriptors[name]
            items.append({
                "name": d.name,
                "role": d.role,
                "description": d.description,
                "cpu_cost": d.cpu_cost,
                "ram_mb_estimate": d.ram_mb_estimate,
                "phone_safe": d.phone_safe,
                "passive_only_capable": d.passive_only_capable,
                "capabilities": d.capabilities,
                "ready_under_power_profile": gov.can_proceed,
            })
        return items

    def get_agent(self, name: str) -> Any:
        key = (name or "").strip().lower()
        if key in self._agents:
            return self._agents[key]
        plugin_agent = self.plugin_manager.get_agent(key)
        if plugin_agent:
            return plugin_agent
        raise KeyError(f"Unknown agent '{name}'. Available: {', '.join(sorted(self._descriptors.keys()))}")

    def dispatch(
        self,
        task: str,
        agent_name: Optional[str] = None,
        phone_mode: bool = False,
    ) -> Dict[str, Any]:
        """
        Dispatch a task to the selected (or auto-routed) specialist agent while respecting
        the phone-friendly PowerGovernor before running.
        """
        gov = self.power_governor
        assessment = gov.assess(estimated_ram_mb=12.0, cpu_heavy=False)
        if not assessment.can_proceed:
            return {
                "ok": False,
                "agent": agent_name or "governor",
                "error": "Phone resource guard paused task: " + "; ".join(assessment.reasons),
                "recommendations": assessment.recommendations,
            }

        chosen = (agent_name or route_to_agent_name(task, available=list(self._descriptors.keys()))).strip().lower()
        if chosen not in self._descriptors:
            return {"ok": False, "agent": chosen, "error": f"Unknown agent '{chosen}'."}

        desc = self._descriptors[chosen]
        if phone_mode and not desc.phone_safe:
            return {"ok": False, "agent": chosen, "error": f"Agent '{chosen}' is disabled in strict phone_mode."}

        agent_obj = self.get_agent(chosen)
        gov.cooperative_yield()

        try:
            if chosen == "coding":
                # Check if task mentions an existing file path inside workspace
                import os, re
                m = re.search(r"([A-Za-z0-9_./-]+\.(?:py|js|ts|json|yaml|yml|txt))", task or "")
                if m and os.path.isfile(os.path.join(self.workspace_root or os.getcwd(), m.group(1))):
                    res = agent_obj.review_file(m.group(1))
                else:
                    res = agent_obj.explain_or_generate(task)
            elif chosen == "system":
                res = agent_obj.run_audit(workspace_dir=self.workspace_root)
            elif chosen == "analyst":
                res = agent_obj.chat(task)
            elif chosen == "defense":
                res = agent_obj.build_hardening_playbook()
            elif chosen == "dependency":
                import os, re
                m = re.search(r"([A-Za-z0-9_./-]*(?:requirements\.txt|package\.json))", task or "")
                manifest = m.group(1) if m else "requirements.txt"
                res = agent_obj.audit(manifest)
            elif chosen == "compliance":
                res = agent_obj.audit_session_or_stored()
            elif chosen == "threat_model":
                res = agent_obj.analyze_workspace()
            elif chosen == "docs":
                res = agent_obj.generate_docs_markdown()
            elif chosen == "poc":
                res = agent_obj.explain(task)
            elif chosen == "network":
                low_t = (task or "").lower()
                prof = "ssh_host" if "ssh" in low_t else ("database_local" if "db" in low_t or "postgres" in low_t else ("termux_dev" if "termux" in low_t else "web_server"))
                res = agent_obj.recommend_rules(profile=prof)
            elif chosen == "log_triage":
                import re
                m = re.search(r"([A-Za-z0-9_./-]+\.log)", task or "")
                if m:
                    res = triage_log_file(m.group(1)).__dict__
                else:
                    res = {"note": "Provide a local log file path with `--triage-log <FILE>`."}
            elif chosen == "osint":
                from core.safety import extract_target_hint
                tgt = extract_target_hint(task) or "127.0.0.1"
                res = agent_obj.gather_passive_intel(tgt, authorized=True, include_archive=False)
            elif callable(agent_obj):
                res = {"command_proposal": agent_obj(task)}
            else:
                res = {"note": f"Use dedicated CLI flags for '{chosen}' agent capabilities: {desc.capabilities}"}

            return {
                "ok": True,
                "agent": chosen,
                "role": desc.role,
                "phone_safe": desc.phone_safe,
                "effective_power_profile": assessment.effective_profile.name,
                "result": res,
            }
        except Exception as e:
            return {"ok": False, "agent": chosen, "error": str(e)}
