#!/usr/bin/env python3
"""
Sayanox Framework - Entry Point
Autonomous Multi-Agent Cybersecurity & Coding Platform powered by Local LLMs.
Designed Phone-First for Termux, Kali NetHunter, and standard Linux.

Strict Rules enforced everywhere:
  - Hardcoded destructive command blocklist (non-bypassable)
  - Policy-as-Code guardrails (passive_only, tool allowlists, hard limits, mandatory HITL)
  - Authorized target scope verification
  - Human-in-the-loop approval (`y/n/review`) with non-interactive auto-reject
  - Non-destructive defensive hygiene & safe PoC only, NO DoS, NO credential stuffing, NO brute-force
  - Rate limiting, tamper-evident hash-chained audit logging, SARIF/CI quality gates
  - Phone-friendly Power Governor (ultra_light / balanced / workstation profiles, RAM/CPU/battery guard)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from agents.analyst_agent import SecurityAnalystAgent
from agents.assessment_pipeline import run_full_assessment
from agents.coding_agent import (
    CodingAgent,
    apply_workspace_code_patch,
    audit_directory_code,
    format_python_code_clean,
    generate_pytest_skeleton,
    profile_function_complexity,
    resolve_workspace_path,
    suggest_security_fixes,
)
from agents.compliance_agent import ComplianceAuditAgent
from agents.defense_agent import DefenseHardeningAgent
from agents.dependency_agent import DependencyAuditAgent
from agents.docs_agent import DocsGeneratorAgent
from agents.log_triage_agent import triage_log_file
from agents.network_agent import NetworkFirewallAdvisorAgent
from agents.osint_agent import OSINTAgent
from agents.poc_agent import SafePoCExplainerAgent
from agents.registry import AgentRegistry
from agents.system_agent import SystemHardeningAgent
from agents.team_pipeline import run_local_team_audit
from agents.threat_model_agent import ThreatModelAgent
from core.audit import DEFAULT_AUDIT_LOGGER
from core.audit_integrity import verify_audit_log
from core.background_tasks import BackgroundTaskManager
from core.backup import create_encrypted_backup, restore_encrypted_backup
from core.code_snapshots import list_code_snapshots, rollback_code_snapshot
from core.config_validator import validate_config_file
from core.doctor import run_doctor_diagnostics
from core.dry_run import analyze_command_dry_run
from core.health import run_startup_health_check
from core.knowledge_base import LocalKnowledgeBase
from core.llm_benchmark import run_local_llm_benchmark
from core.llm_client import get_llm_config
from core.memory import get_recent_lessons, get_recent_history, get_stored_findings
from core.model_router import discover_local_models
from core.notifier import dispatch_alert, read_notifications
from core.orchestrator import MultiAgentOrchestrator
from core.planner import approve_mission_plan, generate_mission_plan
from core.plugin_manager import PluginManager
from core.policy import load_policy
from core.power_manager import PowerGovernor
from core.pre_commit_guard import install_git_pre_commit_hook, run_pre_commit_guard
from core.quick_check import run_phone_quick_check
from core.regex_explainer import explain_regex_pattern
from core.remediation_advisor import enrich_findings_with_remediation
from core.repl import SayanoxREPL
from core.safety import check_target_authorization, human_in_the_loop_approve
from core.scheduler import ScheduleManager
from core.session import SessionManager
from core.system_monitor import evaluate_resources, get_resource_snapshot
from core.termux_alias import install_termux_alias
from core.tool_manager import DEFAULT_TOOL_MANAGER
from core.universal_search import search_everywhere_locally
from core.vault import SecureVault
from core.work_mode import is_work_mode_active, run_safe_command
from recon.dns_archive import lookup_dns_and_archive
from recon.dns_deep_audit import audit_deep_dns_hygiene
from recon.email_header_audit import audit_email_headers_file
from recon.header_diff import audit_security_header_diff
from recon.http_audit import audit_http_security
from recon.http_methods_audit import audit_http_methods
from recon.osint_validator import validate_osint_findings
from recon.port_scanner import scan_ports
from recon.redirect_chain import trace_redirect_chain
from recon.robots_audit import audit_robots_txt
from recon.service_inventory import build_attack_surface_inventory
from recon.subdomain_enum import enumerate_subdomains
from recon.takeover_checker import check_subdomain_takeover_risks
from recon.tech_detect import detect_technologies
from recon.tls_audit import audit_tls
from recon.tls_expiry_calendar import build_tls_expiry_calendar
from recon.whois_audit import audit_domain_registration
from reporting.ci_template import write_github_actions_workflow
from reporting.csv_export import export_findings_to_csv
from reporting.evidence_capture import capture_webpage_snapshot
from reporting.executive_delta import generate_executive_delta_report
from reporting.finding_tracker import build_remediation_roadmap, deduplicate_findings, diff_findings
from reporting.html_report import export_html_report, render_html_report
from reporting.json_export import export_findings_json
from reporting.markdown_report import render_markdown_report, write_markdown_report
from reporting.posture_score import compute_posture_score
from reporting.risk_scorer import score_findings_list
from reporting.sarif_export import evaluate_severity_gate, export_findings_sarif
from reporting.terminal_dashboard import render_terminal_dashboard
from reporting.termux_share import build_shareable_report_bundle
from vuln.config_linter import lint_config_file
from vuln.cors_redirect_audit import audit_cors_posture, audit_open_redirect
from vuln.cve_local_tool import add_local_cve_entry, search_local_cves
from vuln.cve_mapper import map_service_to_cves
from vuln.default_creds import audit_default_credentials
from vuln.dir_bruteforce import discover_directories
from vuln.dns_security_audit import audit_dns_email_security
from vuln.entropy_audit import audit_file_secrets_entropy, audit_secret_entropy
from vuln.forensic_utils import compute_file_hash, defang_indicator, refang_indicator
from vuln.jwt_inspector import inspect_jwt_offline
from vuln.poc_generator import generate_safe_poc
from vuln.secret_exposure_audit import audit_public_exposure_hygiene, scan_directory_for_secrets
from vuln.waf_simulator import simulate_waf_rules


def _print_json(obj: object) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sayanox",
        description="Sayanox Framework – Safety-First Local LLM Multi-Agent Cybersecurity Platform",
    )
    parser.add_argument("mission", nargs="?", help='Mission description, e.g. "enumerate subdomains of example.com"')
    parser.add_argument("--interactive", "-i", action="store_true", help="Launch safety-first interactive mission console (REPL).")
    parser.add_argument("--authorized", action="store_true", help="Confirm explicit authorization to test target.")
    parser.add_argument("--scope", nargs="*", default=None, help="Strict allowed_targets allowlist (domains or CIDR ranges).")
    parser.add_argument("--non-interactive", action="store_true", help="Non-interactive mode (in strict mode auto-rejects; with --work-mode auto-runs safe commands).")
    parser.add_argument("--work-mode", "--auto-approve-safe", "-y", action="store_true", dest="work_mode", help="Enable Safe Work Mode: auto-approve safe local/authorized commands & workspace patches (hard blocklist & external target auth stay enforced).")
    parser.add_argument("--strict", action="store_true", help="Force strict interactive y/n/review prompts even if policy.yaml has auto_approve_safe: true.")
    parser.add_argument("--exec", metavar="COMMAND", dest="exec_cmd", default=None, help="Execute a safe shell/workspace command directly (instant with --work-mode, y/n prompt in --strict).")
    parser.add_argument("--passive-only", action="store_true", help="Enforce passive-only mode (disables all active probing stages).")
    parser.add_argument("--offline", action="store_true", help="Use deterministic offline heuristic engine without LLM.")
    parser.add_argument("--skip-llm-check", action="store_true", help="Skip mandatory local llama.cpp LLM health check.")
    parser.add_argument("--low-resource", action="store_true", help="Force lightweight fallbacks for Termux / NetHunter.")
    parser.add_argument("--phone-mode", action="store_true", help="Enable strict ultra-light phone mode (1 thread, low RAM/battery guard, cooperative yield).")
    parser.add_argument("--profile", choices=("ultra_light", "balanced", "workstation"), default=None, help="Phone-friendly power profile (overrides YAML/auto-detect).")
    parser.add_argument("--power-status", action="store_true", help="Show live power profile limits, CPU/RAM/battery metrics, and recommendations.")
    parser.add_argument("--output-dir", default="reports", help="Output directory for --assess reports (default: reports).")

    # Multi-Agent System & Coding Agent (Phase 4 + Phase 5 + Phase 6)
    parser.add_argument("--agents", action="store_true", help="List all built-in specialist agents and modular plugin agents (with phone RAM/CPU cost).")
    parser.add_argument("--agent", choices=("coding", "system", "analyst", "defense", "dependency", "osint", "compliance", "log_triage", "threat_model", "docs", "poc", "network", "recon", "exploit", "report"), default=None, help="Route mission text directly to a chosen specialist agent.")
    parser.add_argument("--code-review", metavar="FILE", help="Coding Agent: static AST review, complexity & defensive security lint on workspace FILE.")
    parser.add_argument("--code-audit-dir", metavar="DIR", nargs="?", const=".", default=None, help="Coding Agent: bounded multi-file read-only project audit on DIR (default: .).")
    parser.add_argument("--code-fix", metavar="FILE", help="Coding Agent: safe AST security fix suggester & unified diff preview for Python FILE (use --code-out for HITL write).")
    parser.add_argument("--code-snapshots", metavar="FILE", nargs="?", const="", default=None, help="List saved Coding Agent workspace code backup snapshots.")
    parser.add_argument("--code-rollback", metavar="FILE", help="Safely restore workspace FILE from its latest code snapshot (requires diff preview & HITL).")
    parser.add_argument("--code-tests", metavar="FILE", help="Coding Agent: auto-generate pytest unit-test skeleton statically from Python FILE.")
    parser.add_argument("--code-format", metavar="FILE", help="Coding Agent: pure-Python clean whitespace/indent formatting preview (use with --code-out for HITL write).")
    parser.add_argument("--code-complexity", metavar="FILE", help="Coding Agent: per-function cyclomatic complexity & LOC refactoring profiler.")
    parser.add_argument("--code-explain", metavar="TASK", help="Coding Agent: explain code concept/snippet safely offline or via local LLM.")
    parser.add_argument("--code-generate", metavar="TASK", help="Coding Agent: generate safe defensive/helper code (use with --code-out for HITL patch write).")
    parser.add_argument("--code-out", metavar="FILE", default=None, help="Workspace-relative output file for --code-generate/--code-tests/--code-format/--code-fix (requires diff preview, syntax check & HITL).")
    parser.add_argument("--threat-model", metavar="DIR", nargs="?", const=".", default=None, help="Threat Model Agent: offline STRIDE threat model over workspace DIR (default: .).")
    parser.add_argument("--docs-gen", metavar="DIR", nargs="?", const=".", default=None, help="Docs Agent: offline workspace Markdown/README documentation generator (use --code-out for HITL write).")
    parser.add_argument("--poc-explain", metavar="TOPIC", help="Safe PoC Explainer Agent: non-destructive plain-language PoC & fix guide (sqli, xss, rce, hsts, cors, tls).")
    parser.add_argument("--network-advice", metavar="PROFILE", nargs="?", const="web_server", default=None, choices=("web_server", "ssh_host", "database_local", "termux_dev"), help="Network Advisor Agent: advisory-only UFW/iptables/Nginx defensive rule suggestions.")
    parser.add_argument("--self-audit", action="store_true", help="System Hardening Agent: read-only local Termux / Kali NetHunter / Linux host self-audit.")
    parser.add_argument("--sbom", metavar="MANIFEST", nargs="?", const="requirements.txt", default=None, help="Dependency Audit Agent: offline SBOM audit of requirements.txt or package.json.")
    parser.add_argument("--chat", metavar="QUESTION", help="Security Analyst Agent: ask questions about saved sessions/findings.")
    parser.add_argument("--session", metavar="SESSION_ID", default=None, help="Optional session ID for --chat, --playbook, or --compliance-audit.")
    parser.add_argument("--playbook", action="store_true", help="Defense Hardening Agent: generate platform-specific defensive hardening playbook.")
    parser.add_argument("--compliance-audit", action="store_true", help="Compliance Agent: offline OWASP Top 10 (2021) & CIS Controls v8 compliance audit.")
    parser.add_argument("--triage-log", metavar="FILE", help="Log Triage Agent: bounded-memory read-only analysis of local auth.log / access.log.")
    parser.add_argument("--team-audit", action="store_true", help="Run phone-safe multi-agent local defensive team audit (SBOM + Code + Host + Compliance + Playbook).")

    # Phase 5 Secure Dev, Config/JWT/Entropy & Termux Utilities
    parser.add_argument("--pre-commit-check", metavar="DIR", nargs="?", const=".", default=None, help="Local pre-commit secret & unsafe-code guard scan on DIR (default: .).")
    parser.add_argument("--staged-only", action="store_true", help="With --pre-commit-check, inspect only git-staged files.")
    parser.add_argument("--install-hook", action="store_true", help="Safely install local .git/hooks/pre-commit guard hook.")
    parser.add_argument("--explain-regex", metavar="PATTERN", help="Explain regex components in plain language and check for ReDoS risk.")
    parser.add_argument("--lint-config", metavar="FILE", help="Read-only defensive config linter for nginx.conf, apache2.conf, sshd_config, or .env.")
    parser.add_argument("--jwt-inspect", metavar="TOKEN", help="Offline read-only JWT header/claims security inspector (flags alg:none, missing exp, sensitive payload).")
    parser.add_argument("--entropy-check", metavar="SECRET_OR_FILE", help="Offline zero-leak entropy & strength audit of a secret string or local .env file.")
    parser.add_argument("--cve-search", metavar="QUERY", nargs="?", const="", default=None, help="Instant offline search over local config/cve_db.json.")
    parser.add_argument("--severity-filter", choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"), default=None, help="Optional severity filter for --cve-search.")
    parser.add_argument("--share-report", action="store_true", help="Create sanitized, SHA-256 verified shareable report bundle in reports/share/.")
    parser.add_argument("--format", choices=("md", "html"), default="md", help="Output format for --share-report (md or html).")

    # Phase 6 Phone-First Utilities, Forensics, Config Validation & Universal Search
    parser.add_argument("--quick-check", action="store_true", help="5-second phone quick-check: PowerGovernor, audit hash-chain, strict policy & doctor health.")
    parser.add_argument("--validate-file", metavar="FILE", help="Pure-Python read-only syntax & secret validator for .json, .yaml, .toml, and .env files.")
    parser.add_argument("--redirect-chain", metavar="URL", help="Authorized read-only Redirect Chain & HTTPS hygiene auditor (max 10 hops).")
    parser.add_argument("--analyze-email", metavar="FILE", help="Offline read-only .eml / raw email header phishing & SPF/DKIM/DMARC analyzer.")
    parser.add_argument("--hash-file", metavar="FILE", help="Streaming SHA-256/SHA-512/MD5 file integrity hash verifier (use --algo & --expected-hash).")
    parser.add_argument("--algo", choices=("sha256", "sha512", "md5"), default="sha256", help="Hash algorithm for --hash-file (default: sha256).")
    parser.add_argument("--expected-hash", metavar="DIGEST", default=None, help="Optional expected digest to compare against --hash-file.")
    parser.add_argument("--defang", metavar="INDICATOR", help="Safely defang URL, domain, email, or IPv4 indicator for safe reporting.")
    parser.add_argument("--refang", metavar="INDICATOR", help="Restore a defanged URL, domain, email, or IPv4 indicator.")
    parser.add_argument("--search-all", metavar="QUERY", help="Bounded universal local search across saved sessions, audit log & local Knowledge Base.")
    parser.add_argument("--export-csv", metavar="FILE", help="Export stored findings to RFC-4180 redacted CSV with formula-injection guard.")
    parser.add_argument("--install-alias", action="store_true", help="HITL-gated Termux/Linux shell quick-launch alias installer for Sayanox.")
    parser.add_argument("--alias-name", metavar="NAME", default="sayanox", help="Shortcut command name for --install-alias (default: sayanox).")
    parser.add_argument("--alias-dry-run", action="store_true", help="Print the Termux alias snippet without modifying ~/.bashrc.")

    # Dry-Run, Local KB, LLM Benchmark & Encrypted Backup (Phase 4)
    parser.add_argument("--dry-run", metavar="COMMAND", help="Analyze a command's safety, flags, and side effects statically without executing.")
    parser.add_argument("--kb-search", metavar="QUERY", help="Search local offline BM25/TF-IDF Knowledge Base (bounded for phone RAM).")
    parser.add_argument("--benchmark", action="store_true", help="Run lightweight local LLM speed, latency, routing & JSON self-benchmark.")
    parser.add_argument("--backup", metavar="FILE", help="Create passphrase-encrypted backup (.sayanox.bak) of sessions/memory/audit.")
    parser.add_argument("--restore", metavar="FILE", help="Restore passphrase-encrypted backup (.sayanox.bak) safely into workspace.")
    parser.add_argument("--passphrase", metavar="PASS", default=None, help="Passphrase for --backup / --restore (or set SAYANOX_BACKUP_PASSPHRASE env var).")

    # Recon & OSINT
    parser.add_argument("--subdomains", metavar="DOMAIN", help="Run multi-threaded subdomain enumeration on DOMAIN.")
    parser.add_argument("--ports", metavar="TARGET", help="Run port & service fingerprinting on authorized TARGET.")
    parser.add_argument("--tech", metavar="URL", help="Run web technology stack detection on authorized URL.")
    parser.add_argument("--dns-archive", metavar="DOMAIN", help="Run DNS lookup, local DNS diff, and Wayback archive lookup.")
    parser.add_argument("--dns-deep", metavar="DOMAIN", help="Run passive deep DNS & email hygiene audit (DKIM, MTA-STS, TLS-RPT, CAA).")
    parser.add_argument("--takeover-check", metavar="DOMAIN", help="Run passive CNAME subdomain takeover risk audit on authorized DOMAIN.")
    parser.add_argument("--sub-list", nargs="*", default=None, help="Optional explicit subdomain list for --takeover-check.")
    parser.add_argument("--osint-validate", metavar="INDICATOR", help="Cross-reference IP/domain against Shodan/Censys/VT.")
    parser.add_argument("--tls-audit", metavar="TARGET", help="Run read-only TLS/SSL certificate & cipher hygiene audit.")
    parser.add_argument("--tls-calendar", metavar="DOMAINS", nargs="+", default=None, help="Build bounded (max 10) authorized TLS certificate expiry calendar for DOMAINS.")
    parser.add_argument("--http-audit", metavar="URL", help="Run HTTP security header & cookie posture audit.")
    parser.add_argument("--header-diff", metavar="URL", help="Compare authorized URL HTTP security headers against modern baseline + Nginx fix snippet.")
    parser.add_argument("--robots-audit", metavar="URL", help="Read-only authorized robots.txt sensitive path disclosure review (never probes paths).")
    parser.add_argument("--http-methods", metavar="URL", help="Run authorized read-only OPTIONS risky methods & deep CSP/cookie audit.")
    parser.add_argument("--dns-security", metavar="DOMAIN", help="Run passive SPF/DMARC/MX email security posture audit.")
    parser.add_argument("--whois-audit", metavar="DOMAIN", help="Run passive RDAP/WHOIS domain registration & DNSSEC hygiene audit.")
    parser.add_argument("--inventory", metavar="SESSION_ID", help="Build unified attack-surface asset inventory from a saved target session.")

    # Defensive Hygiene & Authorized Validation
    parser.add_argument("--safe-poc", choices=("sqli", "xss", "rce"), help="Generate non-destructive Safe PoC probes for --target.")
    parser.add_argument("--target", metavar="TARGET", help="Target host/IP/URL for --safe-poc, --posture-score, or reporting commands.")
    parser.add_argument("--param", default="id", help="Parameter name for --safe-poc, --waf-sim, or --open-redirect.")
    parser.add_argument("--cve-map", metavar="SERVICE_AND_VERSION", help='Map service/version to CVEs, e.g. "openssh 8.9".')
    parser.add_argument("--waf-sim", metavar="URL", help="Run benign canary WAF rule simulation on authorized URL.")
    parser.add_argument("--cors-audit", metavar="URL", help="Run safe benign-canary CORS misconfiguration audit.")
    parser.add_argument("--open-redirect", metavar="URL", help="Run safe non-following open redirect canary check.")
    parser.add_argument("--default-creds", metavar="TARGET", help="Run bounded factory-default audit (max 2 pairs, NO stuffing).")
    parser.add_argument("--services", nargs="+", default=["http"], help="Services for --default-creds (http, ftp, ssh).")
    parser.add_argument("--dir-discover", metavar="URL", help="Run context-aware, rate-limited directory discovery.")
    parser.add_argument("--exposure-audit", metavar="URL", help="Run defensive public exposure & security.txt hygiene audit.")
    parser.add_argument("--scan-secrets", metavar="DIR", nargs="?", const=".", default=None, help="Read-only local secret-leak scan on DIR (default: .).")
    parser.add_argument("--assess", metavar="TARGET", help="Run full safety-gated authorized assessment pipeline on TARGET.")

    # Planner, Remediation & Notifications
    parser.add_argument("--plan", metavar="MISSION_TEXT", help="Generate, policy-validate, and HITL-approve a multi-step mission plan.")
    parser.add_argument("--remediate-findings", action="store_true", help="Enrich stored findings with platform-specific hardening snippets.")
    parser.add_argument("--web-server", choices=("nginx", "apache", "caddy"), default=None, help="Preferred web server for --remediate-findings.")
    parser.add_argument("--notify-test", metavar="MESSAGE", help="Dispatch a sanitized local/Termux/webhook alert notification.")
    parser.add_argument("--enable-webhook", action="store_true", help="Also send notification via SAYANOX_WEBHOOK_URL from SecureVault.")
    parser.add_argument("--notifications", action="store_true", help="Read recent local notifications log.")

    # Reporting, Scorecard, SARIF & CI/CD Gate
    parser.add_argument("--export-json", metavar="FILE", help="Export findings to JSON file.")
    parser.add_argument("--sarif", metavar="FILE", help="Export findings to OASIS SARIF 2.1.0 JSON file.")
    parser.add_argument("--fail-on-severity", choices=("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"), default=None, help="CI/CD severity gate exit code.")
    parser.add_argument("--report-md", metavar="FILE", help='Write Markdown report to FILE (or "-" for stdout).')
    parser.add_argument("--report-html", metavar="FILE", help='Write standalone offline HTML report to FILE (or "-" for stdout).')
    parser.add_argument("--posture-score", action="store_true", help="Compute weighted 0-100 Security Posture Scorecard (A+ to F).")
    parser.add_argument("--export-findings", action="store_true", help="Trigger JSON export of stored memory findings.")
    parser.add_argument("--diff-baseline", metavar="BASELINE_JSON", help="Compare current stored findings against a baseline findings JSON file.")
    parser.add_argument("--compare-sessions", nargs=2, metavar=("BASELINE_SESSION", "CURRENT_SESSION"), help="Generate Before vs After Executive Delta Report comparing two saved sessions.")
    parser.add_argument("--init-ci", action="store_true", help="Generate GitHub Actions CI/CD security workflow (.github/workflows/sayanox-security.yml).")
    parser.add_argument("--dashboard", action="store_true", help="Render lightweight phone-friendly ANSI/Unicode terminal dashboard.")
    parser.add_argument("--evidence-url", metavar="URL", help="Capture a webpage evidence snapshot for URL.")

    # Scheduler, System, Doctor, Policy, Audit & Sessions
    parser.add_argument("--schedule-list", action="store_true", help="List configured scheduled authorized jobs.")
    parser.add_argument("--schedule-add", metavar="TARGET", help="Add a scheduled authorized assessment job for TARGET.")
    parser.add_argument("--interval", choices=("once", "hourly", "daily", "weekly"), default="daily", help="Interval for --schedule-add.")
    parser.add_argument("--schedule-run", action="store_true", help="Execute due scheduled jobs safely.")
    parser.add_argument("--doctor", action="store_true", help="Run full Termux / Kali NetHunter / Linux self-diagnostics.")
    parser.add_argument("--fix-safe", action="store_true", help="With --doctor, safely create missing runtime directories.")
    parser.add_argument("--health", action="store_true", help="Run full startup health check.")
    parser.add_argument("--tools-check", choices=("recon", "exploit", "report"), help="Validate installed tool versions.")
    parser.add_argument("--resources", action="store_true", help="Show CPU, RAM, and battery monitor snapshot.")
    parser.add_argument("--plugins", action="store_true", help="List loaded modular agent and tool plugins.")
    parser.add_argument("--audit-log", action="store_true", help="Show recent structured audit log entries.")
    parser.add_argument("--verify-audit", action="store_true", help="Verify SHA-256 hash-chain integrity of audit log.")
    parser.add_argument("--policy", action="store_true", help="Display active YAML strict security policy.")
    parser.add_argument("--models", action="store_true", help="Discover local llama.cpp / Ollama / LM Studio models & tiers.")
    parser.add_argument("--sessions", action="store_true", help="List saved target assessment sessions.")
    parser.add_argument("--memory", action="store_true", help="Show recent lessons and stored findings from memory.")
    parser.add_argument("--bg-list", action="store_true", help="List managed background scan tasks.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    policy = load_policy()
    if args.passive_only:
        policy.passive_only = True
    if args.phone_mode:
        policy.phone_mode = True
    if args.strict:
        policy.auto_approve_safe = False
    elif args.work_mode:
        policy.auto_approve_safe = True
    work_on = is_work_mode_active(policy)

    mode_label = "WORK (auto-safe)" if work_on else "STRICT (HITL prompt)"
    print("=" * 74)
    print("  SAYANOX FRAMEWORK v6 (Phone-First Multi-Agent Security & Coding Platform)")
    print(f"  Mode: {mode_label} | Hard Blocklist: ON | Scope Auth: ON | Audit Chain: ON")
    print("=" * 74)

    selected_profile = "ultra_light" if args.phone_mode else (args.profile or policy.power_profile)
    governor = PowerGovernor(profile_name=selected_profile)
    if args.phone_mode or args.low_resource:
        policy.max_threads = min(policy.max_threads, governor.profile.max_threads)
        policy.max_requests_per_minute = min(policy.max_requests_per_minute, governor.profile.max_requests_per_minute)
        policy.min_active_delay_seconds = max(policy.min_active_delay_seconds, governor.profile.min_active_delay_seconds)
    policy.power_profile = governor.profile.name

    is_utility_mode = any([
        args.skip_llm_check,
        args.interactive,
        args.offline,
        args.phone_mode,
        args.power_status,
        args.profile,
        args.work_mode,
        args.strict,
        args.exec_cmd is not None,
        args.agents,
        args.agent,
        args.code_review,
        args.code_audit_dir is not None,
        args.code_fix,
        args.code_snapshots is not None,
        args.code_rollback,
        args.code_tests,
        args.code_format,
        args.code_complexity,
        args.code_explain,
        args.code_generate,
        args.threat_model is not None,
        args.docs_gen is not None,
        args.poc_explain,
        args.network_advice is not None,
        args.quick_check,
        args.validate_file,
        args.redirect_chain,
        args.analyze_email,
        args.hash_file,
        args.defang,
        args.refang,
        args.search_all,
        args.export_csv,
        args.install_alias,
        args.alias_dry_run,
        args.self_audit,
        args.sbom is not None,
        args.chat,
        args.playbook,
        args.compliance_audit,
        args.triage_log,
        args.team_audit,
        args.pre_commit_check is not None,
        args.install_hook,
        args.explain_regex,
        args.lint_config,
        args.jwt_inspect,
        args.entropy_check,
        args.cve_search is not None,
        args.share_report,
        args.dry_run,
        args.kb_search,
        args.benchmark,
        args.backup,
        args.restore,
        args.passphrase,
        args.doctor,
        args.health,
        args.resources,
        args.plugins,
        args.audit_log,
        args.verify_audit,
        args.policy,
        args.models,
        args.sessions,
        args.memory,
        args.tools_check,
        args.bg_list,
        args.notifications,
        args.schedule_list,
        args.schedule_run,
        args.schedule_add,
        args.inventory,
        args.whois_audit,
        args.dns_deep,
        args.takeover_check,
        args.http_methods,
        args.header_diff,
        args.robots_audit,
        args.tls_calendar,
        args.scan_secrets is not None,
        args.remediate_findings,
        args.notify_test,
        args.posture_score,
        args.report_html,
        args.subdomains,
        args.dns_archive,
        args.osint_validate,
        args.tls_audit,
        args.http_audit,
        args.dns_security,
        args.safe_poc,
        args.cve_map,
        args.cors_audit,
        args.open_redirect,
        args.exposure_audit,
        args.plan,
        args.assess,
        args.export_findings,
        args.sarif,
        args.report_md,
        args.diff_baseline,
        args.compare_sessions,
        args.init_ci,
        args.dashboard,
        args.evidence_url,
        not args.mission,
    ])

    # Doctor command runs standalone before health banner (useful for diagnosing broken environments)
    if args.doctor:
        rep = run_doctor_diagnostics(fix_safe=args.fix_safe, skip_llm=args.skip_llm_check)
        print(f"[DOCTOR] Platform: {rep.platform} | Healthy: {rep.overall_healthy}")
        for fx in rep.fixes_applied:
            print(f"  [FIXED] {fx}")
        for chk in rep.checks:
            hint = f" -> Fix: {chk.fix_hint}" if chk.fix_hint else ""
            print(f"  [{chk.status:4s}] {chk.name}: {chk.detail}{hint}")
        return 0 if rep.overall_healthy else 1

    health = run_startup_health_check(require_llm=not is_utility_mode)
    print(
        f"[HEALTH] Platform: {health.platform.distro} | Safety Rules: {'OK' if health.safety_ready else 'FAIL'} "
        f"| Mode: {'WORK' if work_on else 'STRICT'} | Policy v{policy.policy_version} ({'PASSIVE-ONLY' if policy.passive_only else 'STANDARD'}) "
        f"| LLM ({get_llm_config()['base_url']}): {'ONLINE' if health.llm_online else 'OFFLINE'} "
        f"| Audit: {'OK' if health.audit_writable else 'ERROR'}"
    )
    for w in health.warnings:
        print(f"[HEALTH WARN] {w}")
    if not health.healthy_for_mission and not is_utility_mode:
        for err in health.errors:
            print(f"[HEALTH ERROR] {err}", file=sys.stderr)
        print("\nStart llama.cpp server (e.g. ./llama-server -m model.gguf --port 8080) or pass --skip-llm-check / --offline.")
        return 1

    if args.interactive:
        repl = SayanoxREPL(policy=policy, audit_logger=DEFAULT_AUDIT_LOGGER)
        repl.phone_mode = policy.phone_mode
        repl.work_mode = work_on
        repl.run_forever()
        return 0

    if args.exec_cmd is not None:
        ex_res = run_safe_command(
            args.exec_cmd,
            cwd=os.getcwd(),
            auto_approve_safe=work_on,
            non_interactive=args.non_interactive,
            policy=policy,
        )
        _print_json(ex_res.__dict__)
        return 0 if ex_res.ok else 1

    if args.power_status:
        _print_json(governor.status_summary())
        return 0

    if args.agents:
        reg = AgentRegistry(power_governor=governor)
        _print_json({"power_profile": governor.profile.name, "agents": reg.list_agents()})
        return 0

    if args.quick_check:
        qc = run_phone_quick_check(workspace_root=os.getcwd())
        _print_json(qc)
        return 0 if qc.get("ok") else 1

    if args.threat_model is not None:
        rep = ThreatModelAgent(workspace_root=os.getcwd()).analyze_workspace(args.threat_model)
        _print_json(rep.__dict__)
        return 0

    if args.docs_gen is not None:
        dres = DocsGeneratorAgent(workspace_root=os.getcwd()).generate_docs_markdown(project_name=args.docs_gen if args.docs_gen != "." else None)
        if args.code_out:
            patch_res = apply_workspace_code_patch(
                rel_path=args.code_out,
                new_content=dres["markdown"],
                workspace_root=os.getcwd(),
                non_interactive=args.non_interactive,
                auto_approve_safe=work_on,
            )
            _print_json({"docs": {k: v for k, v in dres.items() if k != "markdown"}, "patch": patch_res.__dict__})
            return 0 if (patch_res.approved or args.non_interactive) else 1
        _print_json(dres)
        return 0

    if args.poc_explain:
        ex = SafePoCExplainerAgent().explain(args.poc_explain)
        _print_json(ex)
        return 0

    if args.network_advice is not None:
        adv = NetworkFirewallAdvisorAgent().recommend_rules(profile=args.network_advice)
        _print_json(adv)
        return 0 if adv.get("ok") else 1

    if args.code_audit_dir is not None:
        res = audit_directory_code(args.code_audit_dir, workspace_root=os.getcwd())
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.code_fix:
        allowed_tok, abs_p, info = resolve_workspace_path(args.code_fix, os.getcwd())
        if not allowed_tok:
            print(f"[STRICT RULE] {info}", file=sys.stderr)
            return 1
        if not os.path.isfile(abs_p):
            print(f"[ERROR] File not found: {info}", file=sys.stderr)
            return 1
        with open(abs_p, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(262_144)
        res = suggest_security_fixes(content, file_path=info)
        if args.code_out and res.get("ok") and res.get("fixes_suggested", 0) > 0:
            patch_res = apply_workspace_code_patch(
                rel_path=args.code_out,
                new_content=res["proposed_code"],
                workspace_root=os.getcwd(),
                non_interactive=args.non_interactive,
                auto_approve_safe=work_on,
            )
            _print_json({"fixes": {k: v for k, v in res.items() if k != "proposed_code"}, "patch": patch_res.__dict__})
            return 0 if (patch_res.approved or args.non_interactive) else 1
        _print_json({k: v for k, v in res.items() if k != "proposed_code"})
        return 0 if res.get("ok") else 1

    if args.code_snapshots is not None:
        rel_f = args.code_snapshots.strip() or None
        _print_json(list_code_snapshots(workspace_root=os.getcwd(), rel_path=rel_f))
        return 0

    if args.code_rollback:
        rb = rollback_code_snapshot(
            rel_path=args.code_rollback,
            workspace_root=os.getcwd(),
            non_interactive=args.non_interactive,
        )
        _print_json(rb)
        return 0 if rb.get("ok") else 1

    if args.validate_file:
        vr = validate_config_file(args.validate_file)
        _print_json(vr.__dict__)
        return 0 if vr.valid_syntax and not vr.secrets_found else 2

    if args.redirect_chain:
        rc = trace_redirect_chain(
            args.redirect_chain,
            authorized=args.authorized,
            allowed_targets=args.scope or policy.allowed_targets or None,
        )
        _print_json(rc.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in rc.errors) else 1

    if args.analyze_email:
        em = audit_email_headers_file(args.analyze_email)
        _print_json(em.__dict__)
        return 0 if em.valid else 1

    if args.hash_file:
        hf = compute_file_hash(args.hash_file, algo=args.algo, expected_hash=args.expected_hash)
        _print_json(hf)
        return 0 if hf.get("ok") and hf.get("matches", True) else 1

    if args.defang:
        _print_json({"input": args.defang, "defanged": defang_indicator(args.defang)})
        return 0

    if args.refang:
        _print_json({"input": args.refang, "refanged": refang_indicator(args.refang)})
        return 0

    if args.search_all:
        sr = search_everywhere_locally(args.search_all)
        _print_json(sr)
        return 0 if sr.get("ok") else 1

    if args.export_csv:
        findings = score_findings_list(deduplicate_findings(get_stored_findings()))
        res = export_findings_to_csv(findings, args.export_csv)
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.install_alias or args.alias_dry_run:
        ar = install_termux_alias(
            alias_name=args.alias_name,
            workspace_root=os.getcwd(),
            dry_run=args.alias_dry_run,
            non_interactive=args.non_interactive,
        )
        _print_json(ar)
        return 0 if ar.get("ok") or args.non_interactive else 1

    if args.code_review:
        cagent = CodingAgent(max_tokens=governor.profile.max_llm_tokens)
        res = cagent.review_file(args.code_review)
        _print_json(res)
        return 0 if res.get("valid_syntax", False) else 1

    if args.code_complexity:
        allowed_tok, abs_p, info = resolve_workspace_path(args.code_complexity, os.getcwd())
        if not allowed_tok:
            print(f"[STRICT RULE] {info}", file=sys.stderr)
            return 1
        if not os.path.isfile(abs_p):
            print(f"[ERROR] File not found: {info}", file=sys.stderr)
            return 1
        with open(abs_p, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(262_144)
        _print_json(profile_function_complexity(content, file_path=info))
        return 0

    if args.code_tests:
        allowed_tok, abs_p, info = resolve_workspace_path(args.code_tests, os.getcwd())
        if not allowed_tok:
            print(f"[STRICT RULE] {info}", file=sys.stderr)
            return 1
        if not os.path.isfile(abs_p):
            print(f"[ERROR] File not found: {info}", file=sys.stderr)
            return 1
        with open(abs_p, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(262_144)
        mod_name = os.path.splitext(os.path.basename(abs_p))[0]
        res = generate_pytest_skeleton(content, module_name=mod_name)
        if args.code_out and res.get("ok"):
            patch_res = apply_workspace_code_patch(
                rel_path=args.code_out,
                new_content=res["code"],
                workspace_root=os.getcwd(),
                non_interactive=args.non_interactive,
                auto_approve_safe=work_on,
            )
            _print_json({"tests": res, "patch": patch_res.__dict__})
            return 0 if (patch_res.approved or args.non_interactive) else 1
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.code_format:
        allowed_tok, abs_p, info = resolve_workspace_path(args.code_format, os.getcwd())
        if not allowed_tok:
            print(f"[STRICT RULE] {info}", file=sys.stderr)
            return 1
        if not os.path.isfile(abs_p):
            print(f"[ERROR] File not found: {info}", file=sys.stderr)
            return 1
        with open(abs_p, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(262_144)
        res = format_python_code_clean(content, file_path=info)
        if args.code_out and res.get("ok") and res.get("changed"):
            patch_res = apply_workspace_code_patch(
                rel_path=args.code_out,
                new_content=res["formatted"],
                workspace_root=os.getcwd(),
                non_interactive=args.non_interactive,
                auto_approve_safe=work_on,
            )
            _print_json({"format": {k: v for k, v in res.items() if k != "formatted"}, "patch": patch_res.__dict__})
            return 0 if (patch_res.approved or args.non_interactive) else 1
        _print_json({k: v for k, v in res.items() if k != "formatted"})
        return 0 if res.get("ok") else 1

    if args.code_explain:
        cagent = CodingAgent(max_tokens=governor.profile.max_llm_tokens)
        res = cagent.explain_or_generate(args.code_explain)
        _print_json(res)
        return 0

    if args.code_generate:
        cagent = CodingAgent(max_tokens=governor.profile.max_llm_tokens)
        res = cagent.explain_or_generate(args.code_generate)
        if args.code_out:
            patch_res = apply_workspace_code_patch(
                rel_path=args.code_out,
                new_content=res.get("code", ""),
                workspace_root=os.getcwd(),
                non_interactive=args.non_interactive,
                dry_run=False,
                auto_approve_safe=work_on,
            )
            _print_json({"generation": res, "patch": patch_res.__dict__})
            return 0 if (patch_res.approved or args.non_interactive) else 1
        _print_json(res)
        return 0

    if args.self_audit:
        sagent = SystemHardeningAgent()
        res = sagent.run_audit(workspace_dir=os.getcwd())
        _print_json(res)
        return 0

    if args.sbom is not None:
        dagent = DependencyAuditAgent(workspace_root=os.getcwd())
        res = dagent.audit(args.sbom)
        _print_json(res)
        return 0 if not res.get("errors") else 1

    if args.chat:
        aagent = SecurityAnalystAgent()
        max_tok = min(128, governor.profile.max_llm_tokens) if governor.profile.name == "ultra_light" else governor.profile.max_llm_tokens
        res = aagent.chat(args.chat, session_id=args.session, max_tokens=max_tok)
        _print_json(res)
        return 0

    if args.playbook:
        def_agent = DefenseHardeningAgent()
        res = def_agent.build_hardening_playbook(session_id=args.session, platform=args.web_server)
        _print_json(res)
        return 0

    if args.compliance_audit:
        comp_agent = ComplianceAuditAgent()
        rep = comp_agent.audit_session_or_stored(session_id=args.session, fallback_findings=get_stored_findings())
        _print_json(rep.__dict__)
        return 0

    if args.triage_log:
        rep = triage_log_file(args.triage_log)
        _print_json(rep.__dict__)
        return 0 if not rep.errors else 1

    if args.team_audit:
        res = run_local_team_audit(workspace_dir=os.getcwd(), power_governor=governor)
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.install_hook:
        target_dir = args.pre_commit_check or "."
        if os.path.exists(os.path.join(target_dir, ".git", "hooks", "pre-commit")):
            if args.non_interactive:
                print("[STRICT RULE] Non-interactive mode refuses to overwrite existing .git/hooks/pre-commit.", file=sys.stderr)
                return 1
            dec = human_in_the_loop_approve("# Overwrite existing .git/hooks/pre-commit hook?", non_interactive=False)
            if not dec.approved:
                print("[CANCELLED] Existing hook left untouched.")
                return 1
            res = install_git_pre_commit_hook(workspace_dir=target_dir, overwrite=True)
        else:
            res = install_git_pre_commit_hook(workspace_dir=target_dir, overwrite=False)
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.pre_commit_check is not None:
        rep = run_pre_commit_guard(workspace_dir=args.pre_commit_check, staged_only=args.staged_only)
        _print_json(rep.__dict__)
        return 0 if rep.passed else 2

    if args.explain_regex:
        rx = explain_regex_pattern(args.explain_regex)
        _print_json(rx.__dict__)
        return 0 if rx.valid else 1

    if args.lint_config:
        res = lint_config_file(args.lint_config)
        _print_json(res.__dict__)
        return 0 if not res.errors else 1

    if args.jwt_inspect:
        res = inspect_jwt_offline(args.jwt_inspect)
        _print_json(res.__dict__)
        return 0 if res.valid_format else 1

    if args.entropy_check:
        if os.path.isfile(args.entropy_check):
            _print_json(audit_file_secrets_entropy(args.entropy_check))
        else:
            _print_json(audit_secret_entropy(args.entropy_check).__dict__)
        return 0

    if args.cve_search is not None:
        _print_json(search_local_cves(query=args.cve_search, severity=args.severity_filter))
        return 0

    if args.share_report:
        findings = get_stored_findings()
        res = build_shareable_report_bundle(
            findings=findings,
            target=args.target or "Stored Assessment Findings",
            output_dir=os.path.join(args.output_dir, "share"),
            fmt=args.format,
        )
        _print_json(res)
        return 0

    if args.dry_run:
        dr = analyze_command_dry_run(args.dry_run)
        _print_json(dr.__dict__)
        return 0 if dr.safe_to_preview else 1

    if args.kb_search:
        kb = LocalKnowledgeBase(max_docs=governor.profile.max_kb_docs)
        loaded = kb.load(include_builtins=True)
        hits = kb.search(args.kb_search, top_k=3)
        _print_json({"loaded_documents": loaded, "query": args.kb_search, "hits": [h.__dict__ for h in hits]})
        return 0

    if args.benchmark:
        max_tok = governor.profile.max_llm_tokens
        bres = run_local_llm_benchmark()
        _print_json({"power_profile": governor.profile.name, "max_llm_tokens": max_tok, "benchmark": bres.__dict__})
        return 0

    if args.backup:
        phrase = args.passphrase or os.environ.get("SAYANOX_BACKUP_PASSPHRASE")
        if not phrase:
            print("[STRICT RULE] Provide --passphrase or set SAYANOX_BACKUP_PASSPHRASE for encrypted backup.", file=sys.stderr)
            return 1
        try:
            res = create_encrypted_backup(args.backup, passphrase=phrase, workspace_dir=os.getcwd())
            _print_json(res)
            return 0
        except Exception as e:
            print(f"[BACKUP ERROR] {e}", file=sys.stderr)
            return 1

    if args.restore:
        phrase = args.passphrase or os.environ.get("SAYANOX_BACKUP_PASSPHRASE")
        if not phrase:
            print("[STRICT RULE] Provide --passphrase or set SAYANOX_BACKUP_PASSPHRASE for encrypted restore.", file=sys.stderr)
            return 1
        try:
            res = restore_encrypted_backup(args.restore, passphrase=phrase, workspace_dir=os.getcwd())
            _print_json(res)
            return 0
        except Exception as e:
            print(f"[RESTORE ERROR] {e}", file=sys.stderr)
            return 1

    if args.dns_deep:
        res = audit_deep_dns_hygiene(args.dns_deep, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.takeover_check:
        subs = list(args.sub_list) if args.sub_list else []
        if not subs:
            enum_res = enumerate_subdomains(args.takeover_check, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
            subs = enum_res.subdomains or [args.takeover_check]
        res = check_subdomain_takeover_risks(subs, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.http_methods:
        res = audit_http_methods(args.http_methods, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.header_diff:
        res = audit_security_header_diff(args.header_diff, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.robots_audit:
        res = audit_robots_txt(args.robots_audit, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.tls_calendar:
        res = build_tls_expiry_calendar(list(args.tls_calendar), authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.compare_sessions:
        sess_mgr = SessionManager()
        base_id, cur_id = args.compare_sessions
        base_sess = sess_mgr.load_session(base_id)
        cur_sess = sess_mgr.load_session(cur_id)
        if not base_sess or not cur_sess:
            print(f"[ERROR] Could not load sessions '{base_id}' and/or '{cur_id}'.", file=sys.stderr)
            return 1
        delta = generate_executive_delta_report(
            baseline_findings=base_sess.get("findings", []),
            current_findings=cur_sess.get("findings", []),
            target=cur_sess.get("target", cur_id),
            baseline_label=base_id,
            current_label=cur_id,
        )
        print(delta["markdown"])
        return 0

    if args.init_ci:
        out_wf = write_github_actions_workflow(
            fail_on_severity=args.fail_on_severity or policy.ci_fail_on_severity or "HIGH",
            target=args.target or "127.0.0.1",
        )
        print(f"[CI TEMPLATE] GitHub Actions security workflow written to {out_wf}")
        return 0

    if args.dashboard:
        print(render_terminal_dashboard(target=args.target or "Stored Assessment Findings"))
        return 0

    if args.agent and args.mission:
        reg = AgentRegistry(power_governor=governor)
        res = reg.dispatch(args.mission, agent_name=args.agent, phone_mode=policy.phone_mode)
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.policy:
        _print_json(policy.__dict__)
        return 0

    if args.verify_audit:
        rep = verify_audit_log(DEFAULT_AUDIT_LOGGER.log_path)
        _print_json(rep.__dict__)
        return 0 if rep.valid else 1

    if args.models:
        disc = discover_local_models()
        _print_json({
            "endpoint": disc.endpoint,
            "provider": disc.provider,
            "recommended": disc.recommended.__dict__ if disc.recommended else None,
            "available_models": [m.__dict__ for m in disc.available_models],
        })
        return 0

    if args.sessions:
        _print_json(SessionManager().list_sessions())
        return 0

    if args.inventory:
        sess = SessionManager().load_session(args.inventory)
        if not sess:
            print(f"[ERROR] Session '{args.inventory}' not found.", file=sys.stderr)
            return 1
        recon = sess.get("recon", {})
        inv = build_attack_surface_inventory(
            target=sess.get("target", args.inventory),
            subdomains=recon.get("subdomains", []),
            resolved_dns=recon.get("resolved_dns", {}),
            open_ports=recon.get("open_ports", []),
            technologies=recon.get("technologies", []),
            findings=sess.get("findings", []),
        )
        _print_json(inv)
        return 0

    if args.scan_secrets is not None:
        leaks = scan_directory_for_secrets(args.scan_secrets)
        _print_json([x.__dict__ for x in leaks])
        return 0 if not leaks else 2

    if args.whois_audit:
        res = audit_domain_registration(args.whois_audit, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.exposure_audit:
        res = audit_public_exposure_hygiene(args.exposure_audit, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not res.errors else 1

    if args.plan:
        plan = generate_mission_plan(
            args.plan,
            target=args.target,
            authorized=args.authorized,
            allowed_targets=args.scope,
            policy=policy,
            offline=args.offline or not health.llm_online,
        )
        if plan.all_steps_safe and plan.steps:
            plan = approve_mission_plan(plan, non_interactive=args.non_interactive, auto_approve_safe=work_on)
        _print_json(plan.__dict__)
        return 0 if plan.all_steps_safe and (plan.approved or args.non_interactive is False) else 1

    if args.remediate_findings:
        findings = enrich_findings_with_remediation(score_findings_list(deduplicate_findings(get_stored_findings())), platform=args.web_server)
        _print_json([{"id": f.get("id"), "title": f.get("title"), "remediation_guidance": f.get("remediation_guidance")} for f in findings])
        return 0

    if args.notify_test:
        res = dispatch_alert(
            title="Sayanox Alert",
            message=args.notify_test,
            severity="HIGH" if "critical" in args.notify_test.lower() or "high" in args.notify_test.lower() else "INFO",
            target=args.target,
            vault=SecureVault(),
            enable_webhook=args.enable_webhook,
        )
        _print_json(res.__dict__)
        return 0

    if args.notifications:
        _print_json(read_notifications())
        return 0

    if args.schedule_list:
        _print_json([j.__dict__ for j in ScheduleManager().list_jobs()])
        return 0

    if args.schedule_add:
        try:
            job = ScheduleManager().add_job(
                target=args.schedule_add,
                interval=args.interval,
                authorized=args.authorized,
                passive_only=args.passive_only or policy.passive_only,
                policy=policy,
            )
            _print_json(job.__dict__)
            return 0
        except (ValueError, PermissionError) as e:
            print(f"[STRICT RULE] {e}", file=sys.stderr)
            return 1

    if args.schedule_run:
        due_res = ScheduleManager().run_due_jobs()
        _print_json({"executed": due_res})
        return 0

    if args.posture_score:
        findings = score_findings_list(deduplicate_findings(get_stored_findings()))
        card = compute_posture_score(findings, target=args.target or "Stored Assessment Findings")
        _print_json(card.__dict__)
        return 0

    if args.report_html:
        findings = score_findings_list(deduplicate_findings(get_stored_findings()))
        if args.report_html == "-":
            print(render_html_report(findings, target=args.target or "Stored Assessment Findings"))
        else:
            export_html_report(findings, args.report_html, target=args.target or "Stored Assessment Findings")
            print(f"[HTML REPORT] Standalone report written to {args.report_html}")
        return 0

    if args.health:
        _print_json({
            "healthy_for_mission": health.healthy_for_mission,
            "llm": health.llm_details,
            "safety_ready": health.safety_ready,
            "audit_writable": health.audit_writable,
            "platform": health.platform.__dict__,
            "resources": {
                "should_pause": health.resources.should_pause,
                "low_resource_mode": health.resources.low_resource_mode,
                "reasons": health.resources.reasons,
                "snapshot": health.resources.snapshot.__dict__,
            },
            "warnings": health.warnings,
            "errors": health.errors,
        })
        return 0

    if args.resources:
        snap = get_resource_snapshot()
        dec = evaluate_resources(snapshot=snap)
        _print_json({"snapshot": snap.__dict__, "should_pause": dec.should_pause, "low_resource_mode": dec.low_resource_mode, "reasons": dec.reasons})
        return 0

    if args.plugins:
        pmgr = PluginManager()
        loaded = pmgr.discover_and_load()
        _print_json([p.__dict__ for p in loaded])
        return 0

    if args.audit_log:
        _print_json(DEFAULT_AUDIT_LOGGER.read_entries(limit=25))
        return 0

    if args.memory:
        _print_json({
            "recent_lessons": get_recent_lessons(15),
            "recent_sessions": get_recent_history(5),
            "stored_findings_count": len(get_stored_findings()),
        })
        return 0

    if args.tools_check:
        rep = DEFAULT_TOOL_MANAGER.check_mission_compatibility(args.tools_check)
        _print_json({
            "mission": rep.mission_category,
            "platform": rep.platform,
            "mission_compatible": rep.mission_compatible,
            "ready_tools": rep.ready_tools,
            "missing_tools": rep.missing_tools,
            "outdated_tools": rep.outdated_tools,
            "tools": {k: v.__dict__ for k, v in rep.tools.items()},
        })
        return 0

    if args.bg_list:
        _print_json(BackgroundTaskManager().list_tasks())
        return 0

    if args.subdomains:
        res = enumerate_subdomains(args.subdomains, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if res.authorized_scope != "DENIED" else 1

    if args.ports:
        if policy.passive_only:
            print("[POLICY BLOCK] Passive-only policy forbids active port scanning.", file=sys.stderr)
            return 1
        ok, msg = check_target_authorization(args.ports, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        if not ok:
            print(f"[SCOPE DENIED] {msg}", file=sys.stderr)
            return 1
        if args.non_interactive and not work_on:
            print("[STRICT RULE] Active port scanning rejected in non-interactive mode (use --work-mode or interactive terminal).", file=sys.stderr)
            return 1
        res = scan_ports(args.ports, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None, low_resource=args.low_resource)
        _print_json(res.__dict__)
        return 0

    if args.tech:
        res = detect_technologies(args.tech, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.tls_audit:
        res = audit_tls(args.tls_audit, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.http_audit:
        res = audit_http_security(args.http_audit, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.dns_security:
        res = audit_dns_email_security(args.dns_security, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not res.errors else 1

    if args.cors_audit:
        res = audit_cors_posture(args.cors_audit, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not res.errors else 1

    if args.open_redirect:
        res = audit_open_redirect(args.open_redirect, parameter=args.param, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0 if not res.errors else 1

    if args.dns_archive:
        res = lookup_dns_and_archive(args.dns_archive, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None, history_file=".sayanox_dns_history.json")
        _print_json(res.__dict__)
        return 0

    if args.osint_validate:
        res = validate_osint_findings(args.osint_validate)
        _print_json(res.__dict__)
        return 0

    if args.safe_poc:
        tgt = args.target or "127.0.0.1"
        try:
            pocs = generate_safe_poc(args.safe_poc, tgt, parameter=args.param, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
            _print_json([p.__dict__ for p in pocs])
            return 0
        except (ValueError, PermissionError) as e:
            print(f"[STRICT RULE] {e}", file=sys.stderr)
            return 1

    if args.cve_map:
        parts = args.cve_map.strip().split(None, 1)
        prod = parts[0]
        ver = parts[1] if len(parts) > 1 else ""
        matches = map_service_to_cves(prod, ver)
        _print_json([m.__dict__ for m in matches])
        return 0

    if args.waf_sim:
        ok, msg = check_target_authorization(args.waf_sim, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        if not ok:
            print(f"[SCOPE DENIED] {msg}", file=sys.stderr)
            return 1
        res = simulate_waf_rules(args.waf_sim, parameter=args.param, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        _print_json(res.__dict__)
        return 0

    if args.default_creds:
        def _hitl_approver(desc: str) -> bool:
            dec = human_in_the_loop_approve(f"# {desc}", non_interactive=args.non_interactive)
            return dec.approved

        res = audit_default_credentials(
            args.default_creds,
            services=args.services,
            authorized=args.authorized,
            allowed_targets=args.scope or policy.allowed_targets or None,
            approver=_hitl_approver,
            non_interactive=args.non_interactive,
        )
        _print_json(res.__dict__)
        return 0 if not res.blocked_reason else 1

    if args.dir_discover:
        ok, msg = check_target_authorization(args.dir_discover, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None)
        if not ok:
            print(f"[SCOPE DENIED] {msg}", file=sys.stderr)
            return 1
        res = discover_directories(args.dir_discover, authorized=args.authorized, allowed_targets=args.scope or policy.allowed_targets or None, max_paths=policy.max_dir_paths)
        _print_json(res.__dict__)
        return 0

    if args.assess:
        sess_mgr = SessionManager()
        res = run_full_assessment(
            args.assess,
            authorized=args.authorized,
            allowed_targets=args.scope,
            policy=policy,
            output_dir=args.output_dir,
            run_active_stages=not args.passive_only,
            non_interactive=args.non_interactive,
            session_manager=sess_mgr,
            audit_logger=DEFAULT_AUDIT_LOGGER,
        )
        _print_json(res.__dict__)
        if res.authorized_scope == "DENIED" or (res.errors and not res.stages_completed):
            return 1
        if args.fail_on_severity and res.gate and res.gate.blocking_count > 0:
            custom_gate = evaluate_severity_gate(res.findings, fail_on_severity=args.fail_on_severity)
            if not custom_gate.passed:
                return 2
        return 0

    if args.evidence_url:
        art = capture_webpage_snapshot(args.evidence_url)
        _print_json(art.__dict__)
        return 0

    if args.diff_baseline:
        from reporting.json_export import import_findings_json

        baseline_doc = import_findings_json(args.diff_baseline)
        current_findings = score_findings_list(get_stored_findings())
        diff = diff_findings(baseline_doc.get("findings", []), current_findings)
        _print_json(diff.__dict__)
        return 0

    if args.export_findings or args.sarif or args.fail_on_severity:
        findings = score_findings_list(deduplicate_findings(get_stored_findings()))
        if args.export_findings:
            json_str = export_findings_json(findings, output_path=args.export_json, mission="Exported Mission Findings")
            if not args.export_json:
                print(json_str)
            else:
                print(f"[EXPORT] Wrote {len(findings)} finding(s) to {args.export_json}")
        if args.sarif:
            export_findings_sarif(findings, output_path=args.sarif, target=args.target or "")
            print(f"[SARIF] Wrote SARIF 2.1.0 report ({len(findings)} finding(s)) to {args.sarif}")
        if args.fail_on_severity:
            gate = evaluate_severity_gate(findings, fail_on_severity=args.fail_on_severity)
            _print_json({"severity_gate": gate.__dict__})
            return 0 if gate.passed else 2
        return 0

    if args.report_md:
        findings = score_findings_list(deduplicate_findings(get_stored_findings()))
        md = render_markdown_report(findings, target=args.target or "Stored Assessment Findings", mission="Generated Security Report")
        if args.report_md == "-":
            print(md)
        else:
            write_markdown_report(findings, args.report_md, target=args.target or "Stored Assessment Findings")
            print(f"[REPORT] Markdown report written to {args.report_md}")
        return 0

    if not args.mission:
        print('\nUsage: python3 main.py --work-mode "your mission here"')
        print('Examples:')
        print('  python3 main.py --work-mode --exec "git status" --skip-llm-check')
        print('  python3 main.py --work-mode "list files in workspace" --skip-llm-check')
        print('  python3 main.py --work-mode "check ports on 127.0.0.1" --skip-llm-check')
        print('  python3 main.py --work-mode --authorized "dns lookup example.com" --skip-llm-check')
        print('  python3 main.py --phone-mode --power-status')
        print('  python3 main.py --agents --skip-llm-check')
        print('  python3 main.py --interactive --work-mode')
        print('  python3 main.py --assess 127.0.0.1 --output-dir reports')
        return 0

    gov_assess = governor.assess(estimated_ram_mb=16.0, cpu_heavy=False)
    if not gov_assess.can_proceed and not args.low_resource and not args.phone_mode:
        print("[POWER GUARD PAUSE] " + "; ".join(gov_assess.reasons))
        return 1
    if gov_assess.downgraded:
        print(f"[POWER GUARD] Auto-switched to '{gov_assess.effective_profile.name}' profile: " + "; ".join(gov_assess.reasons))

    if args.agent:
        reg = AgentRegistry(power_governor=governor)
        res = reg.dispatch(args.mission, agent_name=args.agent, phone_mode=policy.phone_mode)
        _print_json(res)
        return 0 if res.get("ok") else 1

    if health.resources.should_pause and not args.low_resource and not args.phone_mode:
        print("[RESOURCE PAUSE] " + "; ".join(health.resources.reasons))
        return 1

    plugin_mgr = PluginManager()
    plugin_mgr.discover_and_load()

    orchestrator = MultiAgentOrchestrator(policy=policy, power_governor=governor)
    plugin_mgr.attach_agents_to_orchestrator(orchestrator)

    print(f"\n[SAYANOX] Mission received: {args.mission}")
    result = orchestrator.run(
        args.mission,
        authorized=args.authorized,
        allowed_targets=args.scope,
        non_interactive=args.non_interactive,
        auto_install_tools=False,
        small_model=True,
        llm_enabled=health.llm_online and not args.offline,
        work_mode=work_on,
    )

    print(f"[SAYANOX] Routed to: {result.category.upper()} agent (target: {result.target or 'none'})")
    if result.report is not None:
        print("\n[REPORT]")
        print(result.report)
    elif result.command:
        print(f"[SAYANOX] Command: {result.command}")
        print(f"[SAYANOX] Approval: {result.approval_action} (approved={result.approved})")
        if result.output:
            print("\n[OUTPUT]")
            print(result.output[:2000] + ("..." if len(result.output) > 2000 else ""))
    else:
        print(f"[SAYANOX] {result.output}")

    print("\n[SAYANOX] Mission complete. Memory & audit log updated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
