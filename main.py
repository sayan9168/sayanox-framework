#!/usr/bin/env python3
"""
Sayanox Framework - Entry Point
Autonomous Multi-Agent Cybersecurity Platform powered by Local LLMs.
Designed for Termux, Kali NetHunter, and standard Linux.

Strict Rules enforced everywhere:
  - Hardcoded destructive command blocklist (non-bypassable)
  - Authorized target scope verification
  - Human-in-the-loop approval (`y/n/review`) with non-interactive auto-reject
  - Non-destructive safe PoC only, NO DoS, NO credential stuffing, NO brute-force
  - Rate limiting & immutable audit logging
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER
from core.background_tasks import BackgroundTaskManager
from core.health import run_startup_health_check
from core.llm_client import get_llm_config
from core.memory import get_recent_lessons, get_recent_history, get_stored_findings
from core.orchestrator import MultiAgentOrchestrator
from core.plugin_manager import PluginManager
from core.safety import check_target_authorization, human_in_the_loop_approve
from core.system_monitor import evaluate_resources, get_resource_snapshot
from core.tool_manager import DEFAULT_TOOL_MANAGER
from recon.dns_archive import lookup_dns_and_archive
from recon.osint_validator import validate_osint_findings
from recon.port_scanner import scan_ports
from recon.subdomain_enum import enumerate_subdomains
from recon.tech_detect import detect_technologies
from reporting.evidence_capture import capture_webpage_snapshot
from reporting.json_export import export_findings_json
from reporting.markdown_report import render_markdown_report, write_markdown_report
from reporting.risk_scorer import score_findings_list
from vuln.cve_mapper import map_service_to_cves
from vuln.default_creds import audit_default_credentials
from vuln.dir_bruteforce import discover_directories
from vuln.poc_generator import generate_safe_poc
from vuln.waf_simulator import simulate_waf_rules


def _print_json(obj: object) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sayanox",
        description="Sayanox Framework – Safety-First Local LLM Multi-Agent Cybersecurity Platform",
    )
    parser.add_argument(
        "mission",
        nargs="?",
        help='Mission description, e.g. "enumerate subdomains of example.com" or a subcommand',
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own or have explicit written authorization to test the specified target.",
    )
    parser.add_argument(
        "--scope",
        nargs="*",
        default=None,
        help="Strict allowed_targets allowlist (domains or CIDR ranges).",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Non-interactive mode (strict rule: active command execution is auto-rejected).",
    )
    parser.add_argument(
        "--skip-llm-check",
        action="store_true",
        help="Skip mandatory local llama.cpp LLM health check (for offline recon/reporting utilities).",
    )
    parser.add_argument(
        "--low-resource",
        action="store_true",
        help="Force lightweight fallbacks and conservative resource usage (Termux / NetHunter).",
    )
    parser.add_argument(
        "--subdomains",
        metavar="DOMAIN",
        help="Run multi-threaded subdomain enumeration on DOMAIN.",
    )
    parser.add_argument(
        "--ports",
        metavar="TARGET",
        help="Run port & service fingerprinting on authorized TARGET.",
    )
    parser.add_argument(
        "--tech",
        metavar="URL",
        help="Run web technology stack & security header detection on authorized URL.",
    )
    parser.add_argument(
        "--dns-archive",
        metavar="DOMAIN",
        help="Run DNS record lookup, historical DNS diff, and Wayback archive lookup.",
    )
    parser.add_argument(
        "--osint-validate",
        metavar="INDICATOR",
        help="Cross-reference IP/domain against Shodan, Censys, and VirusTotal APIs.",
    )
    parser.add_argument(
        "--safe-poc",
        choices=("sqli", "xss", "rce"),
        help="Generate strictly non-destructive Safe PoC probes for --target.",
    )
    parser.add_argument(
        "--target",
        metavar="TARGET",
        help="Target host/IP/URL for --safe-poc, --report-md, --export-findings, or --default-creds.",
    )
    parser.add_argument(
        "--param",
        default="id",
        help="Parameter name for --safe-poc or --waf-sim (default: id).",
    )
    parser.add_argument(
        "--cve-map",
        metavar="SERVICE_AND_VERSION",
        help='Map a service/version to known CVEs, e.g. "openssh 8.9" or "nginx 1.18.0".',
    )
    parser.add_argument(
        "--waf-sim",
        metavar="URL",
        help="Run benign canary WAF rule simulation on authorized URL.",
    )
    parser.add_argument(
        "--default-creds",
        metavar="TARGET",
        help="Run bounded (max 2 pairs, NO stuffing) factory-default credential audit on authorized TARGET.",
    )
    parser.add_argument(
        "--services",
        nargs="+",
        default=["http"],
        help="Services for --default-creds (http, ftp, ssh). Default: http.",
    )
    parser.add_argument(
        "--dir-discover",
        metavar="URL",
        help="Run context-aware, rate-limited directory discovery on authorized URL.",
    )
    parser.add_argument(
        "--export-json",
        metavar="FILE",
        help="Export stored findings to JSON file (use with --export-findings).",
    )
    parser.add_argument(
        "--report-md",
        metavar="FILE",
        help='Generate and save a full Markdown security report from stored findings to FILE (or "-" for stdout).',
    )
    parser.add_argument(
        "--export-findings",
        action="store_true",
        help="Trigger JSON export of stored memory findings to --export-json.",
    )
    parser.add_argument(
        "--health",
        action="store_true",
        help="Run full startup health check (LLM, safety rules, audit log, resources, platform).",
    )
    parser.add_argument(
        "--tools-check",
        choices=("recon", "exploit", "report"),
        help="Validate installed tool versions and mission compatibility.",
    )
    parser.add_argument(
        "--resources",
        action="store_true",
        help="Show CPU, RAM, and battery resource monitor snapshot.",
    )
    parser.add_argument(
        "--plugins",
        action="store_true",
        help="List loaded modular agent and tool plugins.",
    )
    parser.add_argument(
        "--audit-log",
        action="store_true",
        help="Show recent structured audit log entries.",
    )
    parser.add_argument(
        "--memory",
        action="store_true",
        help="Show recent lessons learned and stored findings from persistent memory.",
    )
    parser.add_argument(
        "--bg-list",
        action="store_true",
        help="List managed background scan tasks.",
    )
    parser.add_argument(
        "--evidence-url",
        metavar="URL",
        help="Capture a webpage evidence snapshot for URL.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    print("=" * 64)
    print("  SAYANOX FRAMEWORK (Safety-First Local LLM Security Platform)")
    print("  Strict Rules: Blocklist | Scope Guard | HITL (y/n/review) | Audit")
    print("=" * 64)

    is_utility_mode = any([
        args.skip_llm_check,
        args.health,
        args.resources,
        args.plugins,
        args.audit_log,
        args.memory,
        args.tools_check,
        args.bg_list,
        args.subdomains,
        args.dns_archive,
        args.osint_validate,
        args.safe_poc,
        args.cve_map,
        args.export_findings,
        args.report_md,
        args.evidence_url,
        not args.mission,
    ])

    health = run_startup_health_check(require_llm=not is_utility_mode)
    print(
        f"[HEALTH] Platform: {health.platform.distro} | Safety Rules: {'OK' if health.safety_ready else 'FAIL'} "
        f"| LLM ({get_llm_config()['base_url']}): {'ONLINE' if health.llm_online else 'OFFLINE'} "
        f"| Audit Log: {'WRITABLE' if health.audit_writable else 'ERROR'}"
    )
    for w in health.warnings:
        print(f"[HEALTH WARN] {w}")
    if not health.healthy_for_mission and not is_utility_mode:
        for err in health.errors:
            print(f"[HEALTH ERROR] {err}", file=sys.stderr)
        print(
            "\nStart llama.cpp server (e.g. ./llama-server -m model.gguf --port 8080) "
            "or pass --skip-llm-check for offline utilities."
        )
        return 1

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
        tm = DEFAULT_TOOL_MANAGER
        rep = tm.check_mission_compatibility(args.tools_check)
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
        res = enumerate_subdomains(args.subdomains, authorized=args.authorized, allowed_targets=args.scope)
        _print_json(res.__dict__)
        return 0 if res.authorized_scope != "DENIED" else 1

    if args.ports:
        ok, msg = check_target_authorization(args.ports, authorized=args.authorized, allowed_targets=args.scope)
        if not ok:
            print(f"[SCOPE DENIED] {msg}", file=sys.stderr)
            return 1
        if args.non_interactive:
            print("[STRICT RULE] Active port scanning rejected in non-interactive mode.", file=sys.stderr)
            return 1
        res = scan_ports(args.ports, authorized=args.authorized, allowed_targets=args.scope, low_resource=args.low_resource)
        _print_json(res.__dict__)
        return 0

    if args.tech:
        res = detect_technologies(args.tech, authorized=args.authorized, allowed_targets=args.scope)
        _print_json(res.__dict__)
        return 0 if not any("STRICT RULE" in e or "OUTSIDE" in e for e in res.errors) else 1

    if args.dns_archive:
        res = lookup_dns_and_archive(args.dns_archive, authorized=args.authorized, allowed_targets=args.scope, history_file=".sayanox_dns_history.json")
        _print_json(res.__dict__)
        return 0

    if args.osint_validate:
        res = validate_osint_findings(args.osint_validate)
        _print_json(res.__dict__)
        return 0

    if args.safe_poc:
        tgt = args.target or "127.0.0.1"
        try:
            pocs = generate_safe_poc(args.safe_poc, tgt, parameter=args.param, authorized=args.authorized, allowed_targets=args.scope)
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
        ok, msg = check_target_authorization(args.waf_sim, authorized=args.authorized, allowed_targets=args.scope)
        if not ok:
            print(f"[SCOPE DENIED] {msg}", file=sys.stderr)
            return 1
        res = simulate_waf_rules(args.waf_sim, parameter=args.param, authorized=args.authorized, allowed_targets=args.scope)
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
            allowed_targets=args.scope,
            approver=_hitl_approver,
            non_interactive=args.non_interactive,
        )
        _print_json(res.__dict__)
        return 0 if not res.blocked_reason else 1

    if args.dir_discover:
        ok, msg = check_target_authorization(args.dir_discover, authorized=args.authorized, allowed_targets=args.scope)
        if not ok:
            print(f"[SCOPE DENIED] {msg}", file=sys.stderr)
            return 1
        res = discover_directories(args.dir_discover, authorized=args.authorized, allowed_targets=args.scope)
        _print_json(res.__dict__)
        return 0

    if args.evidence_url:
        art = capture_webpage_snapshot(args.evidence_url)
        _print_json(art.__dict__)
        return 0

    if args.export_findings:
        findings = score_findings_list(get_stored_findings())
        json_str = export_findings_json(findings, output_path=args.export_json, mission="Exported Mission Findings")
        if not args.export_json:
            print(json_str)
        else:
            print(f"[EXPORT] Wrote {len(findings)} finding(s) to {args.export_json}")
        return 0

    if args.report_md:
        findings = score_findings_list(get_stored_findings())
        md = render_markdown_report(findings, target=args.target or "Stored Assessment Findings", mission="Generated Security Report")
        if args.report_md == "-":
            print(md)
        else:
            write_markdown_report(findings, args.report_md, target=args.target or "Stored Assessment Findings")
            print(f"[REPORT] Markdown report written to {args.report_md}")
        return 0

    if not args.mission:
        print('\nUsage: python3 main.py "your mission here"')
        print('Examples:')
        print('  python3 main.py "enumerate subdomains of example.com"')
        print('  python3 main.py --subdomains example.com --authorized')
        print('  python3 main.py --ports 127.0.0.1')
        print('  python3 main.py --safe-poc sqli --target 127.0.0.1')
        print('  python3 main.py --cve-map "openssh 8.9"')
        print('  python3 main.py --health --skip-llm-check')
        return 0

    if health.resources.should_pause and not args.low_resource:
        print("[RESOURCE PAUSE] " + "; ".join(health.resources.reasons))
        return 1

    plugin_mgr = PluginManager()
    plugin_mgr.discover_and_load()

    orchestrator = MultiAgentOrchestrator()
    plugin_mgr.attach_agents_to_orchestrator(orchestrator)

    print(f"\n[SAYANOX] Mission received: {args.mission}")
    result = orchestrator.run(
        args.mission,
        authorized=args.authorized,
        allowed_targets=args.scope,
        non_interactive=args.non_interactive,
        auto_install_tools=False,
        small_model=True,
        llm_enabled=health.llm_online,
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
