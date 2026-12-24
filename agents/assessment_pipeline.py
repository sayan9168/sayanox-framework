"""
Sayanox Framework - Automated Full-Scope Authorized Assessment Pipeline
Runs a complete, safety-gated, end-to-end defensive assessment on an authorized target:
  1. Target & Policy Scope Verification + Resource Guard
  2. Passive & Defensive Hygiene Audits (Tech Stack, HTTP Headers/Cookies, TLS Certs,
     DNS/Email SPF+DMARC, CORS Posture, CVE Mapping)
  3. Optional Rate-Limited Directory Discovery & Port Fingerprinting (respecting passive_only policy!)
  4. Evidence Capture, Deduplication, CVSS-like Risk Scoring, Markdown/JSON/SARIF Report Export
  5. Full Hash-Chained Audit Logging & Session Profile Persistence

STRICT RULES:
  - External targets REQUIRE explicit `authorized=True`.
  - Policy `passive_only=True` strictly skips ALL active probing stages.
  - Non-interactive mode strictly refuses active network scanning stages.
  - Resource thresholds strictly pause/block overloaded runs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from core.policy import StrictPolicy, evaluate_target_against_policy, load_policy
from core.safety import is_local_or_private_target, validate_target
from core.session import SessionManager
from core.system_monitor import ResourceThresholds, evaluate_resources, get_resource_snapshot
from core.throttle import RateLimiter
from recon.dns_archive import lookup_dns_and_archive
from recon.http_audit import audit_http_security
from recon.port_scanner import scan_ports
from recon.tech_detect import detect_technologies
from recon.tls_audit import audit_tls
from reporting.evidence_capture import capture_terminal_evidence
from reporting.finding_tracker import build_remediation_roadmap, deduplicate_findings
from reporting.json_export import export_findings_json
from reporting.markdown_report import write_markdown_report
from reporting.risk_scorer import score_findings_list
from reporting.sarif_export import SeverityGateResult, evaluate_severity_gate, export_findings_sarif
from vuln.cors_redirect_audit import audit_cors_posture
from vuln.cve_mapper import map_open_ports_to_cves
from vuln.dir_bruteforce import discover_directories
from vuln.dns_security_audit import audit_dns_email_security


@dataclass
class FullAssessmentResult:
    target: str
    authorized_scope: str
    active_stages_run: bool
    stages_completed: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    remediation_roadmap: List[Dict[str, Any]] = field(default_factory=list)
    gate: Optional[SeverityGateResult] = None
    report_paths: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


def run_full_assessment(
    target: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    policy: Optional[StrictPolicy] = None,
    output_dir: str = "reports",
    run_active_stages: bool = True,
    non_interactive: bool = False,
    include_tls: bool = True,
    include_dns_email: bool = True,
    session_manager: Optional[SessionManager] = None,
    audit_logger: Optional[AuditLogger] = None,
    rate_limiter: Optional[RateLimiter] = None,
    http_get: Optional[Callable[..., object]] = None,
    run_fn: Optional[Callable[..., object]] = None,
    tls_probe_fn: Optional[Callable[..., Any]] = None,
    txt_query_fn: Optional[Callable[[str], List[str]]] = None,
    mx_query_fn: Optional[Callable[[str], List[str]]] = None,
    connect_fn: Optional[Callable[..., Any]] = None,
    skip_resource_check: bool = False,
) -> FullAssessmentResult:
    """
    Execute an end-to-end safety-gated assessment pipeline for an authorized target.
    """
    active_policy = policy or load_policy()
    audit = audit_logger or DEFAULT_AUDIT_LOGGER
    limiter = rate_limiter or RateLimiter(
        min_delay=active_policy.min_active_delay_seconds,
        max_per_minute=active_policy.max_requests_per_minute,
    )

    # 1. Strict policy & target authorization verification
    scope_ok, scope_msg = evaluate_target_against_policy(
        target,
        active_policy,
        authorized=authorized,
        extra_allowed_targets=allowed_targets,
    )
    if not scope_ok:
        audit.record(
            event_type="assessment_scope_denied",
            mission="Full Authorized Assessment",
            target=target,
            safety_status="SCOPE_DENIED",
            approved=False,
            output_preview=scope_msg,
        )
        return FullAssessmentResult(target=target, authorized_scope="DENIED", active_stages_run=False, errors=[scope_msg])

    # 2. Resource monitor guard
    if not skip_resource_check:
        res_dec = evaluate_resources(ResourceThresholds())
        if res_dec.should_pause:
            return FullAssessmentResult(
                target=target,
                authorized_scope=scope_msg,
                active_stages_run=False,
                errors=["Paused due to critical system resources: " + "; ".join(res_dec.reasons)],
            )

    _, host = validate_target(target)
    is_web_url = target.strip().lower().startswith(("http://", "https://"))
    web_url = target.strip() if is_web_url else f"http://{host}"
    is_local = is_local_or_private_target(host)

    # Strict rule: active stages require not passive_only, not non_interactive, and explicit authorization (for external) or local lab
    allow_active = (
        run_active_stages
        and not active_policy.passive_only
        and not non_interactive
        and (is_local or authorized)
    )

    raw_findings: List[Dict[str, Any]] = []
    stages: List[str] = []
    errors: List[str] = []

    audit.record(
        event_type="assessment_started",
        mission="Full Authorized Assessment",
        target=host,
        safety_status="STRICT_POLICY_OK",
        approved=True,
        metadata={"allow_active": allow_active, "passive_only": active_policy.passive_only},
    )

    # Stage A: Technology Stack Detection
    tech_res = detect_technologies(
        web_url,
        authorized=authorized or is_local,
        allowed_targets=allowed_targets or active_policy.allowed_targets or None,
        use_whatweb=False,
        http_get=http_get,
        rate_limiter=limiter,
    )
    stages.append("tech_detection")
    if tech_res.security_headers_missing:
        for mh in tech_res.security_headers_missing:
            raw_findings.append({
                "id": f"HDR-{mh.upper()}",
                "title": f"Missing Security Header ({mh})",
                "vuln_type": "missing_security_header",
                "target": web_url,
                "severity": "MEDIUM" if mh in ("content-security-policy", "strict-transport-security") else "LOW",
                "description": f"Web response is missing security header `{mh}`.",
                "evidence": f"HTTP {tech_res.status_code} from {web_url}",
                "remediation": f"Configure web server to emit `{mh}` header.",
            })

    # Stage B: Deep HTTP Security Headers & Cookie Posture Audit
    http_res = audit_http_security(
        web_url,
        authorized=authorized or is_local,
        allowed_targets=allowed_targets or active_policy.allowed_targets or None,
        http_get=http_get,
        rate_limiter=limiter,
    )
    stages.append("http_security_audit")
    raw_findings.extend(http_res.findings)
    errors.extend(http_res.errors)

    # Stage C: TLS/SSL Certificate Hygiene Audit (if HTTPS or custom tls_probe_fn provided)
    if include_tls and (web_url.lower().startswith("https://") or tls_probe_fn is not None):
        tls_res = audit_tls(
            web_url,
            authorized=authorized or is_local,
            allowed_targets=allowed_targets or active_policy.allowed_targets or None,
            tls_probe_fn=tls_probe_fn,
            rate_limiter=limiter,
        )
        stages.append("tls_audit")
        raw_findings.extend(tls_res.findings)

    # Stage D: Passive DNS & Email Security Audit (SPF/DMARC)
    if include_dns_email:
        dns_sec = audit_dns_email_security(
            host,
            authorized=authorized or is_local,
            allowed_targets=allowed_targets or active_policy.allowed_targets or None,
            txt_query_fn=txt_query_fn,
            mx_query_fn=mx_query_fn,
            run_fn=run_fn or (lambda *a, **k: type("R", (), {"stdout": "", "returncode": 0})()),
            rate_limiter=limiter,
            audit_logger=audit,
        )
        stages.append("dns_email_security_audit")
        raw_findings.extend(dns_sec.findings)
        errors.extend(dns_sec.errors)

    # Stage E: CORS Misconfiguration Safe Canary Check
    cors_res = audit_cors_posture(
        web_url,
        authorized=authorized or is_local,
        allowed_targets=allowed_targets or active_policy.allowed_targets or None,
        http_get=http_get,
        rate_limiter=limiter,
        audit_logger=audit,
    )
    stages.append("cors_posture_audit")
    raw_findings.extend(cors_res.findings)

    # Stage F (Active, strictly policy & HITL gated): Port Fingerprinting + CVE Mapping + Directory Discovery
    if allow_active:
        port_res = scan_ports(
            host,
            authorized=authorized or is_local,
            allowed_targets=allowed_targets or active_policy.allowed_targets or None,
            rate_limiter=limiter,
            audit_logger=audit,
            connect_fn=connect_fn,
            low_resource=True,
        )
        stages.append("port_and_service_fingerprinting")
        cve_map = map_open_ports_to_cves(port_res.ports)
        for port_num, cves in cve_map.items():
            for cve in cves:
                raw_findings.append({
                    "id": cve.cve_id,
                    "title": f"{cve.cve_id} affecting {cve.product} {cve.detected_version}",
                    "vuln_type": "cve",
                    "target": f"{host}:{port_num}",
                    "severity": cve.severity,
                    "cvss_score": cve.cvss_score,
                    "description": cve.description,
                    "evidence": f"Port {port_num} service fingerprint: {cve.product} {cve.detected_version}",
                    "remediation": cve.remediation,
                })

        dir_res = discover_directories(
            web_url,
            authorized=authorized or is_local,
            allowed_targets=allowed_targets or active_policy.allowed_targets or None,
            technologies=[t["name"] for t in tech_res.technologies],
            max_paths=active_policy.max_dir_paths,
            use_external_tool=False,
            http_get=http_get,
            rate_limiter=limiter,
            audit_logger=audit,
        )
        stages.append("context_aware_directory_discovery")
        for dp in dir_res.discovered:
            if dp.path in (".env", ".git/HEAD") and dp.status_code == 200:
                raw_findings.append({
                    "id": f"SENSITIVE-{dp.path.strip('./').upper()}",
                    "title": f"Exposed Sensitive Path (`/{dp.path}`)",
                    "vuln_type": "sensitive_file",
                    "target": dp.url,
                    "severity": "HIGH",
                    "cvss_score": 7.5,
                    "description": f"Sensitive path `/{dp.path}` returned HTTP {dp.status_code}.",
                    "evidence": f"GET {dp.url} -> HTTP {dp.status_code} ({dp.content_length} bytes)",
                    "remediation": "Block public access to dotfiles and sensitive paths at the web server / reverse proxy layer.",
                })

    # Deduplicate & Score all findings
    scored_findings = score_findings_list(deduplicate_findings(raw_findings))
    roadmap = build_remediation_roadmap(scored_findings)
    gate = evaluate_severity_gate(scored_findings, fail_on_severity=active_policy.ci_fail_on_severity)

    # Generate Report Artifacts + Evidence Summary
    os.makedirs(output_dir, exist_ok=True)
    safe_slug = "".join(c if c.isalnum() or c in "._-" else "_" for c in host)[:40] or "target"
    ev_art = capture_terminal_evidence(
        target=host,
        command=f"sayanox --assess {host}",
        output=f"Stages: {', '.join(stages)}\nFindings: {len(scored_findings)}\nGate ({gate.threshold}): {'PASS' if gate.passed else 'FAIL'}",
        evidence_dir=os.path.join(output_dir, "evidence"),
    )

    md_path = os.path.join(output_dir, f"sayanox_report_{safe_slug}.md")
    json_path = os.path.join(output_dir, f"sayanox_findings_{safe_slug}.json")
    sarif_path = os.path.join(output_dir, f"sayanox_results_{safe_slug}.sarif")

    write_markdown_report(scored_findings, md_path, target=host, mission="Full Authorized Assessment", evidence_dir=os.path.join(output_dir, "evidence"))
    export_findings_json(scored_findings, output_path=json_path, target=host, mission="Full Authorized Assessment")
    export_findings_sarif(scored_findings, output_path=sarif_path, target=host)

    # Persist into structured session if session_manager provided
    if session_manager is not None:
        sess = session_manager.create_session(target=host, authorized=authorized, scope=list(allowed_targets or []))
        sid = sess["session_id"]
        session_manager.update_recon(sid, "stages_completed", stages)
        session_manager.add_findings(sid, scored_findings)
        session_manager.add_evidence(sid, ev_art.__dict__)

    audit.record(
        event_type="assessment_completed",
        mission="Full Authorized Assessment",
        target=host,
        safety_status="SAFE_COMPLETE",
        approved=True,
        metadata={"findings": len(scored_findings), "gate_passed": gate.passed, "stages": stages},
    )

    return FullAssessmentResult(
        target=host,
        authorized_scope=scope_msg,
        active_stages_run=allow_active,
        stages_completed=stages,
        findings=scored_findings,
        remediation_roadmap=roadmap,
        gate=gate,
        report_paths={"markdown": md_path, "json": json_path, "sarif": sarif_path, "evidence": ev_art.file_path},
        errors=errors,
    )
