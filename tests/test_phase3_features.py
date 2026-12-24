"""
Phase 3 (v3) Test Suite for Sayanox Framework
Verifies all 10 new features + strict safety/policy/HITL/redaction guarantees.
"""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from core.audit import AuditLogger
from core.doctor import run_doctor_diagnostics
from core.notifier import dispatch_alert, read_notifications
from core.planner import approve_mission_plan, generate_mission_plan
from core.policy import StrictPolicy
from core.remediation_advisor import advise_remediation, enrich_findings_with_remediation
from core.scheduler import ScheduleManager
from core.session import SessionManager
from core.vault import SecureVault
from recon.service_inventory import build_attack_surface_inventory
from recon.whois_audit import audit_domain_registration, parse_rdap_payload, parse_whois_text
from reporting.html_report import export_html_report, render_html_report
from reporting.posture_score import compare_posture_scores, compute_posture_score
from vuln.secret_exposure_audit import (
    audit_public_exposure_hygiene,
    scan_directory_for_secrets,
    scan_text_for_secrets,
)


# =====================================================================
# 1. WHOIS / RDAP DOMAIN REGISTRATION HYGIENE AUDITOR
# =====================================================================

def test_whois_rdap_domain_hygiene_auditor(tmp_path):
    al = AuditLogger(str(tmp_path / "audit.jsonl"))

    # External domain denied without --authorized
    denied = audit_domain_registration("example.com", authorized=False, audit_logger=al)
    assert any("STRICT RULE" in e for e in denied.errors)

    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    # Expired domain + no DNSSEC
    rdap_json = {
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}],
        "events": [
            {"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2026-05-01T00:00:00Z"},
        ],
        "status": ["client transfer prohibited"],
        "secureDNS": {"delegationSigned": False},
    }
    res_exp = parse_rdap_payload("example.com", rdap_json, now=now)
    assert res_exp.registrar == "Example Registrar Inc."
    assert res_exp.days_until_expiry < 0
    assert any("Expired" in f["title"] and f["severity"] == "CRITICAL" for f in res_exp.findings)
    assert any("DNSSEC" in f["title"] for f in res_exp.findings)

    # Authorized RDAP mock call
    res_auth = audit_domain_registration(
        "example.com",
        authorized=True,
        http_get=lambda *a, **k: SimpleNamespace(status_code=200, json=lambda: rdap_json),
        rate_limiter=SimpleNamespace(wait=lambda: 0.0),
        audit_logger=al,
        now=now,
    )
    assert res_auth.source == "rdap"
    assert len(res_auth.findings) == 2

    # CLI whois parser
    raw_whois = "Registrar: SafeReg\nCreation Date: 2020-01-01\nRegistry Expiry Date: 2026-06-15\nDNSSEC: signedDelegation\nStatus: clientTransferProhibited\n"
    res_cli = parse_whois_text("example.com", raw_whois, now=now)
    assert res_cli.dnssec_signed is True
    assert any("Expiring Soon" in f["title"] for f in res_cli.findings)


# =====================================================================
# 2. UNIFIED ATTACK SURFACE & SERVICE INVENTORY GRAPH
# =====================================================================

def test_attack_surface_inventory_graph(tmp_path):
    from recon.port_scanner import PortFinding

    inv = build_attack_surface_inventory(
        target="example.com",
        subdomains=["www.example.com", "api.example.com"],
        resolved_dns={"www.example.com": ["1.2.3.4"], "api.example.com": ["1.2.3.5"]},
        open_ports=[PortFinding(443, "open", "https", "nginx/1.24.0")],
        technologies=[{"name": "Nginx"}, {"name": "WordPress"}],
        cve_matches={443: [SimpleNamespace(cve_id="CVE-2021-23017")]},
        findings=[{"target": "https://www.example.com", "severity": "HIGH", "title": "Exposed .env"}],
    )
    assert inv["total_assets"] == 3
    assert inv["total_open_ports"] == 1
    assert inv["total_mapped_cves"] == 1
    assert "WordPress" in inv["detected_technologies"]

    # Test session integration
    sm = SessionManager(str(tmp_path / "sessions"))
    s = sm.create_session("example.com", authorized=True)
    sm.update_recon(s["session_id"], "subdomains", ["www.example.com"])
    sm.add_findings(s["session_id"], [{"target": "example.com", "severity": "LOW", "title": "Test"}])
    loaded = sm.load_session(s["session_id"])
    assert loaded["target"] == "example.com"


# =====================================================================
# 3. DEFENSIVE SECRET-LEAK SCANNER & PUBLIC EXPOSURE HYGIENE
# =====================================================================

def test_secret_leak_scanner_and_public_exposure_hygiene(tmp_path):
    sample = 'AWS_KEY="AKIA1234567890ABCDEF"\nSHODAN_API_KEY="supersecretshodanapikey99"\n'
    leaks = scan_text_for_secrets(sample, source_name="config.env")
    assert len(leaks) == 2
    assert all("1234567890ABCDEF" not in x.redacted_match for x in leaks)  # Redacted!

    (tmp_path / "app.env").write_text(sample, encoding="utf-8")
    dir_leaks = scan_directory_for_secrets(str(tmp_path))
    assert len(dir_leaks) == 2

    al = AuditLogger(str(tmp_path / "audit.jsonl"))
    assert audit_public_exposure_hygiene("https://example.com", authorized=False, audit_logger=al).errors

    def fake_get(url, **kw):
        if url.endswith("/.well-known/security.txt"):
            return SimpleNamespace(status_code=404, text="Not Found", headers={})
        return SimpleNamespace(status_code=200, text="ok", headers={"X-Debug-Token": "lab-debug-1"})

    exp = audit_public_exposure_hygiene(
        "http://127.0.0.1",
        http_get=fake_get,
        rate_limiter=SimpleNamespace(wait=lambda: 0.0),
        audit_logger=al,
    )
    assert exp.security_txt_present is False
    assert "x-debug-token" in exp.debug_headers_found
    assert any("Debug Header" in f["title"] for f in exp.findings)


# =====================================================================
# 4. STRUCTURED MISSION PLAN GENERATOR & HITL VALIDATOR
# =====================================================================

def test_mission_plan_generator_and_hitl_approval():
    # Policy denies unauthorized external target in plan
    denied = generate_mission_plan("full audit of example.com", target="example.com", authorized=False, offline=True)
    assert denied.all_steps_safe is False and denied.approved is False

    # Safe offline plan for localhost
    plan = generate_mission_plan("full audit of 127.0.0.1", target="127.0.0.1", offline=True)
    assert plan.all_steps_safe is True and len(plan.steps) >= 3

    # Non-interactive mode MUST reject active plan
    plan_ni = approve_mission_plan(plan, non_interactive=True)
    assert plan_ni.approved is False and "Non-interactive" in plan_ni.approval_note

    # Operator approves via review -> y
    ans = iter(["review", "y"])
    plan_ok = approve_mission_plan(plan, input_fn=lambda _: next(ans), non_interactive=False)
    assert plan_ok.approved is True

    # Malicious LLM plan suggesting rm -rf MUST fail validation!
    bad_plan = generate_mission_plan(
        "audit 127.0.0.1",
        target="127.0.0.1",
        llm_json_fn=lambda *a, **k: {"steps": [{"name": "Evil Step", "category": "recon", "command": "rm -rf /"}]},
    )
    assert bad_plan.all_steps_safe is False
    bad_approved = approve_mission_plan(bad_plan, input_fn=lambda _: "y")
    assert bad_approved.approved is False


# =====================================================================
# 5. PLATFORM-SPECIFIC REMEDIATION ADVISOR
# =====================================================================

def test_remediation_advisor():
    f_nginx = {"id": "HTTP-STRICT-TRANSPORT-SECURITY", "title": "Missing HSTS Header", "vuln_type": "missing_security_header", "remediation": "Enable HSTS"}
    g_nginx = advise_remediation(f_nginx, platform="nginx")
    assert "Strict-Transport-Security" in g_nginx.config_snippet
    assert "curl" in g_nginx.verification_step

    f_ssh = {"id": "SSH-1", "title": "OpenSSH weak config", "vuln_type": "cve", "evidence": "OpenSSH 8.9p1"}
    g_ssh = advise_remediation(f_ssh)
    assert "PermitRootLogin no" in g_ssh.config_snippet

    enriched = enrich_findings_with_remediation([f_nginx], platform="apache")
    assert "Header always set Strict-Transport-Security" in enriched[0]["remediation_guidance"]["config_snippet"]


# =====================================================================
# 6. LOCAL / TERMUX NOTIFICATION & SECURE WEBHOOK DISPATCHER
# =====================================================================

def test_notifier_and_webhook_strict_rules(tmp_path):
    notif_log = str(tmp_path / "notifications.jsonl")
    res_local = dispatch_alert("High Finding", "Exposed .env found", severity="HIGH", target="127.0.0.1", log_path=notif_log, enable_termux=False)
    assert res_local.logged_locally is True
    assert res_local.webhook_sent is False
    assert len(read_notifications(notif_log)) == 1

    # Webhook with non-HTTPS URL MUST be rejected by strict rule
    vault = SecureVault(vault_path=str(tmp_path / "v.enc"), env_file="unused", environ={"SAYANOX_WEBHOOK_URL": "http://insecure.local/hook"})
    res_bad_hook = dispatch_alert("Test", "msg", log_path=notif_log, vault=vault, enable_webhook=True, enable_termux=False)
    assert res_bad_hook.webhook_sent is False and "https://" in (res_bad_hook.webhook_status or "")

    # HTTPS webhook succeeds
    vault_https = SecureVault(vault_path=str(tmp_path / "v.enc"), env_file="unused", environ={"SAYANOX_WEBHOOK_URL": "https://hooks.example.test/sayanox"})
    sent_payloads = []
    res_ok_hook = dispatch_alert(
        "Critical CVE",
        "Patch immediately",
        severity="CRITICAL",
        log_path=notif_log,
        vault=vault_https,
        enable_webhook=True,
        enable_termux=False,
        http_post=lambda url, json=None, **kw: (sent_payloads.append((url, json)), SimpleNamespace(status_code=200))[1],
    )
    assert res_ok_hook.webhook_sent is True
    assert len(sent_payloads) == 1


# =====================================================================
# 7. STANDALONE OFFLINE HTML REPORT EXPORTER
# =====================================================================

def test_standalone_html_report_exporter(tmp_path):
    findings = [
        {"id": "CVE-2024-6387", "title": "OpenSSH <script>alert(1)</script>", "target": "127.0.0.1", "severity": "HIGH", "risk_score": 8.1, "description": "Test <tag>", "evidence": "OpenSSH 8.9", "remediation": "Upgrade"},
    ]
    html_doc = render_html_report(findings, target="127.0.0.1")
    assert "<!DOCTYPE html>" in html_doc
    assert "<script>alert(1)</script>" not in html_doc  # Strictly HTML-escaped!
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "http://" not in html_doc and "https://" not in html_doc  # Zero external CDN links!

    out_file = str(tmp_path / "report.html")
    export_html_report(findings, out_file, target="127.0.0.1")
    assert os.path.isfile(out_file) and os.path.getsize(out_file) > 500


# =====================================================================
# 8. MULTI-DOMAIN SECURITY POSTURE SCORECARD (0-100, A+ to F)
# =====================================================================

def test_security_posture_scorecard_and_trend():
    clean = compute_posture_score([], target="127.0.0.1")
    assert clean.overall_score == 100 and clean.grade == "A+"

    dirty_findings = [
        {"id": "TLS-EXP", "title": "Expired TLS Certificate", "vuln_type": "tls_expired", "severity": "CRITICAL"},
        {"id": "DNS-SPF", "title": "Missing SPF Record", "vuln_type": "email_spoofing_risk", "severity": "HIGH"},
        {"id": "HDR-CSP", "title": "Missing CSP", "vuln_type": "missing_security_header", "severity": "MEDIUM"},
    ]
    dirty = compute_posture_score(dirty_findings, target="127.0.0.1")
    assert dirty.overall_score < 80
    assert dirty.domain_scores["transport_tls"]["score"] < 60
    assert dirty.domain_scores["transport_tls"]["weight_pct"] == 20

    trend = compare_posture_scores({"overall_score": 50, "grade": "F"}, clean)
    assert trend["trend"] == "IMPROVED" and trend["delta"] == 50


# =====================================================================
# 9. CRON-FREE MISSION SCHEDULER
# =====================================================================

def test_cron_free_mission_scheduler(tmp_path):
    sched = ScheduleManager(schedule_file=str(tmp_path / "schedule.json"))
    pol = StrictPolicy()

    # Cannot schedule unauthorized external target!
    with pytest.raises(PermissionError):
        sched.add_job("https://external-example.com", interval="daily", authorized=False, policy=pol)

    # Authorized local target succeeds
    t0 = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
    job = sched.add_job("127.0.0.1", interval="daily", authorized=True, passive_only=True, policy=pol, now=t0)
    assert job.enabled is True and job.interval == "daily"

    executed = sched.run_due_jobs(executor=lambda j: "ok", now=t0)
    assert len(executed) == 1

    # Should not run again 10 minutes later; should run next day
    assert sched.get_due_jobs(now=t0) == []
    assert len(sched.get_due_jobs(now=datetime(2026, 6, 2, 0, 1, tzinfo=timezone.utc))) == 1


# =====================================================================
# 10. SELF-DIAGNOSTICS DOCTOR & CLI SMOKE
# =====================================================================

def test_doctor_and_phase3_cli_smoke(tmp_path):
    rep = run_doctor_diagnostics(fix_safe=True, skip_llm=True, workspace_dir=str(tmp_path))
    assert rep.overall_healthy is True
    assert os.path.isdir(os.path.join(tmp_path, "logs"))

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    py = sys.executable

    r_doc = subprocess.run([py, "main.py", "--doctor", "--skip-llm-check"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_doc.returncode == 0 and "Hardcoded Safety Blocklist" in r_doc.stdout

    r_score = subprocess.run([py, "main.py", "--posture-score", "--skip-llm-check"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_score.returncode == 0 and "overall_score" in r_score.stdout

    r_plan = subprocess.run([py, "main.py", "--plan", "full audit of 127.0.0.1", "--offline", "--non-interactive"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_plan.returncode == 1  # Non-interactive MUST reject active plan!

    r_html = subprocess.run([py, "main.py", "--report-html", "-", "--skip-llm-check"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_html.returncode == 0 and "<!DOCTYPE html>" in r_html.stdout
