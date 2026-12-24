"""
Phase 2 (Next-Gen v2) Test Suite for Sayanox Framework
Verifies all 12 new features + strict safety/policy/audit/SARIF guarantees.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from agents.assessment_pipeline import run_full_assessment
from core.audit import AuditLogger
from core.audit_integrity import verify_audit_log
from core.model_router import classify_model_profile, discover_local_models, offline_generate_command
from core.orchestrator import MultiAgentOrchestrator
from core.policy import StrictPolicy, evaluate_command_against_policy, evaluate_target_against_policy, load_policy
from core.repl import SayanoxREPL
from core.session import SessionManager
from recon.http_audit import audit_http_response, audit_http_security
from recon.tls_audit import audit_tls, evaluate_tls_certificate
from reporting.finding_tracker import build_remediation_roadmap, deduplicate_findings, diff_findings
from reporting.sarif_export import evaluate_severity_gate, export_findings_sarif
from vuln.cors_redirect_audit import REDIRECT_CANARY_URL, audit_cors_posture, audit_open_redirect
from vuln.dns_security_audit import audit_dns_email_security, evaluate_email_dns_posture


# =====================================================================
# 1. POLICY-AS-CODE ENGINE (STRICT INVARIANTS)
# =====================================================================

def test_strict_policy_engine_and_invariants(tmp_path):
    # Even if malicious YAML tries to set require_hitl: false or max_default_cred_pairs: 99,
    # hard invariants clamp them safely!
    bad_yaml = tmp_path / "loose_policy.yaml"
    bad_yaml.write_text(
        """
policy_version: "2.0"
passive_only: true
require_hitl: false
limits:
  max_default_cred_pairs: 99
  max_dir_paths: 5000
  max_threads: 999
allowed_tools:
  recon: ["whois", "dig"]
""",
        encoding="utf-8",
    )
    pol = load_policy(str(bad_yaml))
    assert pol.require_hitl is True  # Hard invariant!
    assert pol.max_default_cred_pairs == 2
    assert pol.max_dir_paths == 100
    assert pol.max_threads == 8
    assert pol.passive_only is True

    # Active command blocked under passive_only
    ok_active, msg_active, _ = evaluate_command_against_policy("nmap -sT 127.0.0.1", pol, agent_role="recon")
    assert ok_active is False and "passive_only" in msg_active

    # Disallowed tool blocked
    ok_disallowed, msg_dis, _ = evaluate_command_against_policy("subfinder -d example.com", pol, agent_role="recon")
    assert ok_disallowed is False and "not in policy allowed_tools" in msg_dis

    # Allowed passive tool passes policy (HITL still enforced downstream)
    ok_whois, _, _ = evaluate_command_against_policy("whois example.com", pol, agent_role="recon")
    assert ok_whois is True

    # Hardcoded destructive command ALWAYS blocked regardless of policy
    ok_rm, msg_rm, _ = evaluate_command_against_policy("rm -rf /", pol, agent_role="recon")
    assert ok_rm is False and "HARDCODED BLOCKLIST" in msg_rm


# =====================================================================
# 2. TAMPER-EVIDENT HASH-CHAINED AUDIT INTEGRITY
# =====================================================================

def test_tamper_evident_audit_integrity(tmp_path):
    log_path = str(tmp_path / "audit.jsonl")
    al = AuditLogger(log_path=log_path, hash_chain=True)
    al.record("mission_received", mission="audit1", target="127.0.0.1", approved=True)
    al.record("command_proposed", mission="audit1", target="127.0.0.1", command="rm -rf /", safety_status="BLOCKED", approved=False)
    al.record("scope_denied", mission="audit1", target="evil.com", safety_status="SCOPE_DENIED", approved=False)

    rep_ok = verify_audit_log(log_path)
    assert rep_ok.valid is True
    assert rep_ok.total_entries == 3
    assert rep_ok.hashed_entries == 3
    assert rep_ok.summary["blocked_count"] == 1
    assert rep_ok.summary["scope_denied_count"] == 1

    # Tamper with line 2 and verify detection!
    lines = open(log_path, encoding="utf-8").read().splitlines()
    tampered = json.loads(lines[1])
    tampered["safety_status"] = "SAFE"  # forge history!
    lines[1] = json.dumps(tampered)
    open(log_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    rep_bad = verify_audit_log(log_path)
    assert rep_bad.valid is False
    assert 2 in rep_bad.tampered_lines


# =====================================================================
# 3. LOCAL LLM MODEL ROUTER & OFFLINE ENGINE
# =====================================================================

def test_model_router_and_offline_engine():
    p_tiny = classify_model_profile("qwen2.5-1.5b-instruct")
    assert p_tiny.tier == "tiny" and p_tiny.small_model_mode is True and p_tiny.recommended_max_tokens <= 256

    p_med = classify_model_profile("llama3.1-8b-instruct")
    assert p_med.tier == "medium" and p_med.small_model_mode is False

    class FakeModelResp:
        status_code = 200
        def __init__(self, payload):
            self._payload = payload
        def json(self):
            return self._payload

    def fake_get(url, **kw):
        if "/v1/models" in url:
            return FakeModelResp({"data": [{"id": "qwen2.5-1.5b"}, {"id": "qwen2.5-7b"}]})
        return FakeModelResp({"models": []})

    disc = discover_local_models(http_get=fake_get)
    assert len(disc.available_models) == 2
    assert disc.recommended is not None and disc.recommended.model_id == "qwen2.5-7b"

    cmd = offline_generate_command("enumerate subdomains of example.com")
    assert cmd == "subfinder -silent -d example.com"
    cmd_block = offline_generate_command("check dns on example.com; rm -rf /")
    # extract_target_hint safely extracts valid host only, never shell injection
    assert "rm -rf" not in cmd_block


# =====================================================================
# 4. TARGET PROFILE & MISSION SESSION MANAGER
# =====================================================================

def test_session_manager(tmp_path):
    sm = SessionManager(sessions_dir=str(tmp_path / "sessions"))
    s = sm.create_session(target="127.0.0.1", authorized=True, scope=["127.0.0.1"])
    sid = s["session_id"]
    sm.update_recon(sid, "technologies", ["Nginx", "WordPress"])
    sm.add_findings(sid, [{"id": "F-1", "title": "Missing CSP", "severity": "MEDIUM"}])
    sm.add_note(sid, "Verified local lab server")

    loaded = sm.load_session(sid)
    assert loaded is not None
    assert loaded["recon"]["technologies"] == ["Nginx", "WordPress"]
    assert len(loaded["findings"]) == 1
    assert len(loaded["notes"]) == 1
    assert len(sm.list_sessions()) == 1


# =====================================================================
# 5. INTERACTIVE SAFETY-FIRST REPL
# =====================================================================

def test_interactive_repl_console(tmp_path):
    outputs = []
    inputs = iter([
        "scope add 127.0.0.1",
        "scope add evil;rm -rf /",
        "authorize on",
        "policy",
        "findings",
        "exit",
    ])
    repl = SayanoxREPL(
        orchestrator=MultiAgentOrchestrator(audit_logger=AuditLogger(str(tmp_path / "audit.jsonl"))),
        policy=StrictPolicy(),
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
        input_fn=lambda _: next(inputs),
        output_fn=lambda msg: outputs.append(msg),
    )
    repl.run_forever()
    joined = "\n".join(outputs)
    assert "Added '127.0.0.1'" in joined
    assert "Invalid target rejected" in joined
    assert "Session authorization enabled" in joined
    assert "Console closed" in joined


# =====================================================================
# 6. TLS / SSL CERTIFICATE & CIPHER HYGIENE AUDITOR
# =====================================================================

def test_tls_certificate_hygiene_auditor():
    # Strict external scope check
    denied = audit_tls("example.com", authorized=False)
    assert any("STRICT RULE" in e for e in denied.errors)

    # Expired + self-signed + TLSv1.1
    cert = {
        "subject": ((("commonName", "lab.local"),),),
        "issuer": ((("commonName", "lab.local"),),),
        "subjectAltName": (("DNS", "lab.local"), ("DNS", "www.lab.local")),
        "notAfter": "Jan 01 00:00:00 2024 GMT",
    }
    res = evaluate_tls_certificate("lab.local", 443, "TLSv1.1", "ECDHE-RSA-AES128-SHA", cert)
    assert res.is_expired is True
    assert res.is_self_signed is True
    assert res.deprecated_protocol is True
    assert "lab.local" in res.san_hosts
    titles = {f["title"] for f in res.findings}
    assert any("Expired" in t for t in titles)
    assert any("Self-Signed" in t for t in titles)
    assert any("Deprecated" in t for t in titles)

    # Healthy TLS 1.3 cert
    good_cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("commonName", "Trusted CA"),),),
        "subjectAltName": (("DNS", "example.com"),),
        "notAfter": "Dec 31 00:00:00 2029 GMT",
    }
    ok_res = audit_tls(
        "https://example.com",
        authorized=True,
        tls_probe_fn=lambda h, p, t: ("TLSv1.3", "TLS_AES_256_GCM_SHA384", good_cert),
    )
    assert ok_res.tls_available is True
    assert ok_res.findings == []


# =====================================================================
# 7. HTTP SECURITY HEADERS & COOKIE POSTURE AUDITOR
# =====================================================================

def test_http_security_headers_and_cookie_auditor():
    res = audit_http_response(
        "https://lab.local/login",
        headers={"Server": "Apache/2.4.49"},
        set_cookies=["sessionid=abc123; Path=/"],
        status_code=200,
    )
    assert res.security_grade in ("D", "F")
    assert "strict-transport-security" in res.headers_missing
    assert "server" in res.disclosure_headers
    assert len(res.cookie_issues) == 1
    assert "missing Secure" in res.cookie_issues[0]["issues"]
    assert "missing HttpOnly" in res.cookie_issues[0]["issues"]


# =====================================================================
# 8. SAFE CORS & OPEN REDIRECT CANARY CHECKER
# =====================================================================

def test_cors_and_open_redirect_auditor_strict_rules(tmp_path):
    al = AuditLogger(str(tmp_path / "audit.jsonl"))

    # Scope denied on external target without --authorized
    assert audit_cors_posture("https://example.com", authorized=False).errors
    assert audit_open_redirect("https://example.com", authorized=False).errors

    # CORS reflected origin with credentials -> HIGH finding
    cors_res = audit_cors_posture(
        "http://127.0.0.1/api",
        http_get=lambda *a, **k: SimpleNamespace(
            status_code=200,
            headers={"Access-Control-Allow-Origin": "https://audit-canary.sayanox.invalid", "Access-Control-Allow-Credentials": "true"},
        ),
        rate_limiter=SimpleNamespace(wait=lambda: 0.0),
        audit_logger=al,
    )
    assert cors_res.cors_misconfigured is True
    assert cors_res.findings[0]["severity"] == "HIGH"

    # Open redirect canary detected (allow_redirects=False)
    redir_res = audit_open_redirect(
        "http://127.0.0.1/login",
        parameter="next",
        http_get=lambda *a, **k: SimpleNamespace(
            status_code=302,
            headers={"Location": REDIRECT_CANARY_URL},
        ),
        rate_limiter=SimpleNamespace(wait=lambda: 0.0),
        audit_logger=al,
    )
    assert redir_res.vulnerable_redirect is True
    assert redir_res.findings[0]["id"] == "OPEN-REDIRECT-next"


# =====================================================================
# 9. PASSIVE DNS & EMAIL SECURITY AUDITOR (SPF / DMARC)
# =====================================================================

def test_passive_dns_email_security_auditor(tmp_path):
    res_weak = evaluate_email_dns_posture(
        "example.com",
        txt_records=["v=spf1 +all"],
        dmarc_txt_records=[],
        mx_records=["10 mail.example.com."],
    )
    assert res_weak.has_mx is True
    assert res_weak.spf_weak is True
    assert res_weak.dmarc_weak is True
    assert any("Permissive SPF" in f["title"] and f["severity"] == "HIGH" for f in res_weak.findings)
    assert any("Missing DMARC" in f["title"] for f in res_weak.findings)

    res_strong = evaluate_email_dns_posture(
        "example.com",
        txt_records=["v=spf1 mx -all"],
        dmarc_txt_records=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        mx_records=["10 mail.example.com."],
    )
    assert res_strong.findings == []

    denied = audit_dns_email_security("example.com", authorized=False)
    assert denied.errors


# =====================================================================
# 10. FINDING DEDUPLICATION, TREND DIFF & REMEDIATION ROADMAP
# =====================================================================

def test_finding_dedup_diff_and_remediation_roadmap():
    baseline = [
        {"id": "HSTS", "target": "127.0.0.1", "title": "Missing HSTS", "severity": "MEDIUM", "risk_score": 5.3, "remediation": "Enable HSTS"},
        {"id": "OLD-1", "target": "127.0.0.1", "title": "Exposed .env", "severity": "HIGH", "risk_score": 7.5, "remediation": "Block .env"},
    ]
    current = [
        {"id": "HSTS", "target": "127.0.0.1", "title": "Missing HSTS", "severity": "MEDIUM", "risk_score": 5.3, "remediation": "Enable HSTS"},
        {"id": "HSTS", "target": "127.0.0.1", "title": "Missing HSTS", "severity": "MEDIUM", "risk_score": 5.3, "remediation": "Enable HSTS"},  # duplicate!
        {"id": "NEW-CSP", "target": "127.0.0.1", "title": "Missing CSP", "severity": "MEDIUM", "risk_score": 5.3, "remediation": "Set CSP"},
    ]

    assert len(deduplicate_findings(current)) == 2
    diff = diff_findings(baseline, current)
    assert len(diff.remediated_findings) == 1 and diff.remediated_findings[0]["id"] == "OLD-1"
    assert len(diff.new_findings) == 1 and diff.new_findings[0]["id"] == "NEW-CSP"
    assert len(diff.unchanged_findings) == 1
    assert diff.risk_delta == -2.2  # risk decreased!

    roadmap = build_remediation_roadmap(baseline + current)
    assert roadmap[0]["id"] == "OLD-1"
    assert roadmap[0]["priority"] == "P1 (7 days)"


# =====================================================================
# 11. SARIF 2.1.0 EXPORTER & CI/CD SEVERITY GATE
# =====================================================================

def test_sarif_export_and_severity_gate(tmp_path):
    findings = [
        {"id": "CVE-2024-6387", "title": "OpenSSH regreSSHion", "vuln_type": "cve", "target": "127.0.0.1:22", "severity": "HIGH", "risk_score": 8.1, "description": "Race condition", "evidence": "OpenSSH 8.9", "remediation": "Upgrade OpenSSH"},
        {"id": "HDR-CSP", "title": "Missing CSP", "vuln_type": "missing_security_header", "target": "http://127.0.0.1", "severity": "MEDIUM", "risk_score": 5.3, "description": "No CSP", "evidence": "absent", "remediation": "Add CSP"},
    ]
    sarif_file = str(tmp_path / "results.sarif")
    doc = export_findings_sarif(findings, output_path=sarif_file, target="127.0.0.1")
    assert doc["version"] == "2.1.0"
    assert "sarif-2.1.0.json" in doc["$schema"]
    assert len(doc["runs"][0]["results"]) == 2
    assert doc["runs"][0]["results"][0]["level"] == "error"
    assert os.path.isfile(sarif_file)

    gate_fail = evaluate_severity_gate(findings, fail_on_severity="HIGH")
    assert gate_fail.passed is False and gate_fail.blocking_count == 1

    gate_pass = evaluate_severity_gate(findings, fail_on_severity="CRITICAL")
    assert gate_pass.passed is True and gate_pass.blocking_count == 0


# =====================================================================
# 12. FULL-SCOPE AUTHORIZED ASSESSMENT PIPELINE + CLI SMOKE
# =====================================================================

def test_full_assessment_pipeline_and_strict_policy(tmp_path):
    # External target without --authorized MUST be denied
    denied = run_full_assessment("https://example.com", authorized=False, output_dir=str(tmp_path / "out"))
    assert denied.authorized_scope == "DENIED"

    # Local loopback HTTP server test with passive_only=True (strictly skips active port/dir stages!)
    class LabHTTP(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/go"):
                self.send_response(302)
                self.send_header("Location", REDIRECT_CANARY_URL)
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Server", "nginx/1.24.0")
                self.send_header("Access-Control-Allow-Origin", "https://audit-canary.sayanox.invalid")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(b"<html><body>lab</body></html>")

    srv = HTTPServer(("127.0.0.1", 0), LabHTTP)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        pol = StrictPolicy(passive_only=True)
        res = run_full_assessment(
            base,
            authorized=True,
            policy=pol,
            output_dir=str(tmp_path / "reports"),
            run_active_stages=True,  # Should still be skipped because passive_only=True!
            include_dns_email=False,
            audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
            rate_limiter=SimpleNamespace(wait=lambda: 0.0),
            skip_resource_check=True,
            txt_query_fn=lambda _: [],
            mx_query_fn=lambda _: [],
        )
        assert res.active_stages_run is False
        assert "port_and_service_fingerprinting" not in res.stages_completed
        assert "http_security_audit" in res.stages_completed
        assert "cors_posture_audit" in res.stages_completed
        assert os.path.isfile(res.report_paths["markdown"])
        assert os.path.isfile(res.report_paths["json"])
        assert os.path.isfile(res.report_paths["sarif"])
        assert res.gate is not None and res.gate.passed is False  # HIGH CORS misconfig found!
    finally:
        srv.shutdown()
        srv.server_close()


def test_phase2_cli_smoke(tmp_path):
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    py = sys.executable

    r_pol = subprocess.run([py, "main.py", "--policy", "--skip-llm-check"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_pol.returncode == 0 and '"require_hitl": true' in r_pol.stdout

    r_models = subprocess.run([py, "main.py", "--models", "--skip-llm-check"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_models.returncode == 0 and "recommended" in r_models.stdout

    r_dns = subprocess.run([py, "main.py", "--dns-security", "example.com"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_dns.returncode == 1  # Strict authorization required for external domain!

    r_http = subprocess.run([py, "main.py", "--http-audit", "https://example.com"], cwd=repo_root, capture_output=True, text=True, timeout=20)
    assert r_http.returncode == 1  # Strict authorization required!
