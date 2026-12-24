"""Comprehensive test suite for Sayanox Framework Phase 5 (v5):
Upgraded Coding Agent (pytest skeleton generator, formatter, complexity profiler),
Local Git Pre-Commit Guard & Hook Installer, Regex Explainer & ReDoS Auditor,
OWASP Top 10 / CIS v8 Compliance Agent, Bounded-Memory Local Log Triage Agent,
Multi-Agent Team Audit Pipeline, HTTP Security Header Diff, Authorized robots.txt Reviewer,
Bounded Multi-Domain TLS Expiry Calendar, Nginx/Apache/SSH/.env Config Linter,
Offline JWT Inspector, Zero-Leak Secret Entropy Auditor, Local Offline CVE Search/Updater,
Sanitized Termux Shareable Report Bundle, REPL v5 & CLI integration.
"""

from __future__ import annotations

import base64
import json
import os
import stat

import pytest

from agents.coding_agent import (
    apply_workspace_code_patch,
    format_python_code_clean,
    generate_pytest_skeleton,
    profile_function_complexity,
)
from agents.compliance_agent import ComplianceAuditAgent, classify_finding_to_owasp
from agents.log_triage_agent import triage_log_file
from agents.registry import AgentRegistry, route_to_agent_name
from agents.team_pipeline import run_local_team_audit
from core.audit import AuditLogger
from core.orchestrator import MultiAgentOrchestrator
from core.power_manager import PowerGovernor
from core.pre_commit_guard import install_git_pre_commit_hook, run_pre_commit_guard
from core.regex_explainer import explain_regex_pattern
from core.repl import SayanoxREPL
from core.system_monitor import ResourceSnapshot
from core.policy import StrictPolicy
from recon.header_diff import audit_security_header_diff, evaluate_headers_against_baseline
from recon.robots_audit import audit_robots_txt, parse_robots_txt
from recon.tls_expiry_calendar import build_tls_expiry_calendar
from reporting.termux_share import build_shareable_report_bundle
from vuln.config_linter import lint_config_file, lint_config_text
from vuln.cve_local_tool import add_local_cve_entry, search_local_cves
from vuln.entropy_audit import audit_file_secrets_entropy, audit_secret_entropy
from vuln.jwt_inspector import inspect_jwt_offline


# ---------------------------------------------------------------------------
# 1. Upgraded Coding Agent (Pytest Skeleton, Formatter, Complexity Profiler)
# ---------------------------------------------------------------------------

def test_coding_agent_pytest_skeleton_formatter_and_complexity(tmp_path):
    src = (
        "def add_numbers(a, b):   \n"
        "\treturn a + b\t \n\n\n"
        "def complex_branch(x, y, z, w, u, v):\n"
        "    if x:\n"
        "        for i in range(3):\n"
        "            if y and z:\n"
        "                if w:\n"
        "                    return 1\n"
        "                elif u:\n"
        "                    return 2\n"
        "                else:\n"
        "                    return 3\n"
        "    return v\n"
    )
    mod_file = tmp_path / "sample_mod.py"
    mod_file.write_text(src, encoding="utf-8")

    # 1) Pytest skeleton generator
    skel = generate_pytest_skeleton(src, module_name="sample_mod")
    assert skel["ok"] is True
    assert "add_numbers" in skel["functions_discovered"]
    assert "def test_add_numbers_basic_behavior():" in skel["code"]

    # 2) Pure-Python code formatter + AST syntax verification + HITL write
    fmt = format_python_code_clean(src, file_path="sample_mod.py")
    assert fmt["ok"] is True and fmt["changed"] is True
    assert "\t" not in fmt["formatted"] and not fmt["formatted"].endswith("\n\n")

    # 3) Per-function cyclomatic complexity profiler
    prof = profile_function_complexity(src, file_path="sample_mod.py")
    assert prof["ok"] is True and prof["functions_count"] == 2
    top_fn = prof["functions"][0]
    assert top_fn["name"] == "complex_branch"
    assert top_fn["complexity"] >= 6
    assert any("parameter count" in r.lower() for r in top_fn["refactor_suggestions"])

    # Invalid syntax handled cleanly
    assert generate_pytest_skeleton("def broken(:")["ok"] is False
    assert profile_function_complexity("def broken(:")["ok"] is False


# ---------------------------------------------------------------------------
# 2. Local Git Pre-Commit Guard & Hook Installer + Regex Explainer
# ---------------------------------------------------------------------------

def test_pre_commit_guard_and_hook_installer(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(parents=True)

    (repo / "clean.py").write_text("def greet(name):\n    return f'hi {name}'\n", encoding="utf-8")
    rep_clean = run_pre_commit_guard(workspace_dir=str(repo))
    assert rep_clean.passed is True and rep_clean.issues == []

    # Seed a real secret + private key + unsafe eval -> must fail guard!
    (repo / "leak.py").write_text('TOKEN = "AKIAIOSFODNN7EXAMPLE"\neval("1+1")\n', encoding="utf-8")
    (repo / "server.key").write_text("dummy-key", encoding="utf-8")
    rep_bad = run_pre_commit_guard(workspace_dir=str(repo))
    assert rep_bad.passed is False
    rules = {i.rule for i in rep_bad.issues}
    assert "private_key_file" in rules
    assert "dangerous_eval" in rules
    assert any(r.startswith("secret:") for r in rules)
    # Verify secret redacted in detail
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps([i.__dict__ for i in rep_bad.issues])

    # Hook installer confined to .git/hooks/pre-commit & protects existing hook
    h1 = install_git_pre_commit_hook(workspace_dir=str(repo), overwrite=False)
    assert h1["ok"] is True and os.path.isfile(h1["hook_path"])
    h2 = install_git_pre_commit_hook(workspace_dir=str(repo), overwrite=False)
    assert h2["ok"] is False and "already exists" in h2["error"].lower()


def test_regex_explainer_and_redos_detector():
    res = explain_regex_pattern(r"^(?P<user>[a-z0-9_]+)@([a-z]+)\.com$")
    assert res.valid is True and res.groups_count == 2 and res.redos_warning is False
    meanings = " ".join(t["meaning"] for t in res.tokens_explained)
    assert "Digit" in meanings or "Character class" in meanings
    assert "named capturing group 'user'" in meanings

    redos = explain_regex_pattern(r"^([a-z]+)+$")
    assert redos.valid is True and redos.redos_warning is True

    invalid = explain_regex_pattern(r"[unclosed")
    assert invalid.valid is False


# ---------------------------------------------------------------------------
# 3. Compliance Agent, Log Triage Agent & Multi-Agent Team Pipeline
# ---------------------------------------------------------------------------

def test_compliance_agent_and_log_triage_agent(tmp_path):
    findings = [
        {"id": "CSP-UNSAFE-INLINE", "title": "CSP unsafe-inline", "vuln_type": "csp_weakness", "severity": "MEDIUM"},
        {"id": "CVE-2024-6387", "title": "OpenSSH regreSSHion", "vuln_type": "cve", "severity": "HIGH"},
        {"id": "HOST-SSH-PERMITROOTLOGIN", "title": "SSH PermitRootLogin Enabled", "vuln_type": "host_hardening", "severity": "HIGH"},
    ]
    assert "A03:2021" in classify_finding_to_owasp(findings[0])
    assert "A06:2021" in classify_finding_to_owasp(findings[1])
    assert "A05:2021" in classify_finding_to_owasp(findings[2])

    comp = ComplianceAuditAgent(audit_logger=AuditLogger(str(tmp_path / "audit.jsonl"))).evaluate_findings(findings, target="demo.local")
    assert comp.owasp_pass_count < 10 and comp.compliance_score < 100 and len(comp.controls) == 10

    # Bounded local log triage (SSH bursts + Nginx suspicious path)
    auth_log = tmp_path / "auth.log"
    auth_lines = "\n".join(
        f"Dec 24 10:0{i}:00 host sshd[123]: Failed password for root from 203.0.113.5 port 2222 ssh2"
        for i in range(8)
    )
    auth_log.write_text(auth_lines + "\n", encoding="utf-8")
    triage_auth = triage_log_file(str(auth_log), audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")))
    assert triage_auth.log_type == "auth/ssh" and triage_auth.failed_ssh_total == 8
    assert any("203.0.113.5" in f["id"] for f in triage_auth.findings)

    access_log = tmp_path / "access.log"
    access_log.write_text(
        '198.51.100.2 - - [24/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 120 "-" "sqlmap/1.7"\n'
        '198.51.100.2 - - [24/Dec/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )
    triage_http = triage_log_file(str(access_log), audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")))
    assert triage_http.log_type == "http_access" and triage_http.suspicious_http_hits == 1
    assert len(triage_http.findings) >= 2


def test_multi_agent_team_audit_and_registry_phase5(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "requirements.txt").write_text("requests>=2.28.0\n", encoding="utf-8")
    (ws / "app.py").write_text("def ok():\n    return 42\n", encoding="utf-8")

    gov = PowerGovernor(
        profile_name="ultra_light",
        snapshot_fn=lambda: ResourceSnapshot(cpu_percent=8.0, ram_percent=20.0, ram_used_mb=300.0, ram_total_mb=4096.0, battery_percent=90.0, on_battery=False, backend="mock"),
        sleep_fn=lambda _: None,
    )
    res = run_local_team_audit(workspace_dir=str(ws), power_governor=gov, audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")))
    assert res["ok"] is True and res["power_profile"] == "ultra_light"
    assert len(res["stages"]) == 5
    assert [s["agent"] for s in res["stages"]] == ["dependency", "coding", "system", "compliance", "defense"]

    reg = AgentRegistry(workspace_root=str(ws), power_governor=gov)
    names = {a["name"] for a in reg.list_agents()}
    assert "compliance" in names and "log_triage" in names
    assert route_to_agent_name("run owasp cis compliance checklist") == "compliance"
    assert route_to_agent_name("triage auth.log ssh brute") == "log_triage"


# ---------------------------------------------------------------------------
# 4. Defensive Recon & Hygiene (Header Diff, Robots Audit, TLS Calendar)
# ---------------------------------------------------------------------------

def test_header_diff_robots_audit_and_tls_calendar(tmp_path):
    # Header baseline diff
    h_res = evaluate_headers_against_baseline("https://example.com", {"X-Content-Type-Options": "nosniff"})
    assert h_res.score < 40 and any(m["header"] == "strict-transport-security" for m in h_res.missing)
    assert "add_header Strict-Transport-Security" in h_res.nginx_snippet

    assert audit_security_header_diff("https://example.com", authorized=False).errors
    h_live = audit_security_header_diff(
        "https://example.com",
        authorized=True,
        http_get=lambda url, **k: type("R", (), {"headers": {"X-Content-Type-Options": "nosniff"}})(),
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
    )
    assert h_live.score > 0 and len(h_live.missing) >= 4

    # robots.txt sensitive path disclosure reviewer
    rob_parsed = parse_robots_txt(
        "https://example.com/robots.txt",
        "User-agent: *\nDisallow: /admin\nDisallow: /public/images\nDisallow: /backup/db.sql\nSitemap: https://example.com/sitemap.xml\n",
    )
    assert len(rob_parsed.disallow_entries) == 3
    assert len(rob_parsed.disclosed_sensitive_paths) == 2
    assert len(rob_parsed.findings) == 1

    assert audit_robots_txt("https://example.com", authorized=False).errors
    rob_live = audit_robots_txt(
        "https://example.com",
        authorized=True,
        http_get=lambda url, **k: type("R", (), {"status_code": 200, "text": "Disallow: /.git\n"})(),
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
    )
    assert len(rob_live.disclosed_sensitive_paths) == 1

    # Bounded TLS Expiry Calendar
    def fake_tls(host, **k):
        data = {
            "a.example.com": (True, "Let's Encrypt", "2027-01-01", 3),
            "b.example.com": (True, "DigiCert", "2027-06-01", 150),
            "c.example.com": (True, "ZeroSSL", "2027-01-15", 18),
        }
        ok, iss, exp, days = data[host]
        return type("TLS", (), {"valid_cert": ok, "issuer": iss, "not_after": exp, "days_until_expiry": days, "errors": []})()

    assert build_tls_expiry_calendar(["a.example.com"], authorized=False).errors
    cal = build_tls_expiry_calendar(
        ["b.example.com", "a.example.com", "c.example.com"],
        authorized=True,
        tls_auditor_fn=fake_tls,
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
    )
    assert [e.domain for e in cal.entries] == ["a.example.com", "c.example.com", "b.example.com"]
    assert cal.entries[0].urgency == "CRITICAL" and cal.entries[1].urgency == "WARNING" and cal.entries[2].urgency == "HEALTHY"
    assert len(cal.findings) == 1


# ---------------------------------------------------------------------------
# 5. Config Linter, JWT Inspector, Entropy Auditor, Local CVE & Termux Share
# ---------------------------------------------------------------------------

def test_config_linter_jwt_inspector_and_entropy_audit(tmp_path):
    # Nginx & .env config linter
    nginx_res = lint_config_text("nginx.conf", "server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.2;\n}\n")
    assert nginx_res.config_type == "nginx"
    n_ids = {f["id"] for f in nginx_res.findings}
    assert "CFG-NGINX-WEAK-TLS" in n_ids and "CFG-NGINX-SERVER-TOKENS" in n_ids

    env_file = tmp_path / ".env"
    env_file.write_text("DEBUG=true\nAPP_SECRET=changeme\n", encoding="utf-8")
    env_res = lint_config_file(str(env_file))
    assert env_res.config_type == "dotenv" and len(env_res.findings) == 2

    # Offline JWT Inspector (alg:none, missing exp, sensitive payload, clean JWT)
    def _b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode("utf-8")).decode("ascii").rstrip("=")

    bad_jwt = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': '1', 'password': 'secret'})}.sig"
    jres = inspect_jwt_offline(bad_jwt, now_ts=1_700_000_000.0)
    assert jres.valid_format is True
    j_ids = {f["id"] for f in jres.findings}
    assert {"JWT-ALG-NONE", "JWT-MISSING-EXP", "JWT-SENSITIVE-PAYLOAD"}.issubset(j_ids)

    good_jwt = f"{_b64({'alg': 'RS256', 'typ': 'JWT'})}.{_b64({'sub': 'u1', 'iss': 'auth.local', 'aud': 'api', 'exp': 1_700_000_600})}.sig"
    jgood = inspect_jwt_offline(good_jwt, now_ts=1_700_000_000.0)
    assert jgood.valid_format is True and jgood.findings == []

    # Zero-leak Entropy Auditor
    weak = audit_secret_entropy("password123")
    assert weak.grade in ("WEAK", "FAIR") and "password123" not in weak.redacted_preview
    strong = audit_secret_entropy("K9#mP2!vL8@qR4$xT7&zW1^cN6*bH3%")
    assert strong.grade in ("STRONG", "VERY_STRONG") and "K9#mP2" not in strong.redacted_preview

    env_ent = audit_file_secrets_entropy(str(env_file))
    assert env_ent["ok"] is True and env_ent["checked_secrets"] == 1


def test_local_cve_search_and_termux_share_bundle(tmp_path):
    db_copy = tmp_path / "cve_db.json"
    db_copy.write_text(json.dumps([{"cve_id": "CVE-2024-6387", "product": "openssh", "severity": "HIGH", "cvss": 8.1, "summary": "regreSSHion"}]), encoding="utf-8")

    s1 = search_local_cves("openssh", db_path=str(db_copy))
    assert s1["matched_count"] == 1

    added = add_local_cve_entry(
        cve_id="CVE-2026-12345",
        product="demohttpd",
        affected_range="<2.0",
        severity="HIGH",
        cvss=7.8,
        summary="Demo test vuln",
        remediation="Upgrade to 2.1",
        db_path=str(db_copy),
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
    )
    assert added["ok"] is True and added["updated_existing"] is False
    assert search_local_cves("CVE-2026-12345", db_path=str(db_copy))["matched_count"] == 1

    with pytest.raises(ValueError):
        add_local_cve_entry("INVALID-ID", "x", "*", "HIGH", 7.0, "s", "r", db_path=str(db_copy))

    # Termux shareable sanitized bundle
    share_dir = tmp_path / "share"
    res = build_shareable_report_bundle(
        findings=[{"id": "1", "title": "Test Finding", "severity": "HIGH", "api_key": "secret_key_value_1234567890"}],
        target="demo.local",
        output_dir=str(share_dir),
        fmt="md",
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
    )
    assert res["ok"] is True and os.path.isfile(res["report_file"]) and os.path.isfile(res["manifest_file"])
    report_text = open(res["report_file"], encoding="utf-8").read()
    assert "secret_key_value_1234567890" not in report_text


# ---------------------------------------------------------------------------
# 6. REPL v5 & CLI End-to-End Smoke Tests
# ---------------------------------------------------------------------------

def test_repl_and_cli_phase5_smoke(monkeypatch, tmp_path, capsys):
    out = []
    inputs = iter(["regex ^[0-9]+$", "cve-search openssh", "compliance", "exit"])
    repl = SayanoxREPL(
        policy=StrictPolicy(),
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
        input_fn=lambda _: next(inputs),
        output_fn=out.append,
    )
    repl.run_forever()
    joined = "\n".join(out)
    assert "ReDoS Risk: False" in joined and "CVE-2024-6387" in joined and "OWASP 2021" in joined

    import main

    monkeypatch.chdir(tmp_path)
    sample = tmp_path / "hello.py"
    sample.write_text("def ping():   \n    return 'pong'\n", encoding="utf-8")
    logf = tmp_path / "test.log"
    logf.write_text("Dec 24 10:00:00 host sshd[1]: Failed password for root from 198.51.100.7 port 22 ssh2\n" * 6, encoding="utf-8")

    assert main.main(["--code-complexity", "hello.py", "--skip-llm-check"]) == 0
    assert main.main(["--code-tests", "hello.py", "--skip-llm-check"]) == 0
    assert main.main(["--code-format", "hello.py", "--skip-llm-check"]) == 0
    assert main.main(["--compliance-audit", "--skip-llm-check"]) == 0
    assert main.main(["--triage-log", "test.log", "--skip-llm-check"]) == 0
    assert main.main(["--team-audit", "--phone-mode", "--skip-llm-check"]) == 0
    assert main.main(["--pre-commit-check", "--skip-llm-check"]) == 0
    assert main.main(["--explain-regex", r"^\d+$", "--skip-llm-check"]) == 0
    assert main.main(["--jwt-inspect", "not-a-jwt", "--skip-llm-check"]) == 1
    assert main.main(["--entropy-check", "Ab1!cd2@ef3#gh4$", "--skip-llm-check"]) == 0
    assert main.main(["--cve-search", "openssh", "--skip-llm-check"]) == 0
    assert main.main(["--share-report", "--output-dir", str(tmp_path / "out"), "--skip-llm-check"]) == 0
    assert main.main(["--robots-audit", "https://example.com", "--skip-llm-check"]) == 1  # unauthorized external blocked
    assert main.main(["--tls-calendar", "example.com", "--skip-llm-check"]) == 1  # unauthorized external blocked

    captured = capsys.readouterr().out
    assert "SAYANOX FRAMEWORK v6" in captured
