"""
Comprehensive Test Suite for Sayanox Framework Phase 6 (v6)
Verifies all 16 new phone-friendly, strict-safety features & 4 new specialist agents:
  - 4 new agents: threat_model, docs, poc, network (15 built-in agents + modular plugins)
  - Coding Agent upgrades: multi-file project audit (`--code-audit-dir`), safe AST fix
    suggester (`--code-fix`), and workspace code snapshot & HITL rollback (`--code-snapshots`, `--code-rollback`)
  - Config syntax & secret validator (`--validate-file`)
  - Authorized Redirect Chain & HTTPS Hygiene Auditor (`--redirect-chain`)
  - Offline Email Header & Phishing Hygiene Analyzer (`--analyze-email`)
  - Streaming File Hash Verifier (`--hash-file`) & Safe Defang/Refang (`--defang`, `--refang`)
  - Bounded Universal Local Search (`--search-all`)
  - 5-Second Phone Quick Check (`--quick-check`)
  - RFC-4180 Redacted CSV Findings Exporter (`--export-csv`)
  - HITL-Gated Termux Quick Alias Helper (`--install-alias`)
  - Strict safety invariants, HITL auto-reject in non-interactive mode, scope guards, REPL & CLI smoke.
"""

from __future__ import annotations

import csv
import json
import os
from types import SimpleNamespace

from agents.coding_agent import (
    apply_workspace_code_patch,
    audit_directory_code,
    suggest_security_fixes,
)
from agents.docs_agent import DocsGeneratorAgent
from agents.network_agent import NetworkFirewallAdvisorAgent
from agents.poc_agent import SafePoCExplainerAgent
from agents.registry import AgentRegistry, route_to_agent_name
from agents.threat_model_agent import ThreatModelAgent
from core.audit import AuditLogger
from core.code_snapshots import create_code_snapshot, list_code_snapshots, rollback_code_snapshot
from core.config_validator import validate_config_file
from core.orchestrator import MultiAgentOrchestrator
from core.policy import StrictPolicy
from core.quick_check import run_phone_quick_check
from core.repl import SayanoxREPL
from core.session import SessionManager
from core.termux_alias import build_sayanox_alias_line, install_termux_alias
from core.universal_search import search_everywhere_locally
from recon.email_header_audit import audit_email_headers_file, audit_email_headers_text
from recon.redirect_chain import trace_redirect_chain
from reporting.csv_export import export_findings_to_csv
from vuln.forensic_utils import compute_file_hash, defang_indicator, refang_indicator


def test_threat_model_agent_offline_stride_and_confinement(tmp_path):
    (tmp_path / "app.py").write_text(
        "import subprocess, requests\nTOKEN = 'abc'\ndef run(x): return subprocess.run(x, shell=True)\n",
        encoding="utf-8",
    )
    agent = ThreatModelAgent(workspace_root=str(tmp_path))
    rep = agent.analyze_workspace(".")
    assert rep.files_analyzed >= 1
    cats = {t.category for t in rep.threats}
    assert "Elevation of Privilege" in cats or "Spoofing" in cats
    assert "STRIDE Threat Model" in rep.markdown

    # Escape attempt strictly blocked
    bad = agent.analyze_workspace("../outside")
    assert bad.errors and "STRICT RULE" in bad.errors[0]


def test_docs_agent_offline_and_hitl_write(tmp_path):
    (tmp_path / "mod.py").write_text('"""Sample utility module."""\n\ndef hello():\n    return 1\n', encoding="utf-8")
    audit = AuditLogger(str(tmp_path / "audit.jsonl"))
    agent = DocsGeneratorAgent(workspace_root=str(tmp_path), audit_logger=audit)
    gen = agent.generate_docs_markdown("demo-proj")
    assert gen["ok"] is True
    assert gen["files_documented"] == 1
    assert "mod.py" in gen["markdown"]
    assert "hello" in gen["markdown"]

    # Non-interactive write strictly rejected
    denied = agent.write_docs_with_hitl("DOCS_GEN.md", input_fn=lambda _: "y", non_interactive=True)
    assert denied["patch"]["approved"] is False
    assert not (tmp_path / "DOCS_GEN.md").exists()

    # Interactive HITL write succeeds inside workspace
    approved = agent.write_docs_with_hitl("DOCS_GEN.md", input_fn=lambda _: "y", non_interactive=False)
    assert approved["patch"]["approved"] is True
    assert (tmp_path / "DOCS_GEN.md").is_file()


def test_safe_poc_explainer_and_network_firewall_advisor(tmp_path):
    audit = AuditLogger(str(tmp_path / "audit.jsonl"))
    poc = SafePoCExplainerAgent(audit_logger=audit)
    ex = poc.explain("sqli")
    assert ex["ok"] is True
    assert ex["topic"] == "sqli"
    assert "parameterized queries" in " ".join(ex["remediation_steps"]).lower()
    assert "non-destructive" in ex["strict_safety_note"].lower()

    ex_custom = poc.explain("custom missing header", finding={"title": "Missing HSTS", "vuln_type": "hsts", "severity": "MEDIUM", "remediation": "Enable HSTS"})
    assert ex_custom["ok"] is True

    net = NetworkFirewallAdvisorAgent(audit_logger=audit)
    adv = net.recommend_rules("ssh_host")
    assert adv["ok"] is True
    assert adv["ufw_recommendations"] and adv["iptables_recommendations"]
    assert "advisory" in adv["strict_safety_note"].lower()

    termux_adv = net.recommend_rules("termux_dev")
    assert termux_adv["ok"] is True and "127.0.0.1" in " ".join(termux_adv["hardening_notes"])

    bad_adv = net.recommend_rules("invalid_profile_xyz")
    assert bad_adv["ok"] is False


def test_agent_registry_phase6_15_agents_and_routing(tmp_path):
    reg = AgentRegistry(workspace_root=str(tmp_path))
    names = {a["name"] for a in reg.list_agents()}
    for req in ("threat_model", "docs", "poc", "network", "coding", "compliance", "log_triage"):
        assert req in names
    assert len(names) >= 15

    assert route_to_agent_name("generate stride threat model") == "threat_model"
    assert route_to_agent_name("generate readme docs") == "docs"
    assert route_to_agent_name("explain safe poc for xss") == "poc"
    assert route_to_agent_name("recommend ufw firewall rules") == "network"

    r_tm = reg.dispatch("stride threat model", agent_name="threat_model")
    assert r_tm["ok"] is True
    r_poc = reg.dispatch("explain sqli", agent_name="poc")
    assert r_poc["ok"] is True
    r_net = reg.dispatch("ssh firewall rules", agent_name="network")
    assert r_net["ok"] is True
    r_doc = reg.dispatch("readme docs", agent_name="docs")
    assert r_doc["ok"] is True


def test_coding_agent_multi_file_audit_fix_suggester_and_snapshots_rollback(tmp_path):
    audit = AuditLogger(str(tmp_path / "audit.jsonl"))
    code_file = tmp_path / "sample.py"
    code_file.write_text(
        "import subprocess\ndef run(cmd):\n    try:\n        return eval(cmd)\n    except:\n        return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    snap_dir = str(tmp_path / ".sayanox_code_backups")

    # Multi-file audit
    da = audit_directory_code(".", workspace_root=str(tmp_path))
    assert da["ok"] is True
    assert da["files_audited"] == 1
    assert da["files_with_issues"] == 1
    assert da["high_issues_total"] >= 1

    # Safe AST fix suggester
    src = code_file.read_text(encoding="utf-8")
    fix = suggest_security_fixes(src, file_path="sample.py")
    assert fix["ok"] is True
    assert fix["fixes_suggested"] >= 3
    assert fix["syntax_valid_after"] is True
    assert "ast.literal_eval(" in fix["proposed_code"]
    assert "shell=False" in fix["proposed_code"]
    assert "except Exception:" in fix["proposed_code"]

    # Snapshot created automatically on HITL patch + HITL rollback!
    patch = apply_workspace_code_patch(
        rel_path="sample.py",
        new_content=fix["proposed_code"],
        workspace_root=str(tmp_path),
        input_fn=lambda _: "y",
        non_interactive=False,
        audit_logger=audit,
    )
    assert patch.approved is True
    assert "ast.literal_eval(" in code_file.read_text(encoding="utf-8")

    snaps = list_code_snapshots(workspace_root=str(tmp_path), snapshot_dir=snap_dir, rel_path="sample.py")
    assert len(snaps) >= 1

    # Non-interactive rollback strictly rejected
    rb_denied = rollback_code_snapshot("sample.py", workspace_root=str(tmp_path), snapshot_dir=snap_dir, non_interactive=True, audit_logger=audit)
    assert rb_denied["ok"] is False

    # Interactive HITL rollback restores original file cleanly
    rb_ok = rollback_code_snapshot("sample.py", workspace_root=str(tmp_path), snapshot_dir=snap_dir, input_fn=lambda _: "y", non_interactive=False, audit_logger=audit)
    assert rb_ok["ok"] is True
    assert "eval(cmd)" in code_file.read_text(encoding="utf-8")


def test_config_validator_json_yaml_toml_dotenv_and_secret_detection(tmp_path):
    good_json = tmp_path / "cfg.json"
    good_json.write_text('{"name": "sayanox", "version": 6}\n', encoding="utf-8")
    rj = validate_config_file(str(good_json))
    assert rj.valid_syntax is True and rj.format == "json" and "name" in rj.top_level_keys

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken json", encoding="utf-8")
    assert validate_config_file(str(bad_json)).valid_syntax is False

    dup_yaml = tmp_path / "dup.yaml"
    dup_yaml.write_text("a: 1\na: 2\napi_secret: 'super_secret_value_12345'\n", encoding="utf-8")
    ry = validate_config_file(str(dup_yaml))
    assert ry.valid_syntax is True
    assert any("Duplicate YAML key" in w for w in ry.warnings)
    assert len(ry.secrets_found) >= 1
    assert "super_secret_value_12345" not in json.dumps(ry.secrets_found)

    env_file = tmp_path / ".env"
    env_file.write_text("GOOD_KEY=1\nBADLINE\nGOOD_KEY=2\n", encoding="utf-8")
    re_env = validate_config_file(str(env_file))
    assert re_env.valid_syntax is True and len(re_env.warnings) >= 2

    toml_file = tmp_path / "app.toml"
    toml_file.write_text("[server]\nport = 8080\n", encoding="utf-8")
    rt = validate_config_file(str(toml_file))
    assert rt.valid_syntax is True and rt.format == "toml" and "server" in rt.top_level_keys


def test_redirect_chain_authorized_scope_and_https_hygiene(tmp_path):
    audit = AuditLogger(str(tmp_path / "audit.jsonl"))
    # Unauthorized external target strictly blocked
    denied = trace_redirect_chain("http://example.com/login", authorized=False, audit_logger=audit)
    assert denied.errors and "STRICT RULE" in denied.errors[0]

    # Authorized localhost HTTP -> HTTPS downgrade detection without network calls
    def fake_downgrade(url, **kwargs):
        if url.startswith("https://"):
            return SimpleNamespace(status_code=302, headers={"Location": "http://127.0.0.1/plain"})
        return SimpleNamespace(status_code=200, headers={})

    res_down = trace_redirect_chain("https://127.0.0.1/start", authorized=True, http_get=fake_downgrade, audit_logger=audit)
    assert res_down.https_downgrade is True
    assert any(f["id"] == "REDIRECT-HTTPS-DOWNGRADE" for f in res_down.findings)

    # Authorized external redirect recorded WITHOUT fetching external domain
    def fake_ext(url, **kwargs):
        return SimpleNamespace(status_code=301, headers={"Location": "https://other.invalid/page"})

    res_ext = trace_redirect_chain("https://127.0.0.1/go", authorized=True, http_get=fake_ext, audit_logger=audit)
    assert res_ext.external_redirect is True
    assert len(res_ext.hops) == 2 and res_ext.hops[1].status_code == 0


def test_email_header_offline_phishing_hygiene_audit(tmp_path):
    eml = tmp_path / "phish.eml"
    eml.write_text(
        "From: Billing Support <billing@good-example.com>\n"
        "Reply-To: attacker@evil-mismatch.net\n"
        "Return-Path: <bounce@other-domain.org>\n"
        "Subject: Urgent Invoice\n"
        "Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\n"
        "Received: from mail1.example.com\n"
        "Received: from relay2.example.com\n\n"
        "Please review.\n",
        encoding="utf-8",
    )
    res = audit_email_headers_file(str(eml))
    assert res.valid is True
    assert res.spf_result == "fail" and res.dkim_result == "fail" and res.dmarc_result == "fail"
    assert res.received_hops == 2
    flag_ids = {f["id"] for f in res.risk_flags}
    assert "EMAIL-SPF-FAIL" in flag_ids
    assert "EMAIL-DKIM-FAIL" in flag_ids
    assert "EMAIL-REPLYTO-MISMATCH" in flag_ids
    assert "EMAIL-RETURNPATH-MISMATCH" in flag_ids


def test_forensic_file_hash_and_defang_refang(tmp_path):
    f = tmp_path / "artifact.bin"
    f.write_bytes(b"sayanox-forensic-payload")
    h1 = compute_file_hash(str(f), algo="sha256")
    assert h1["ok"] is True and len(h1["digest"]) == 64

    h_match = compute_file_hash(str(f), algo="sha256", expected_hash=h1["digest"])
    assert h_match["matches"] is True
    h_mismatch = compute_file_hash(str(f), algo="sha512", expected_hash="0" * 128)
    assert h_mismatch["ok"] is True and h_mismatch["matches"] is False

    assert defang_indicator("https://login.example.com/auth") == "hxxps://login[.]example[.]com/auth"
    assert refang_indicator("hxxps://login[.]example[.]com/auth") == "https://login.example.com/auth"
    assert defang_indicator("192.168.1.5") == "192[.]168[.]1[.]5"
    assert refang_indicator("192[.]168[.]1[.]5") == "192.168.1.5"


def test_universal_local_search_and_phone_quick_check(tmp_path):
    sess_mgr = SessionManager(sessions_dir=str(tmp_path / "sessions"))
    sess = sess_mgr.create_session("demo.local", authorized=True)
    sess_mgr.add_note(sess["session_id"], "Reviewed Strict-Transport-Security HSTS header")

    audit_path = str(tmp_path / "audit.jsonl")
    audit = AuditLogger(audit_path)
    audit.record("test_event", "Universal Search Test", target="demo.local", command="check hsts", safety_status="SAFE", approved=True)

    sr = search_everywhere_locally("HSTS", session_manager=sess_mgr, audit_log_path=audit_path)
    assert sr["ok"] is True
    assert sr["total_matches"] >= 1
    assert len(sr["sessions"]) >= 1
    assert len(sr["knowledge_base"]) >= 1

    qc = run_phone_quick_check(workspace_root=os.getcwd(), audit_log_path=audit_path)
    assert qc["ok"] is True
    assert qc["elapsed_ms"] < 5000
    assert len(qc["checks"]) == 4


def test_csv_export_redacted_and_formula_injection_guard(tmp_path):
    out_csv = tmp_path / "findings.csv"
    audit = AuditLogger(str(tmp_path / "audit.jsonl"))
    findings = [
        {
            "id": "F-1",
            "title": "=CMD|' /C calc'!A0",
            "vuln_type": "sqli",
            "severity": "HIGH",
            "cvss_score": 8.1,
            "target": "127.0.0.1",
            "description": "Found token ghp_123456789012345678901234567890123456",
            "evidence": "+SUM(A1:A2)",
            "remediation": "Use prepared statements",
        }
    ]
    res = export_findings_to_csv(findings, str(out_csv), audit_logger=audit)
    assert res["ok"] is True and res["rows_written"] == 1

    raw = out_csv.read_text(encoding="utf-8")
    assert "ghp_123456789012345678901234567890123456" not in raw
    with open(out_csv, "r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["title"].startswith("'=")  # formula injection neutralized!
    assert rows[0]["evidence"].startswith("'+")


def test_termux_alias_helper_hitl_and_home_confinement(tmp_path):
    line = build_sayanox_alias_line("sayanox", workspace_root=str(tmp_path))
    assert line.startswith("alias sayanox=")

    # Outside $HOME strictly rejected
    outside = install_termux_alias("sayanox", rc_path="/etc/evil_rc", workspace_root=str(tmp_path), dry_run=True)
    assert outside["ok"] is False and "STRICT RULE" in outside["error"]


def test_repl_and_cli_phase6_smoke(monkeypatch, tmp_path, capsys):
    out = []
    inputs = iter(["quick-check", "threat-model core", "poc-explain xss", "network-advice ssh_host", "defang example.com", "refang example[.]com", "search-all HSTS", "exit"])
    repl = SayanoxREPL(
        policy=StrictPolicy(),
        audit_logger=AuditLogger(str(tmp_path / "audit.jsonl")),
        input_fn=lambda _: next(inputs),
        output_fn=out.append,
    )
    repl.run_forever()
    joined = "\n".join(out)
    assert "[QUICK CHECK]" in joined
    assert "STRIDE Threat Model" in joined
    assert "Cross-Site Scripting" in joined
    assert "ufw" in joined.lower()
    assert "example[.]com" in joined and "[REFANGED] example.com" in joined

    import main
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ok.json").write_text('{"ok": true}\n', encoding="utf-8")
    (tmp_path / "h.txt").write_text("hello world\n", encoding="utf-8")
    (tmp_path / "mail.eml").write_text("From: a@example.com\nSubject: Hi\nMessage-ID: <1@ex>\n\nbody\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("x = eval('1+1')\n", encoding="utf-8")

    assert main.main(["--quick-check", "--skip-llm-check"]) == 0
    assert main.main(["--threat-model", ".", "--skip-llm-check"]) == 0
    assert main.main(["--docs-gen", "--skip-llm-check"]) == 0
    assert main.main(["--poc-explain", "hsts", "--skip-llm-check"]) == 0
    assert main.main(["--network-advice", "web_server", "--skip-llm-check"]) == 0
    assert main.main(["--validate-file", "ok.json", "--skip-llm-check"]) == 0
    assert main.main(["--analyze-email", "mail.eml", "--skip-llm-check"]) == 0
    assert main.main(["--hash-file", "h.txt", "--skip-llm-check"]) == 0
    assert main.main(["--defang", "https://example.com", "--skip-llm-check"]) == 0
    assert main.main(["--refang", "hxxps://example[.]com", "--skip-llm-check"]) == 0
    assert main.main(["--search-all", "HSTS", "--skip-llm-check"]) == 0
    assert main.main(["--export-csv", "out.csv", "--skip-llm-check"]) == 0
    assert (tmp_path / "out.csv").is_file()
    assert main.main(["--install-alias", "--alias-dry-run", "--skip-llm-check"]) == 0
    assert main.main(["--code-audit-dir", ".", "--skip-llm-check"]) == 0
    assert main.main(["--code-fix", "bad.py", "--skip-llm-check"]) == 0
    assert main.main(["--code-snapshots", "--skip-llm-check"]) == 0
    assert main.main(["--redirect-chain", "https://example.com", "--skip-llm-check"]) == 1  # unauthorized external blocked
    assert main.main(["--code-rollback", "bad.py", "--non-interactive", "--skip-llm-check"]) == 1  # non-interactive rejected

    captured = capsys.readouterr().out
    assert "SAYANOX FRAMEWORK v6" in captured
