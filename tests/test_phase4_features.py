"""Comprehensive test suite for Sayanox Framework Phase 4 (v4):
Phone-First Power Governor, Multi-Agent Specialist Registry, Safety-First Coding Agent,
Local AI Utilities (Dry-Run, Offline BM25/TF-IDF KB, LLM Benchmark), Host Hardening Self-Audit,
SBOM Audit, Passive Takeover / HTTP Methods / Deep DNS Audits, Encrypted Backup/Restore,
Executive Delta Report, CI/CD Workflow Generator, Terminal Dashboard, REPL & CLI integration.
"""

from __future__ import annotations

import json
import os

import pytest
import yaml

from agents.analyst_agent import SecurityAnalystAgent
from agents.coding_agent import (
    CodingAgent,
    apply_workspace_code_patch,
    resolve_workspace_path,
    review_python_code,
)
from agents.defense_agent import DefenseHardeningAgent
from agents.dependency_agent import DependencyAuditAgent, audit_sbom_manifest, parse_package_json
from agents.osint_agent import OSINTAgent, classify_ip_metadata
from agents.registry import AgentRegistry, route_to_agent_name
from agents.system_agent import SystemHardeningAgent
from core.audit import AuditLogger
from core.backup import create_encrypted_backup, restore_encrypted_backup
from core.dry_run import analyze_command_dry_run
from core.knowledge_base import LocalKnowledgeBase
from core.llm_benchmark import run_local_llm_benchmark
from core.orchestrator import MultiAgentOrchestrator
from core.policy import StrictPolicy, load_policy
from core.power_manager import PowerGovernor, load_power_profile
from core.repl import SayanoxREPL
from core.session import SessionManager
from core.system_monitor import ResourceSnapshot
from recon.dns_deep_audit import audit_deep_dns_hygiene
from recon.http_methods_audit import analyze_csp_and_cookies_deep, audit_http_methods
from recon.takeover_checker import check_subdomain_takeover_risks, match_takeover_fingerprint
from reporting.ci_template import write_github_actions_workflow
from reporting.executive_delta import generate_executive_delta_report
from reporting.terminal_dashboard import render_terminal_dashboard
from vuln.host_hardening_audit import audit_local_host_hardening, parse_proc_net_tcp


# ---------------------------------------------------------------------------
# 1. Phone-First Power Governor
# ---------------------------------------------------------------------------

def test_power_governor_profiles_and_auto_downgrade(monkeypatch):
    ultra = load_power_profile("ultra_light")
    assert ultra.max_threads == 1
    assert ultra.prefer_builtin_fallbacks is True

    # Simulate Termux environment + moderate pressure -> auto-switches to ultra_light and can proceed
    monkeypatch.setenv("TERMUX_VERSION", "0.118")
    gov = PowerGovernor(
        profile_name="balanced",
        snapshot_fn=lambda: ResourceSnapshot(cpu_percent=48.0, ram_percent=65.0, ram_used_mb=1200.0, ram_total_mb=2048.0, battery_percent=16.0, on_battery=True, backend="mock"),
    )
    res = gov.assess(estimated_ram_mb=10.0)
    assert res.downgraded is True
    assert res.effective_profile.name == "ultra_light"
    assert res.can_proceed is True
    assert len(res.reasons) >= 1


def test_power_governor_pauses_when_severely_stressed():
    slept = []
    gov = PowerGovernor(
        profile_name="ultra_light",
        snapshot_fn=lambda: ResourceSnapshot(cpu_percent=96.0, ram_percent=95.0, ram_used_mb=3000.0, ram_total_mb=3200.0, battery_percent=5.0, on_battery=True, backend="mock"),
        sleep_fn=lambda s: slept.append(s),
    )
    res = gov.assess(estimated_ram_mb=32.0, cpu_heavy=True)
    assert res.can_proceed is False
    assert any("battery" in r.lower() or "ram" in r.lower() or "cpu" in r.lower() for r in res.reasons)
    waited = gov.cooperative_yield()
    assert waited > 0 and len(slept) == 1

    # Orchestrator honors PowerGovernor hard pause
    orch = MultiAgentOrchestrator(power_governor=gov)
    mres = orch.run("scan 127.0.0.1")
    assert mres.approved is False
    assert mres.approval_action == "resource_paused"


# ---------------------------------------------------------------------------
# 2. Safety-First Coding Agent (AST Lint, Path Guard, HITL Patch Writer)
# ---------------------------------------------------------------------------

def test_coding_agent_ast_review_and_security_lint():
    bad_code = """
import subprocess
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
api_secret = "super_secret_value_1234567890"

def risky(x):
    if x:
        for i in range(3):
            if i > 1:
                eval("1+1")
                subprocess.run("ls", shell=True)
    return AWS_KEY
"""
    res = review_python_code(bad_code, file_path="sample.py")
    assert res.valid_syntax is True
    rules = {i.rule for i in res.issues}
    assert "dangerous_builtin" in rules
    assert "subprocess_shell_true" in rules
    assert len(res.secrets_found) >= 1
    # Secrets MUST be redacted in review output
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(res.secrets_found)

    bad_syntax = review_python_code("def broken(:\n  pass\n", file_path="broken.py")
    assert bad_syntax.valid_syntax is False


def test_coding_agent_workspace_confinement_and_hitl_patch(tmp_path):
    audit = AuditLogger(log_path=str(tmp_path / "audit.jsonl"))
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("print('secret')\n", encoding="utf-8")

    # Path traversal & forbidden paths blocked
    ok1, _, msg1 = resolve_workspace_path("../outside.py", str(ws))
    assert not ok1 and "STRICT RULE" in msg1
    ok2, _, _ = resolve_workspace_path(".git/config", str(ws))
    assert not ok2
    ok3, _, _ = resolve_workspace_path(".sayanox_vault.enc", str(ws))
    assert not ok3
    ok4, _, _ = resolve_workspace_path(str(outside), str(ws))
    assert not ok4

    # Symlink escaping workspace root blocked
    sym = ws / "escape.py"
    try:
        os.symlink(str(outside), str(sym))
        ok_sym, _, msg_sym = resolve_workspace_path("escape.py", str(ws))
        assert not ok_sym and "escapes workspace root" in msg_sym.lower()
    except OSError:
        pass

    # Syntax error rejected before HITL
    bad_patch = apply_workspace_code_patch(
        "good.py",
        "def bad(:\n",
        workspace_root=str(ws),
        input_fn=lambda _: "y",
        audit_logger=audit,
    )
    assert bad_patch.approved is False and bad_patch.syntax_valid is False
    assert not (ws / "good.py").exists()

    # Non-interactive mode auto-rejects patch (strict HITL rule)
    ni_patch = apply_workspace_code_patch(
        "good.py",
        "def add(a, b):\n    return a + b\n",
        workspace_root=str(ws),
        non_interactive=True,
        audit_logger=audit,
    )
    assert ni_patch.approved is False and not (ws / "good.py").exists()

    # Interactive operator approval writes file cleanly & records audit
    ok_patch = apply_workspace_code_patch(
        "good.py",
        "def add(a, b):\n    return a + b\n",
        workspace_root=str(ws),
        input_fn=lambda _: "y",
        non_interactive=False,
        audit_logger=audit,
    )
    assert ok_patch.approved is True and ok_patch.syntax_valid is True
    assert (ws / "good.py").is_file()
    assert "+def add(a, b):" in ok_patch.diff_preview

    # CodingAgent explain/generate works offline and with mocked local LLM, plus reviews clean files
    agent_off = CodingAgent(workspace_root=str(ws), ask_fn=lambda *a, **k: "[ERROR] offline", audit_logger=audit)
    gen_off = agent_off.explain_or_generate("safe http header check helper")
    assert gen_off["source"] == "offline_heuristic" and gen_off.get("response")

    agent_llm = CodingAgent(workspace_root=str(ws), ask_fn=lambda *a, **k: "def check_hsts(headers): return 'Strict-Transport-Security' in headers", audit_logger=audit)
    gen_llm = agent_llm.explain_or_generate("safe http header check helper")
    assert gen_llm["source"] == "local_llm" and "def check_hsts" in gen_llm.get("response", "")
    review_res = agent_off.review_file("good.py")
    assert review_res["valid_syntax"] is True


# ---------------------------------------------------------------------------
# 3. Multi-Agent Registry & Specialist Agents
# ---------------------------------------------------------------------------

def test_agent_registry_routing_and_dispatch(tmp_path):
    gov = PowerGovernor(
        profile_name="ultra_light",
        snapshot_fn=lambda: ResourceSnapshot(cpu_percent=10.0, ram_percent=25.0, ram_used_mb=400.0, ram_total_mb=4096.0, battery_percent=85.0, on_battery=False, backend="mock"),
    )
    reg = AgentRegistry(workspace_root=str(tmp_path), power_governor=gov)
    agents = reg.list_agents()
    names = {a["name"] for a in agents}
    assert {"coding", "system", "analyst", "defense", "dependency", "osint", "recon", "exploit", "report"}.issubset(names)
    assert all(a["phone_safe"] is True for a in agents)

    assert route_to_agent_name("review python code bug") == "coding"
    assert route_to_agent_name("audit requirements.txt sbom dependency") == "dependency"
    assert route_to_agent_name("check termux sshd host hardening") == "system"
    assert route_to_agent_name("explain finding why is HSTS missing") == "analyst"
    assert route_to_agent_name("generate nginx hardening playbook") == "defense"

    (tmp_path / "requirements.txt").write_text("requests>=2.28.0\nflask==1.0\n", encoding="utf-8")
    disp = reg.dispatch("audit requirements.txt sbom", phone_mode=True)
    assert disp["ok"] is True and disp["agent"] == "dependency"
    assert len(disp["result"]["findings"]) >= 1


def test_system_hardening_and_local_host_audit(tmp_path):
    sshd = tmp_path / "sshd_config"
    sshd.write_text("PermitRootLogin yes\nPasswordAuthentication no\nPermitEmptyPasswords yes\n", encoding="utf-8")

    proc_tcp = tmp_path / "proc_tcp"
    # Synthetic /proc/net/tcp line: port 6379 (0x18EB) listening on 0.0.0.0 (00000000) state 0A
    proc_tcp.write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 00000000:18EB 00000000:0000 0A 00:00000000 00000000 1000 0 12345 1\n",
        encoding="utf-8",
    )
    listening = parse_proc_net_tcp(str(proc_tcp))
    assert len(listening) == 1 and listening[0]["port"] == 6379 and listening[0]["ip"] == "0.0.0.0"

    res = audit_local_host_hardening(workspace_dir=str(tmp_path), sshd_config_path=str(sshd), proc_tcp_path=str(proc_tcp))
    ids = {f["id"] for f in res.findings}
    assert "HOST-SSH-PERMITROOTLOGIN" in ids
    assert "HOST-SSH-PERMITEMPTYPASSWORDS" in ids
    assert "HOST-PORT-6379" in ids
    assert res.score < 80


def test_analyst_defense_dependency_and_osint_agents(tmp_path):
    sess_mgr = SessionManager(sessions_dir=str(tmp_path / "sessions"))
    created = sess_mgr.create_session(target="127.0.0.1", authorized=True, name="local-test")
    sess_id = created["session_id"]
    sess_mgr.add_findings(
        sess_id,
        [{"id": "HSTS-MISSING", "title": "Missing HSTS Header", "severity": "HIGH", "target": "127.0.0.1"}],
    )
    analyst = SecurityAnalystAgent(session_manager=sess_mgr, ask_fn=lambda *a, **k: "[ERROR] offline")
    ans = analyst.chat("What should I fix first?", session_id=sess_id)
    assert ans.get("answer") and "HSTS" in json.dumps(ans)

    defense = DefenseHardeningAgent(session_manager=sess_mgr)
    pb = defense.build_hardening_playbook(session_id=sess_id, platform="nginx")
    assert pb["platform"] == "nginx" and len(pb["configs"]) >= 1 and len(pb["roadmap"]) >= 1

    # Dependency SBOM audit (requirements.txt + package.json + path traversal guard)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.19.0\nflask>=1.0\ngit+https://example.com/pkg.git\n", encoding="utf-8")
    sbom = audit_sbom_manifest(str(req), workspace_root=str(tmp_path))
    assert sbom.ecosystem == "python" and len(sbom.dependencies) == 3
    assert len(sbom.findings) >= 2

    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"lodash": "4.17.15", "express": "^4.18.0"}}), encoding="utf-8")
    npm_deps = parse_package_json(pkg.read_text(), "package.json")
    assert len(npm_deps) == 2

    denied_sbom = DependencyAuditAgent(workspace_root=str(tmp_path)).audit("/etc/passwd")
    assert denied_sbom["errors"]

    # OSINT Agent IP classification & passive intel
    assert classify_ip_metadata("127.0.0.1")["ips"][0]["scope"] == "loopback"
    assert classify_ip_metadata("192.168.1.10")["ips"][0]["scope"] == "private_lan"
    assert classify_ip_metadata("8.8.8.8")["ips"][0]["scope"] == "public"
    osint = OSINTAgent()
    denied = osint.gather_passive_intel("example.com", authorized=False)
    assert denied["allowed"] is False and "STRICT RULE" in denied["error"]
    allowed = osint.gather_passive_intel(
        "127.0.0.1",
        authorized=True,
        include_archive=False,
        run_fn=lambda *a, **k: type("R", (), {"stdout": "localhost."})(),
    )
    assert allowed["allowed"] is True and "ip_intelligence" in allowed and "dns_and_archive" in allowed


# ---------------------------------------------------------------------------
# 4. Dry-Run Analyzer, Local BM25/TF-IDF KB & LLM Self-Benchmark
# ---------------------------------------------------------------------------

def test_dry_run_analyzer():
    safe_dr = analyze_command_dry_run("nmap -sV 127.0.0.1")
    assert safe_dr.safe_to_preview is True
    assert safe_dr.executable == "nmap" and "127.0.0.1" in safe_dr.dry_run_summary

    chained = analyze_command_dry_run("nmap 127.0.0.1 && cat /etc/passwd")
    assert chained.has_shell_chaining is True

    blocked = analyze_command_dry_run("rm -rf /tmp/data")
    assert blocked.safe_to_preview is False
    assert any("BLOCKED" in w for w in blocked.warnings)

    risky = analyze_command_dry_run("sqlmap -u http://127.0.0.1 --os-shell")
    assert risky.safe_to_preview is False or len(risky.network_risky_flags) >= 1


def test_local_knowledge_base_and_llm_benchmark(tmp_path):
    (tmp_path / "custom.md").write_text("Always configure X-Content-Type-Options nosniff to prevent MIME sniffing.", encoding="utf-8")
    kb = LocalKnowledgeBase(kb_dir=str(tmp_path), max_docs=10)
    loaded = kb.load(include_builtins=True)
    assert loaded >= 7
    hits = kb.search("MIME sniffing nosniff", top_k=3)
    assert len(hits) >= 1 and "custom.md" in hits[0].source_path
    snippet = kb.build_context_snippet("HSTS downgrade", top_k=1)
    assert "Strict-Transport-Security" in snippet

    # Offline benchmark when ask_fn reports error
    off = run_local_llm_benchmark(ask_fn=lambda *a, **k: "[Error] offline", ask_json_fn=lambda *a, **k: {"ok": True})
    assert off.online is False and off.recommended_profile == "ultra_light"

    # Online mocked benchmark
    on = run_local_llm_benchmark(
        ask_fn=lambda prompt, **k: "recon" if "route" in prompt.lower() or "subdomain" in prompt.lower() else "subfinder -d example.com",
        ask_json_fn=lambda *a, **k: {"agent": "recon", "safe": True},
    )
    assert on.online is True and on.json_format_ok is True


# ---------------------------------------------------------------------------
# 5. Defensive Recon & Hygiene Audits (Takeover, HTTP Methods/CSP, Deep DNS)
# ---------------------------------------------------------------------------

def test_takeover_checker():
    fp = match_takeover_fingerprint("myorg.github.io", "There isn't a GitHub Pages site here.")
    assert fp is not None and fp["service"] == "GitHub Pages" and fp["risk_level"] == "HIGH"

    denied = check_subdomain_takeover_risks(["sub.example.com"], authorized=False)
    assert denied.errors and not denied.risks_found

    res = check_subdomain_takeover_risks(
        ["docs.example.com"],
        authorized=True,
        cname_resolver=lambda h: "old-docs.github.io",
        http_get=lambda url, **k: type("Resp", (), {"text": "There isn't a GitHub Pages site here."})(),
    )
    assert res.checked_hosts == 1 and len(res.risks_found) == 1
    assert res.risks_found[0]["severity"] == "HIGH"


def test_http_methods_and_deep_csp_cookie_audit():
    csp_findings = analyze_csp_and_cookies_deep(
        "https://example.com",
        headers={"Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'"},
        set_cookies=["sid=abc; SameSite=None"],
    )
    ids = {f["id"] for f in csp_findings}
    assert {"CSP-UNSAFE-INLINE", "CSP-UNSAFE-EVAL", "CSP-WILDCARD", "COOKIE-SAMESITE-NONE-INSECURE"}.issubset(ids)

    denied = audit_http_methods("https://example.com", authorized=False)
    assert denied.errors

    res = audit_http_methods(
        "https://example.com",
        authorized=True,
        http_options=lambda url, **k: type("Resp", (), {"headers": {"Allow": "GET, POST, PUT, TRACE"}})(),
    )
    assert "TRACE" in res.risky_methods_found and "PUT" in res.risky_methods_found
    assert any(f["id"] == "HTTP-TRACE-ENABLED" for f in res.findings)


def test_deep_dns_audit():
    denied = audit_deep_dns_hygiene("example.com", authorized=False)
    assert denied.errors

    def fake_txt(name: str):
        if name == "google._domainkey.example.com":
            return ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"]
        if name == "_mta-sts.example.com":
            return ["v=STSv1; id=20261224"]
        if name == "_smtp._tls.example.com":
            return ["v=TLSRPTv1; rua=mailto:tls@example.com"]
        return []

    res = audit_deep_dns_hygiene("example.com", authorized=True, txt_query_fn=fake_txt)
    assert "google" in res.dkim_selectors_found
    assert res.mta_sts_record and res.tls_rpt_record
    assert not res.findings  # Fully hardened email transport


# ---------------------------------------------------------------------------
# 6. Encrypted Backup, Delta Report, CI Template & Terminal Dashboard
# ---------------------------------------------------------------------------

def test_encrypted_backup_and_restore_roundtrip(tmp_path):
    src_ws = tmp_path / "src"
    dst_ws = tmp_path / "dst"
    src_ws.mkdir()
    dst_ws.mkdir()
    (src_ws / ".sayanox_memory.json").write_text(json.dumps({"lessons": ["test"]}), encoding="utf-8")
    sdir = src_ws / ".sayanox_sessions"
    sdir.mkdir()
    (sdir / "s1.json").write_text(json.dumps({"id": "s1", "target": "127.0.0.1"}), encoding="utf-8")

    bak_file = str(tmp_path / "state.sayanox.bak")
    created = create_encrypted_backup(bak_file, passphrase="strong-pass-123", workspace_dir=str(src_ws))
    assert len(created["files_backed_up"]) == 2

    # Wrong passphrase fails cleanly
    with pytest.raises(ValueError):
        restore_encrypted_backup(bak_file, passphrase="wrong-pass", workspace_dir=str(dst_ws))

    # Right passphrase restores cleanly
    restored = restore_encrypted_backup(bak_file, passphrase="strong-pass-123", workspace_dir=str(dst_ws))
    assert len(restored["restored_files"]) == 2
    assert (dst_ws / ".sayanox_memory.json").is_file()
    assert (dst_ws / ".sayanox_sessions" / "s1.json").is_file()


def test_executive_delta_ci_template_and_dashboard(tmp_path):
    baseline = [
        {"id": "1", "title": "Missing HSTS", "severity": "HIGH", "target": "app.local"},
        {"id": "2", "title": "Weak CSP", "severity": "MEDIUM", "target": "app.local"},
    ]
    current = [
        {"id": "2", "title": "Weak CSP", "severity": "MEDIUM", "target": "app.local"},
    ]
    delta = generate_executive_delta_report(baseline, current, target="app.local")
    assert delta["remediated_count"] == 1
    assert delta["score_delta"] > 0 and delta["trend"] == "IMPROVED"
    assert "Resolved Issues" in delta["markdown"]

    wf_path = tmp_path / "sayanox-security.yml"
    written = write_github_actions_workflow(str(wf_path), fail_on_severity="HIGH")
    assert os.path.isfile(written)
    parsed = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert "jobs" in parsed and "sayanox-audit" in parsed["jobs"]

    dash = render_terminal_dashboard(
        target="app.local",
        findings=current,
        session_manager=SessionManager(sessions_dir=str(tmp_path / "s")),
        audit_log_path=str(tmp_path / "audit.jsonl"),
        width=64,
    )
    assert "SAYANOX v4" in dash and "Security Posture" in dash and "POWER & PHONE HEALTH" in dash


# ---------------------------------------------------------------------------
# 7. Policy v4, REPL v4 & CLI End-to-End Smoke Tests
# ---------------------------------------------------------------------------

def test_policy_v4_and_repl_extensions(tmp_path):
    pol = load_policy()
    assert pol.policy_version == "4.0"
    assert pol.require_hitl is True
    assert "coding" in pol.allowed_tools and "osint" in pol.allowed_tools

    out = []
    inputs = iter(["agents", "phone on", "power", "kb HSTS", "dashboard", "exit"])
    repl = SayanoxREPL(
        policy=StrictPolicy(),
        audit_logger=AuditLogger(log_path=str(tmp_path / "audit.jsonl")),
        input_fn=lambda _: next(inputs),
        output_fn=out.append,
    )
    repl.run_forever()
    joined = "\n".join(out)
    assert "[PHONE MODE] Enabled" in joined
    assert "coding" in joined and "HSTS Hardening Guide" in joined and "SAYANOX v4" in joined


def test_cli_phase4_smoke(monkeypatch, tmp_path, capsys):
    import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "requirements.txt").write_text("requests>=2.28.0\n", encoding="utf-8")

    assert main.main(["--phone-mode", "--power-status"]) == 0
    assert main.main(["--agents", "--skip-llm-check"]) == 0
    assert main.main(["--self-audit", "--skip-llm-check"]) == 0
    assert main.main(["--sbom", "requirements.txt", "--skip-llm-check"]) == 0
    assert main.main(["--dry-run", "nmap -sV 127.0.0.1", "--skip-llm-check"]) == 0
    assert main.main(["--kb-search", "Termux low power", "--skip-llm-check"]) == 0
    assert main.main(["--dashboard", "--skip-llm-check"]) == 0
    assert main.main(["--init-ci", "--skip-llm-check"]) == 0
    assert (tmp_path / ".github" / "workflows" / "sayanox-security.yml").is_file()
    assert main.main(["--dns-deep", "example.com", "--skip-llm-check"]) == 1  # unauthorized external blocked

    # Backup + Restore via CLI
    assert main.main(["--backup", "test.sayanox.bak", "--passphrase", "pw1234", "--skip-llm-check"]) == 0
    assert main.main(["--restore", "test.sayanox.bak", "--passphrase", "pw1234", "--skip-llm-check"]) == 0
    captured = capsys.readouterr().out
    assert "SAYANOX FRAMEWORK v6" in captured
