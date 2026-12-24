# Sayanox Framework

**Autonomous Multi-Agent Cybersecurity Platform powered by Local LLMs & llama.cpp API.**

Sayanox is a lightweight, safety-first multi-agent system designed to run fully offline against a local OpenAI-compatible LLM (`llama.cpp`, Ollama, LM Studio, etc.) across **Termux**, **Kali NetHunter**, and **standard Linux**.

## Strict Safety & Security Rules (Non-Negotiable)

Every feature in Sayanox strictly enforces these rules in code, YAML policy, prompts, and CLI execution:

1. **Hardcoded Blocklist (`core/safety.py`)** — Non-bypassable rejection of destructive commands (`rm -rf`, `mkfs`, `dd`, `shutdown`, `reboot`, `format`, fork bombs, pipe-to-shell), destructive SQL / `sqlmap --drop-*`/`--os-shell`, reverse shells, DoS floods, and brute-force/credential stuffing tools (`hydra`, `medusa`, `--brute`, wordlist stuffing).
2. **Strict Policy-as-Code (`core/policy.py`, `config/policy.yaml`)** — Enforces `passive_only` mode, per-agent tool allowlists, hard thread/path/rate limits, and organizational target allowlists. Hard invariants (blocklist & HITL) can never be disabled via policy YAML.
3. **Authorized Target Scope Guard (`core/safety.py`)** — Strict target validation blocks shell injection and unspecified addresses (`0.0.0.0`); active testing against external targets requires explicit `--authorized` confirmation and respects strict `--scope` allowlists.
4. **Human-in-the-Loop Approval (`y/n/review`) (`core/safety.py`, `core/planner.py`)** — Every active command and multi-step mission plan requires operator approval (`y` / `n` / `review`). Non-interactive mode **always auto-rejects** active execution.
5. **Safe Non-Destructive Validation & No Credential Stuffing** — PoC probes (`SQLi`, `XSS`, `RCE`), WAF simulation, CORS/Open Redirect checks, TLS/HTTP/DNS/WHOIS hygiene audits, and exposure checks are strictly non-destructive. Default credential exposure audits are strictly bounded to at most 2 factory-default pairs with lockout protection, HITL approval, and **zero** credential stuffing or brute-forcing.
6. **Rate Limiting & Tamper-Evident Audit Trail (`core/throttle.py`, `core/audit.py`, `core/audit_integrity.py`, `core/vault.py`)** — Active scans enforce rate limits; every decision is recorded in SHA-256 hash-chained `logs/audit.jsonl` with tamper verification (`--verify-audit`); secrets are stored in encrypted `.sayanox_vault.enc` and redacted from all reports, evidence, and alerts.

## Implemented Features (73 Features — Phase 1 + Phase 2 v2 + Phase 3 v3 + Phase 4 v4 in `FEATURES.md`)

- **Phase 1 Core (34 Features):** Multi-Agent Orchestrator, Local LLM Integration, Small Model Optimization (`Qwen2.5-1.5B`), Context-Aware Memory, Dynamic YAML Prompts, Self-Healing Recovery, Hardcoded Blocklist, Scope Guard, HITL (`y/n/review`), Rate Limiting, Encrypted Credential Vault, Audit Logging, Dynamic Tool Manager & Fallbacks, OSINT Recon (`Shodan`/`Censys`/`VT`, Subdomains, Ports, Tech Stack, DNS History/Wayback), Safe PoC Generator, Automated CVE Mapper, WAF Canary Simulation, Bounded Default-Cred Audit, Context-Aware Dir Discovery, CVSS Risk Scorer, Redacted Evidence Capturer, Executive Summary, Markdown & JSON Reports, Startup Health Check, Battery/Resource Monitor, `nohup` Background Tasks, Modular Plugins, Cross-Platform Compatibility.
- **Phase 2 Next-Gen v2 (12 Features):** Interactive Mission Console (`--interactive`), Target Session Manager (`--sessions`), TLS/SSL Hygiene Auditor (`--tls-audit`), HTTP Header & Cookie Auditor (`--http-audit`), Safe CORS & Open Redirect Canary Checker (`--cors-audit`, `--open-redirect`), Passive SPF/DMARC Email Security Auditor (`--dns-security`), Full-Scope Authorized Assessment Pipeline (`--assess`), Local LLM Model Router & Offline Engine (`--models`, `--offline`), YAML Strict Policy Engine (`--policy`), Hash-Chained Audit Integrity Verifier (`--verify-audit`), Finding Deduplication/Diff/Remediation Tracker (`--diff-baseline`), OASIS SARIF 2.1.0 Exporter & CI/CD Severity Gate (`--sarif`, `--fail-on-severity`).
- **Phase 3 Operational Excellence v3 (10 Features):** WHOIS/RDAP Hygiene (`--whois-audit`), Attack-Surface Asset Inventory (`--inventory`), Local Secret Scanner & Public Exposure Hygiene (`--scan-secrets`, `--exposure-audit`), Mission Plan Generator (`--plan`), Self-Learning Remediation Advisor (`--remediate-findings`), Local/Termux Notifications & Webhooks (`--notify-test`, `--notifications`), Offline HTML5 Report (`--report-html`), Security Posture Scorecard (`--posture-score`), Cron-Free Scheduler (`--schedule-*`), Environment Doctor (`--doctor`, `--fix-safe`).
- **Phase 4 Phone-First Power Mode, Multi-Agent & Coding Agent v4 (17 New Features):**
  - **Phone-Friendly Power Governor (`--phone-mode`, `--profile ultra_light|balanced|workstation`, `--power-status`)** (`config/power_profiles.yaml`, `core/power_manager.py`) — Auto-downgrades on Termux or stressed CPU/RAM/battery, caps threads/LLM tokens, and cooperatively yields so your phone never overheats or freezes.
  - **9-Agent Specialist Registry & Dispatcher (`--agents`, `--agent`)** (`agents/registry.py`) — `coding`, `system`, `analyst`, `defense`, `dependency`, `osint`, `recon`, `exploit`, `report`, plus modular plugin agents.
  - **Safety-First Coding Agent (`--code-review`, `--code-explain`, `--code-generate`, `--code-out`)** (`agents/coding_agent.py`) — Pure-Python AST lint, secret/code-smell scanner, explain/generate, and workspace-confined patch writer with diff preview, `ast.parse` syntax check, and mandatory HITL.
  - **Specialist Defensive & Intelligence Agents:** Host/Mobile Hardening Self-Audit (`--self-audit`, `agents/system_agent.py`, `vuln/host_hardening_audit.py`), Security Analyst Chat (`--chat`, `agents/analyst_agent.py`), Blue-Team Hardening Playbook (`--playbook`, `agents/defense_agent.py`), Local Offline SBOM Auditor (`--sbom`, `agents/dependency_agent.py`), Passive OSINT Agent (`agents/osint_agent.py`).
  - **Local AI, Recon & Hygiene Tools:** Static Command Dry-Run Analyzer (`--dry-run`, `core/dry_run.py`), Offline BM25/TF-IDF Knowledge Base (`--kb-search`, `core/knowledge_base.py`), Lightweight Local LLM Self-Benchmark (`--benchmark`, `core/llm_benchmark.py`), Passive Subdomain Takeover Risk Checker (`--takeover-check`, `recon/takeover_checker.py`), HTTP Risky Methods/Deep CSP/Cookie Auditor (`--http-methods`, `recon/http_methods_audit.py`), Deep Passive DNS/Email Auditor (`--dns-deep`, `recon/dns_deep_audit.py`).
  - **Reporting, DevSecOps & Portability:** Before vs After Executive Delta Report (`--compare-sessions`, `reporting/executive_delta.py`), GitHub Actions CI/CD Template (`--init-ci`, `reporting/ci_template.py`), Phone-Friendly Terminal Dashboard (`--dashboard`, `reporting/terminal_dashboard.py`), Encrypted Backup & Restore (`--backup`, `--restore`, `core/backup.py`).

## Usage Examples

```bash
# Phone-first mode & live CPU/RAM/battery power governor (Termux / NetHunter / Linux)
python3 main.py --phone-mode --power-status
python3 main.py --dashboard --skip-llm-check

# Multi-Agent catalog & Coding Agent (AST review, explain/generate, safe HITL patches)
python3 main.py --agents --skip-llm-check
python3 main.py --code-review core/safety.py --skip-llm-check
python3 main.py --code-generate "safe HTTP header check helper" --code-out helper_check.py --offline --skip-llm-check

# Specialist defensive & analyst agents
python3 main.py --self-audit --skip-llm-check
python3 main.py --sbom requirements.txt --skip-llm-check
python3 main.py --chat "What are my top remediation priorities?" --skip-llm-check
python3 main.py --playbook --web-server nginx --skip-llm-check

# Local AI utilities, dry-run safety, KB search & encrypted backup/restore
python3 main.py --dry-run "nmap -sV 127.0.0.1" --skip-llm-check
python3 main.py --kb-search "CSP unsafe-inline" --skip-llm-check
python3 main.py --benchmark --skip-llm-check
python3 main.py --backup sayanox.sayanox.bak --passphrase "strong-passphrase"
python3 main.py --restore sayanox.sayanox.bak --passphrase "strong-passphrase"

# Recon, defensive audits, delta reports, CI template & core workflows
python3 main.py --http-methods http://127.0.0.1
python3 main.py --dns-deep example.com --authorized
python3 main.py --takeover-check example.com --authorized
python3 main.py --init-ci
python3 main.py --doctor --skip-llm-check
python3 main.py --interactive
python3 main.py --assess 127.0.0.1 --output-dir reports
```

## Running Tests

```bash
pytest -v
```

## License

MIT – use responsibly and only on systems you own or have explicit written permission to test.
