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

## Implemented Features (56 Features — Phase 1 + Phase 2 v2 + Phase 3 v3 in `FEATURES.md`)

- **Phase 1 Core (34 Features):** Multi-Agent Orchestrator, Local LLM Integration, Small Model Optimization (`Qwen2.5-1.5B`), Context-Aware Memory, Dynamic YAML Prompts, Self-Healing Recovery, Hardcoded Blocklist, Scope Guard, HITL (`y/n/review`), Rate Limiting, Encrypted Credential Vault, Audit Logging, Dynamic Tool Manager & Fallbacks, OSINT Recon (`Shodan`/`Censys`/`VT`, Subdomains, Ports, Tech Stack, DNS History/Wayback), Safe PoC Generator, Automated CVE Mapper, WAF Canary Simulation, Bounded Default-Cred Audit, Context-Aware Dir Discovery, CVSS Risk Scorer, Redacted Evidence Capturer, Executive Summary, Markdown & JSON Reports, Startup Health Check, Battery/Resource Monitor, `nohup` Background Tasks, Modular Plugins, Cross-Platform Compatibility.
- **Phase 2 Next-Gen v2 (12 Features):** Interactive Mission Console (`--interactive`), Target Session Manager (`--sessions`), TLS/SSL Hygiene Auditor (`--tls-audit`), HTTP Header & Cookie Auditor (`--http-audit`), Safe CORS & Open Redirect Canary Checker (`--cors-audit`, `--open-redirect`), Passive SPF/DMARC Email Security Auditor (`--dns-security`), Full-Scope Authorized Assessment Pipeline (`--assess`), Local LLM Model Router & Offline Engine (`--models`, `--offline`), YAML Strict Policy Engine (`--policy`), Hash-Chained Audit Integrity Verifier (`--verify-audit`), Finding Deduplication/Diff/Remediation Tracker (`--diff-baseline`), OASIS SARIF 2.1.0 Exporter & CI/CD Severity Gate (`--sarif`, `--fail-on-severity`).
- **Phase 3 Operational Excellence v3 (10 New Features):**
  - **WHOIS / RDAP Domain Registration Hygiene Auditor (`--whois-audit`)** (`recon/whois_audit.py`)
  - **Unified Attack Surface & Service Inventory Graph (`--inventory`)** (`recon/service_inventory.py`)
  - **Defensive Local Secret-Leak Scanner & Public Exposure Hygiene Checker (`--scan-secrets`, `--exposure-audit`)** (`vuln/secret_exposure_audit.py`)
  - **Structured Mission Plan Generator & Policy-Validated HITL Gate (`--plan`)** (`core/planner.py`)
  - **Platform-Specific Self-Learning Remediation Advisor (`--remediate-findings`, `--web-server nginx|apache|caddy`)** (`core/remediation_advisor.py`)
  - **Local / Termux Notification & Secure Webhook Dispatcher (`--notify-test`, `--notifications`)** (`core/notifier.py`)
  - **Standalone Offline HTML5 Security Report Exporter (`--report-html`)** (`reporting/html_report.py`)
  - **Multi-Domain Security Posture Scorecard 0–100 A+ to F (`--posture-score`)** (`reporting/posture_score.py`)
  - **Cron-Free Mission Scheduler (`--schedule-list`, `--schedule-add`, `--schedule-run`)** (`core/scheduler.py`)
  - **Self-Diagnostics & Safe Auto-Repair Doctor (`--doctor`, `--fix-safe`)** (`core/doctor.py`)

## Usage Examples

```bash
# Environment doctor, strict policy, model discovery & audit integrity
python3 main.py --doctor --skip-llm-check
python3 main.py --policy --skip-llm-check
python3 main.py --models --skip-llm-check
python3 main.py --verify-audit --skip-llm-check

# Interactive safety-first console (REPL)
python3 main.py --interactive

# Full safety-gated authorized assessment (generates Markdown + JSON + SARIF)
python3 main.py --assess 127.0.0.1 --output-dir reports

# Planning, hygiene audits & secret scanning
python3 main.py --plan "full audit of 127.0.0.1" --offline
python3 main.py --whois-audit example.com --authorized
python3 main.py --scan-secrets .
python3 main.py --exposure-audit http://127.0.0.1

# Scorecard, standalone HTML report, remediation snippets, scheduler & notifications
python3 main.py --posture-score --skip-llm-check
python3 main.py --report-html report.html --skip-llm-check
python3 main.py --remediate-findings --web-server nginx --skip-llm-check
python3 main.py --schedule-add 127.0.0.1 --interval daily
python3 main.py --schedule-list --skip-llm-check
python3 main.py --notify-test "Assessment completed cleanly" --skip-llm-check
```

## Running Tests

```bash
pytest -v
```

## License

MIT – use responsibly and only on systems you own or have explicit written permission to test.
