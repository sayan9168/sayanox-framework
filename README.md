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

## Implemented Features (105 Features — Phase 1 through Phase 6 v6 in `FEATURES.md`)

- **Phase 1 Core (34 Features):** Multi-Agent Orchestrator, Local LLM Integration, Small Model Optimization (`Qwen2.5-1.5B`), Context-Aware Memory, Dynamic YAML Prompts, Self-Healing Recovery, Hardcoded Blocklist, Scope Guard, HITL (`y/n/review`), Rate Limiting, Encrypted Credential Vault, Audit Logging, Dynamic Tool Manager & Fallbacks, OSINT Recon (`Shodan`/`Censys`/`VT`, Subdomains, Ports, Tech Stack, DNS History/Wayback), Safe PoC Generator, Automated CVE Mapper, WAF Canary Simulation, Bounded Default-Cred Audit, Context-Aware Dir Discovery, CVSS Risk Scorer, Redacted Evidence Capturer, Executive Summary, Markdown & JSON Reports, Startup Health Check, Battery/Resource Monitor, `nohup` Background Tasks, Modular Plugins, Cross-Platform Compatibility.
- **Phase 2 Next-Gen v2 (12 Features):** Interactive Mission Console (`--interactive`), Target Session Manager (`--sessions`), TLS/SSL Hygiene Auditor (`--tls-audit`), HTTP Header & Cookie Auditor (`--http-audit`), Safe CORS & Open Redirect Canary Checker (`--cors-audit`, `--open-redirect`), Passive SPF/DMARC Email Security Auditor (`--dns-security`), Full-Scope Authorized Assessment Pipeline (`--assess`), Local LLM Model Router & Offline Engine (`--models`, `--offline`), YAML Strict Policy Engine (`--policy`), Hash-Chained Audit Integrity Verifier (`--verify-audit`), Finding Deduplication/Diff/Remediation Tracker (`--diff-baseline`), OASIS SARIF 2.1.0 Exporter & CI/CD Severity Gate (`--sarif`, `--fail-on-severity`).
- **Phase 3 Operational Excellence v3 (10 Features):** WHOIS/RDAP Hygiene (`--whois-audit`), Attack-Surface Asset Inventory (`--inventory`), Local Secret Scanner & Public Exposure Hygiene (`--scan-secrets`, `--exposure-audit`), Mission Plan Generator (`--plan`), Self-Learning Remediation Advisor (`--remediate-findings`), Local/Termux Notifications & Webhooks (`--notify-test`, `--notifications`), Offline HTML5 Report (`--report-html`), Security Posture Scorecard (`--posture-score`), Cron-Free Scheduler (`--schedule-*`), Environment Doctor (`--doctor`, `--fix-safe`).
- **Phase 4 Phone-First Power Mode, Multi-Agent & Coding Agent v4 (17 Features):** Dynamic Power Governor (`--phone-mode`, `--profile ultra_light|balanced|workstation`, `--power-status`), 9-Agent Specialist Registry (`--agents`, `--agent`), Safety-First Coding Agent (`--code-review`, `--code-explain`, `--code-generate`, `--code-out`), Host Hardening Self-Audit (`--self-audit`), Security Analyst Chat (`--chat`), Defense Playbook (`--playbook`), Local SBOM Auditor (`--sbom`), Passive OSINT Agent, Static Dry-Run Analyzer (`--dry-run`), Local Offline BM25/TF-IDF KB (`--kb-search`), Local LLM Self-Benchmark (`--benchmark`), Passive Subdomain Takeover Checker (`--takeover-check`), HTTP Methods/Deep CSP/Cookie Auditor (`--http-methods`), Deep Passive DNS/Email Auditor (`--dns-deep`), Before vs After Executive Delta Report (`--compare-sessions`), GitHub Actions CI Template (`--init-ci`), Phone Terminal Dashboard (`--dashboard`), Encrypted Backup & Restore (`--backup`, `--restore`).
- **Phase 5 Deep Coding Tools, Compliance, Log Triage & Termux Share v5 (16 New Features):**
  - **Upgraded Coding Agent:** Pytest Skeleton Generator (`--code-tests`), Pure-Python Code Formatter (`--code-format`), Per-Function Complexity Profiler (`--code-complexity`).
  - **Expanded Specialist Agents & Team Pipeline (11 Built-in Agents):** Offline OWASP Top 10 (2021) & CIS v8 Compliance Agent (`--compliance-audit`), Bounded-Memory Local Security Log Triage Agent (`--triage-log`), Phone-Safe Multi-Agent Local Team Audit (`--team-audit`).
  - **Secure Dev & Defensive Hygiene:** Local Git Pre-Commit Secret/AST Guard (`--pre-commit-check`, `--install-hook`), Pure-Python Regex Explainer & ReDoS Checker (`--explain-regex`), Read-Only Nginx/Apache/SSH/.env Config Linter (`--lint-config`), Offline Read-Only JWT Inspector (`--jwt-inspect`), Zero-Leak Secret Entropy Auditor (`--entropy-check`), Instant Offline Local CVE Search (`--cve-search`).
  - **Recon, TLS & Termux Portability:** HTTP Security Header Baseline Diff (`--header-diff`), Authorized `robots.txt` Sensitive Path Reviewer (`--robots-audit`), Bounded Multi-Domain TLS Expiry Calendar (`--tls-calendar`), Sanitized SHA-256 Shareable Report Bundle (`--share-report`).
- **Phase 6 Expanded Specialist Agents, Code Snapshots & Phone Utilities v6 (16 New Features, 15 Built-in Agents + Modular Plugins):**
  - **4 New Specialist Agents (15 Built-in Total):** Offline STRIDE Threat Modeling Agent (`threat_model` / `--threat-model`), Offline Workspace Documentation Generator (`docs` / `--docs-gen`), Safe Non-Destructive PoC & Remediation Explainer (`poc` / `--poc-explain`), Advisory-Only Network & Firewall Rule Advisor (`network` / `--network-advice`).
  - **Coding Agent Safety & Multi-File Upgrades:** Bounded Multi-File Project Audit (`--code-audit-dir`), Safe AST Security Fix Suggester (`--code-fix`), Automatic Pre-Patch Code Snapshots & HITL Rollback (`--code-snapshots`, `--code-rollback`).
  - **Defensive Recon, Email Forensics & Integrity:** Authorized Redirect Chain & HTTPS Hygiene Auditor (`--redirect-chain`), Offline `.eml` Header Phishing & SPF/DKIM/DMARC Analyzer (`--analyze-email`), Streaming 64 KB File Hash Verifier (`--hash-file`), Safe Indicator Defanger/Refanger (`--defang`, `--refang`).
  - **Phone-First Utilities & Reporting:** 5-Second Phone Quick Check (`--quick-check`), Pure-Python JSON/YAML/TOML/.env Syntax & Secret Validator (`--validate-file`), Bounded Universal Local Search (`--search-all`), RFC-4180 Redacted CSV Findings Exporter with Formula-Injection Guard (`--export-csv`), HITL-Gated Termux Quick Alias Helper (`--install-alias`).

## Safe Work Mode (`--work-mode` / `-y` / `--exec`) — Fast Real Local Execution

By default, Sayanox uses strict Human-in-the-Loop confirmation prompts. When you want fast, real work done immediately on your own workspace/device without constant `Approve? (y/n)` prompts (while keeping destructive OS commands, reverse shells, DoS floods, brute-force/credential stuffing, and unauthorized external targets **strictly blocked**):

```bash
# Run real local tasks & authorized work immediately (zero nag prompts)
python3 main.py --work-mode "list files in workspace" --skip-llm-check
python3 main.py --work-mode "git status" --skip-llm-check
python3 main.py --work-mode "check ports on 127.0.0.1" --skip-llm-check
python3 main.py --work-mode "dns lookup localhost" --skip-llm-check
python3 main.py --work-mode --authorized "dns lookup example.com" --skip-llm-check

# Execute safe local/dev commands directly (destructive/abusive commands remain blocked!)
python3 main.py --work-mode --exec "uname -a" --skip-llm-check
python3 main.py -y --exec "git status" --skip-llm-check

# Generate & save clean syntax-checked Python scripts in workspace immediately
python3 main.py --work-mode --code-generate "sha256 hash script" --code-out my_hash.py --skip-llm-check

# Interactive console with Work Mode & direct command execution
python3 main.py --work-mode --interactive --skip-llm-check
# Inside REPL: `work-mode on`, `exec <command>`, or type any local mission directly

# Force strict HITL prompts anytime with `--strict`, or load `config/policy_work.yaml`
SAYANOX_POLICY_FILE=config/policy_work.yaml python3 main.py --health --skip-llm-check
```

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

# Phase 6 phone quick-check, 15 specialist agents, code snapshots, forensics & CSV export
python3 main.py --quick-check --skip-llm-check
python3 main.py --threat-model core --skip-llm-check
python3 main.py --docs-gen --skip-llm-check
python3 main.py --poc-explain sqli --skip-llm-check
python3 main.py --network-advice ssh_host --skip-llm-check
python3 main.py --code-audit-dir core --skip-llm-check
python3 main.py --code-fix core/policy.py --skip-llm-check
python3 main.py --validate-file config/policy.yaml --skip-llm-check
python3 main.py --hash-file config/policy.yaml --skip-llm-check
python3 main.py --defang "https://sub.example.com" --skip-llm-check
python3 main.py --search-all HSTS --skip-llm-check
python3 main.py --export-csv findings.csv --skip-llm-check
python3 main.py --install-alias --alias-dry-run --skip-llm-check
```

## Running Tests

```bash
pytest -v
```

## License

MIT – use responsibly and only on systems you own or have explicit written permission to test.
