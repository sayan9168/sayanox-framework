# 🚀 Sayanox Framework: Feature Roadmap

## 🧠 Core Intelligence & Architecture
- [x] **Multi-Agent Orchestrator:** Autonomous routing of tasks to specialized agents (Recon, Exploit, Report, Plugin agents) (`core/orchestrator.py`).
- [x] **Local LLM Integration:** Seamless connection with `llama.cpp` / Ollama / LM Studio OpenAI-compatible API (`http://127.0.0.1:8080`) (`core/llm_client.py`).
- [x] **Small Model Optimization:** Prompt engineering, token-budgeted context compaction, and resilient command extraction tailored for resource-constrained models like Qwen2.5-1.5B (`core/llm_optimizer.py`).
- [x] **Context-Aware Memory:** Persistent storage of "Lessons Learned", sessions, and findings to prevent repeating mistakes across sessions (`core/memory.py`).
- [x] **Dynamic System Prompts:** YAML-based configuration for easy prompt updates without code changes (`core/prompts.py`, `config/prompts.yaml`).
- [x] **Self-Healing Error Recovery:** Automatic retry logic with exponential backoff and safe tool-failure fallback mechanisms (`core/recovery.py`).

## 🛠️ Dynamic Tool Management
- [x] **Auto-Dependency Installer:** Platform-aware check and installation (`pkg` on Termux, `apt` on Kali/Linux, `pip`, `git`/`go`) for required tools (`core/tool_manager.py`, `core/utils.py`).
- [x] **Tool Version Validator:** Parses installed tool versions and validates compatibility with current missions (`core/tool_manager.py`).
- [x] **Lightweight Fallbacks:** Switches to lighter alternatives (e.g., `rustscan`/`masscan`/built-in Python TCP scanner instead of `nmap`) if primary tools fail or are too heavy (`core/tool_manager.py`).

## 🕵️ Advanced Reconnaissance (OSINT)
- [x] **Passive OSINT Validator:** Cross-references findings with Shodan, Censys, and VirusTotal APIs via `SecureVault` to reduce false positives (`recon/osint_validator.py`).
- [x] **Subdomain Enumeration Engine:** Multi-threaded subdomain discovery using `subfinder`, `amass`, and `dnsx` with bounded passive DNS fallback (`recon/subdomain_enum.py`).
- [x] **Port & Service Fingerprinting:** Intelligent, rate-limited port scanning with service version detection using `nmap`, `rustscan`, and bounded TCP fallback (`recon/port_scanner.py`).
- [x] **Technology Stack Detection:** Identifies web technologies (CMS, frameworks, servers, security headers) using `whatweb` and built-in Wappalyzer logic (`recon/tech_detect.py`).
- [x] **DNS History & Archive Lookup:** Retrieves live/historical DNS records with local diff tracking and Wayback Machine archived URLs (`recon/dns_archive.py`).

## 💥 Vulnerability Validation & Exploitation
- [x] **Safe PoC Generator:** Generates strictly non-destructive Proof-of-Concept canary probes for SQLi, XSS, and RCE on authorized targets (`vuln/poc_generator.py`).
- [x] **Automated CVE Mapper:** Maps open services and versions to known CVEs using offline-first local database (`config/cve_db.json`) and optional NVD API (`vuln/cve_mapper.py`).
- [x] **WAF Bypass Simulation:** Tests basic Web Application Firewall normalization and header rules using harmless synthetic canary probes (`vuln/waf_simulator.py`).
- [x] **Default Credential Exposure Audit (Anti-Stuffing):** Safely audits authorized services (HTTP, FTP, SSH) for exposed factory defaults (max 2 pairs, strict lockout protection, HITL approval; NO credential stuffing / NO brute-force) (`vuln/default_creds.py`).
- [x] **Directory Bruteforcing (Context-Aware Discovery):** Intelligent, rate-limited path discovery using `gobuster`/`ffuf` or built-in HTTP prober with technology-aware wordlists (`vuln/dir_bruteforce.py`).

## 📊 Reporting & Analysis
- [x] **Automated Markdown Reports:** Generates professional reports with Executive Summary, Severity, Risk Score, Evidence, and Remediation steps (`reporting/markdown_report.py`, `agents/report_agent.py`).
- [x] **Evidence Screenshotter:** Captures redacted terminal outputs and webpage proof snapshots with SHA-256 integrity hashes (`reporting/evidence_capture.py`).
- [x] **Risk Scoring Engine:** Assigns CVSS-like scores (0.0–10.0) and severity bands to findings based on impact and exploitability (`reporting/risk_scorer.py`).
- [x] **Executive Summary Generator:** Creates clear non-technical stakeholder summaries with posture rating and prioritized action plan (`reporting/executive_summary.py`).
- [x] **JSON Export Support:** Exports raw and scored findings in schema-versioned JSON format for SIEM/security tool integration (`reporting/json_export.py`).

## 🛡️ Safety & Security Protocols
- [x] **Hardcoded Blocklist:** Non-bypassable prevention of destructive commands (`rm -rf`, `mkfs`, `dd`, `shutdown`, reverse shells, destructive SQL, DoS floods, credential stuffing) (`core/safety.py`).
- [x] **Human-in-the-Loop Approval:** Requires user confirmation (`y/n/review`) before executing any active command and auto-rejects in non-interactive mode (`core/safety.py`).
- [x] **Rate Limiting & Throttling:** Enforces thread-safe minimum delays and request caps between active scanning requests (`core/throttle.py`).
- [x] **Secure Credential Vault:** Manages API keys via environment variables, `.env` parsing, and encrypted local vault (`Fernet` or pure-Python PBKDF2-HMAC fallback) with secret redaction (`core/vault.py`).
- [x] **Audit Logging:** Append-only JSONL audit trail recording every proposed command, safety check, approval decision, and execution outcome (`core/audit.py`).

## ⚙️ System & Performance
- [x] **Startup Health Check:** Verifies local `llama.cpp`/OpenAI-compatible LLM availability, safety blocklist self-test, audit log writability, and resources (`core/health.py`, `main.py`).
- [x] **Battery & Resource Monitor:** Monitors CPU, RAM, and battery level (`psutil` + Linux `/proc` & `/sys` fallback) and pauses/throttles missions when thresholds are exceeded (`core/system_monitor.py`).
- [x] **Background Task Manager:** Runs long-running approved scans in the background with `nohup` support, PID tracking, and strict safety enforcement (`core/background_tasks.py`).
- [x] **Modular Plugin System:** Dynamically discovers and loads custom agents and tools from `plugins/` without modifying core code (`core/plugin_manager.py`, `plugins/safe_robots_check.py`).
- [x] **Cross-Platform Compatibility:** Designed for Termux, Kali NetHunter, and standard Linux environments (`core/platform_compat.py`).

---

## 🚀 Phase 2: Next-Gen Capabilities (v2)

## 🔁 Multi-Step Pipelines & Session Management
- [x] **Interactive Mission Console (REPL):** Safety-first interactive shell (`--interactive`) for managing scope, missions, findings, prompts, and reports under strict blocklist/HITL enforcement (`core/repl.py`).
- [x] **Target Profile & Session Manager:** Persistent per-target assessment workspaces (`.sayanox_sessions/`) aggregating recon, findings, evidence, and notes across stages (`core/session.py`).

## 🕸️ Expanded Reconnaissance & Defensive Hygiene
- [x] **TLS / SSL Certificate & Cipher Hygiene Auditor:** Read-only TLS inspection flagging expired/expiring certs, self-signed certs, SANs, and deprecated TLS 1.0/1.1 protocols (`recon/tls_audit.py`).
- [x] **HTTP Security Headers & Cookie Posture Auditor:** Grades security headers (`HSTS`, `CSP`, `X-Frame-Options`, etc.), audits `Secure`/`HttpOnly`/`SameSite` cookie flags, and flags version disclosure (`recon/http_audit.py`).
- [x] **Safe CORS Misconfiguration & Open Redirect Canary Checker:** Benign `.invalid` Origin reflection/credentials audit and non-following (`allow_redirects=False`) open redirect canary check (`vuln/cors_redirect_audit.py`).
- [x] **Passive DNS & Email Security Posture Checker:** Defensive passive audit of SPF (`+all`/missing), DMARC (`p=none`/missing), and MX hygiene (`vuln/dns_security_audit.py`).

## 🤖 Orchestration, Policy-as-Code & Resilience
- [x] **Automated Full-Scope Authorized Assessment Pipeline (`--assess`):** End-to-end safety-gated assessment pipeline executing recon, hygiene audits, CVE mapping, scoring, and Markdown/JSON/SARIF report generation (`agents/assessment_pipeline.py`).
- [x] **Local LLM Model Router & Offline Heuristic Engine (`--models`, `--offline`):** Auto-discovers local `llama.cpp`/Ollama/LM Studio models, tunes prompt tier/token budgets, and provides safe offline command generation (`core/model_router.py`).
- [x] **Configurable Strict Policy-as-Code Engine (`--policy`):** YAML-driven guardrails (`config/policy.yaml`) enforcing `passive_only`, per-agent tool allowlists, request/path caps, and non-weakenable HITL/blocklist invariants (`core/policy.py`).
- [x] **Tamper-Evident Hash-Chained Audit Verifier (`--verify-audit`):** SHA-256 hash-chained audit entries with chain integrity verification and post-mission compliance summary (`core/audit.py`, `core/audit_integrity.py`).

## 📊 Finding Lifecycle, SARIF & CI/CD Quality Gates
- [x] **Findings Deduplication, Trend Diff & Remediation Roadmap Tracker (`--diff-baseline`):** Canonical fingerprinting, deduplication, baseline-vs-current scan diffing (new/remediated/risk delta), and prioritized remediation roadmap (`reporting/finding_tracker.py`).
- [x] **OASIS SARIF 2.1.0 Exporter & CI/CD Severity Gate (`--sarif`, `--fail-on-severity`):** Exports findings in SARIF 2.1.0 JSON for GitHub Code Scanning / AppSec tools and enforces strict exit-code severity gates (`reporting/sarif_export.py`).

---

## 🌟 Phase 3: Operational Excellence & Smart Automation (v3)

## 🔍 Advanced Recon & Attack-Surface Mapping
- [x] **WHOIS / RDAP Domain Registration Hygiene Auditor (`--whois-audit`):** Passive RDAP / `whois` audit detecting expired/expiring domains and missing DNSSEC delegation (`recon/whois_audit.py`).
- [x] **Unified Attack Surface & Service Inventory Graph (`--inventory`):** Aggregates subdomains, open ports, technologies, CVEs, and findings from target sessions into a structured asset graph (`recon/service_inventory.py`).
- [x] **Defensive Secret-Leak & Public Exposure Hygiene Checker (`--scan-secrets`, `--exposure-audit`):** Read-only local secret scanner with immediate redaction plus authorized `/.well-known/security.txt` and debug-header hygiene audit (`vuln/secret_exposure_audit.py`).

## 🧠 Local-First AI Planning & Smart Automation
- [x] **Structured Mission Plan Generator & HITL Validator (`--plan`):** Converts missions into policy-validated multi-step plans with single `y/n/review` approval and offline deterministic fallback (`core/planner.py`).
- [x] **Platform-Specific Self-Learning Remediation Advisor (`--remediate-findings`):** Generates concrete defensive hardening snippets for Nginx, Apache, Caddy, OpenSSH, and DNS/Email (`core/remediation_advisor.py`).
- [x] **Local / Termux Notification & Secure Webhook Dispatcher (`--notify-test`, `--notifications`):** Dispatches sanitized alerts to local `logs/notifications.jsonl`, `termux-notification`, and optional HTTPS webhooks via `SecureVault` (`core/notifier.py`).

## ⚙️ Operational Excellence & Executive Reporting
- [x] **Standalone Offline HTML Security Report Exporter (`--report-html`):** Zero-CDN, self-contained, print-friendly HTML5 security report with severity cards and remediation roadmap (`reporting/html_report.py`).
- [x] **Multi-Domain Security Posture Scorecard (`--posture-score`):** Computes weighted 0–100 score and Grade (`A+` to `F`) across 6 defensive domains with historical trend comparison (`reporting/posture_score.py`).
- [x] **Cron-Free Mission Scheduler (`--schedule-list`, `--schedule-add`, `--schedule-run`):** Termux/NetHunter-friendly recurring authorized assessment scheduler with policy & scope validation (`core/scheduler.py`).
- [x] **Self-Diagnostics, Environment Check & Safe Auto-Repair Doctor (`--doctor`, `--fix-safe`):** Termux, Kali NetHunter, and Linux environment diagnostics with actionable fix hints (`core/doctor.py`).

---

## 📱 Phase 4: Phone-First Power Mode, Specialist Agents & Coding Agent (v4)

## 🔋 Phone-First Low-Resource Power Management (Termux / Android / NetHunter)
- [x] **Dynamic Power Governor & Profiles (`--phone-mode`, `--profile ultra_light|balanced|workstation`, `--power-status`):** YAML-configurable power profiles (`config/power_profiles.yaml`) that auto-downgrade to `ultra_light` on Termux or under CPU/RAM/battery pressure, enforce strict resource guards, and cooperatively yield between steps so phones stay cool and responsive (`core/power_manager.py`).
- [x] **Zero-Dependency Pure-Python Fallbacks & Bounded Footprint:** Local BM25/TF-IDF KB, AST code linter, `/proc/net/tcp` socket reader, terminal dashboard, and PBKDF2-HMAC encrypted backup all work offline with bounded RAM/file caps and zero heavy ML packages.

## 🤖 Multi-Agent Specialist Ecosystem & Coding Agent
- [x] **Unified Multi-Agent Registry & Phone-Safe Dispatcher (`--agents`, `--agent`):** Central catalog and zero-CPU keyword router for 9 built-in specialist agents (`coding`, `system`, `analyst`, `defense`, `dependency`, `osint`, `recon`, `exploit`, `report`) plus dynamic plugin agents with RAM/CPU metadata (`agents/registry.py`).
- [x] **Safety-First Coding Agent (`--code-review`, `--code-explain`, `--code-generate`, `--code-out`):** Pure-Python AST code review, complexity scoring, defensive security lint (hardcoded secrets, `eval`/`exec`, `shell=True`, unsafe `pickle`), code explanation/generation, and workspace-confined patch writer with path-traversal/symlink guards, `ast.parse` syntax verification, unified diff preview, and mandatory HITL `y/n/review` approval (`agents/coding_agent.py`).
- [x] **Local Host & Mobile Device Hardening Agent (`--self-audit`):** Read-only self-audit for Termux, Kali NetHunter, and Linux hosts inspecting `sshd_config`, `/proc/net/tcp` listening ports, firewall presence, and sensitive credential file permissions (`agents/system_agent.py`, `vuln/host_hardening_audit.py`).
- [x] **Security Analyst & Conversational Chat Agent (`--chat`, `--session`):** Plain-language Q&A and finding correlation over saved sessions and local KB docs with low-token phone budgets and offline fallback (`agents/analyst_agent.py`).
- [x] **Blue-Team Defensive Hardening Agent (`--playbook`):** Generates prioritized, copy-paste defensive hardening playbooks tailored to Nginx, Apache, Caddy, OpenSSH, DNS/Email, and Web security headers (`agents/defense_agent.py`).
- [x] **Supply-Chain & Local Offline SBOM Audit Agent (`--sbom`):** Audits `requirements.txt` and `package.json` locally for known vulnerable versions, unpinned dependencies, insecure URLs, and path confinement (`agents/dependency_agent.py`).
- [x] **Phone-Safe Passive OSINT Agent:** Combines IP classification, PTR reverse DNS, passive WHOIS/RDAP, DNS history, and archive lookups with strict scope validation and rate limiting (`agents/osint_agent.py`).

## 🧠 Local AI Utilities & Defensive Recon/Hygiene
- [x] **Static Command Safety & Side-Effect Dry-Run Analyzer (`--dry-run`):** Analyzes any command's argv structure, shell chaining, risky flags, and side-effect preview statically without executing it (`core/dry_run.py`).
- [x] **Local Offline BM25/TF-IDF Knowledge Base (`--kb-search`):** Zero-dependency pure-Python lexical search over built-in security playbooks and workspace docs (`.sayanox_kb/`, `FEATURES.md`, `README.md`) with phone-safe RAM caps (`core/knowledge_base.py`).
- [x] **Lightweight Local LLM Self-Benchmark (`--benchmark`):** Measures local `llama.cpp`/Ollama latency, tokens/sec, routing accuracy, and JSON compliance, and recommends the ideal power profile (`core/llm_benchmark.py`).
- [x] **Passive CNAME Subdomain Takeover Risk Checker (`--takeover-check`):** Checks authorized subdomains for dangling CNAME pointers and unclaimed cloud/SaaS fingerprints (GitHub Pages, AWS S3, Heroku, Azure, Fastly, Shopify, Zendesk, Vercel) (`recon/takeover_checker.py`).
- [x] **HTTP Risky Methods, Deep CSP & Cookie Prefix Auditor (`--http-methods`):** Authorized read-only `OPTIONS` check for `PUT`/`DELETE`/`TRACE` plus deep CSP (`unsafe-inline`/`unsafe-eval`/`*`) and cookie flag analysis (`recon/http_methods_audit.py`).
- [x] **Deep Passive DNS & Email Transport Hygiene Auditor (`--dns-deep`):** Passively audits DKIM common selectors, MTA-STS (`_mta-sts`), SMTP TLS-RPT (`_smtp._tls`), and CAA records (`recon/dns_deep_audit.py`).

## 📊 Reporting, DevSecOps & Termux Portability
- [x] **Before vs After Executive Delta Report (`--compare-sessions`):** Compares two saved assessment sessions and generates an executive delta report highlighting resolved issues, new exposures, and Security Posture Score improvement (`reporting/executive_delta.py`).
- [x] **GitHub Actions CI/CD Workflow Generator (`--init-ci`):** Scaffolds a strict-security `.github/workflows/sayanox-security.yml` with SARIF 2.1.0 upload and `--fail-on-severity` quality gates (`reporting/ci_template.py`).
- [x] **Phone-Friendly Lightweight Terminal Dashboard (`--dashboard`):** Pure-Python Unicode/ANSI dashboard rendering posture score, severity breakdown, live CPU/RAM/battery power profile, sessions, and audit chain integrity (`reporting/terminal_dashboard.py`).
- [x] **Encrypted Backup & Restore Manager (`--backup`, `--restore`):** Packages local sessions, memory, and audit logs into a passphrase-encrypted `.sayanox.bak` archive (Fernet or pure-Python PBKDF2-HMAC) with zip-slip path protection for safe Termux ↔ Kali NetHunter migration (`core/backup.py`).

---

## ⚡ Phase 5: Deep Coding Tools, Compliance, Log Triage & Termux Share (v5)

## 💻 Advanced Coding Agent & Secure Developer Tools
- [x] **Auto Pytest Unit-Test Skeleton Generator (`--code-tests`):** Statically parses Python AST function definitions to produce clean, runnable `pytest` skeletons with optional HITL workspace write (`agents/coding_agent.py`).
- [x] **Pure-Python Code Whitespace & Indent Formatter (`--code-format`):** Normalizes tabs to 4 spaces, strips trailing whitespace, verifies `ast.parse`, previews unified diff, and applies edits strictly via HITL (`agents/coding_agent.py`).
- [x] **Per-Function Cyclomatic Complexity & Refactoring Profiler (`--code-complexity`):** Analyzes Python AST per-function complexity, LOC, parameter count, and suggests concrete refactoring steps (`agents/coding_agent.py`).
- [x] **Local Git Pre-Commit Secret & Code-Quality Guard (`--pre-commit-check`, `--staged-only`, `--install-hook`):** Fast AST + secret scanner catching hardcoded keys, private key files, oversized files, and unguarded `eval`/`exec`/`shell=True` before commits, with safe `.git/hooks/pre-commit` installer (`core/pre_commit_guard.py`).
- [x] **Pure-Python Regex Explainer & ReDoS Auditor (`--explain-regex`):** Translates regex syntax into plain language and statically flags catastrophic backtracking nested quantifiers (`core/regex_explainer.py`).

## 🕵️ Expanded Specialist Agents & Multi-Agent Collaboration
- [x] **Offline OWASP Top 10 (2021) & CIS Controls v8 Compliance Agent (`--compliance-audit`, agent `compliance`):** Maps local/session security findings offline to OWASP 2021 categories and CIS v8 controls with pass/fail readiness score (`agents/compliance_agent.py`).
- [x] **Phone-Safe Local Security Log Triage Agent (`--triage-log`, agent `log_triage`):** Bounded-memory streaming analyzer (5 MB / 5000 line cap) for `auth.log`, SSHD, and Nginx/Apache access logs detecting failed SSH bursts and suspicious path probes (`agents/log_triage_agent.py`).
- [x] **Phone-Safe Multi-Agent Local Team Audit Pipeline (`--team-audit`):** Chains `DependencyAgent` → `CodingAgent` → `SystemHardeningAgent` → `ComplianceAuditAgent` → `DefenseHardeningAgent` with PowerGovernor cooperative yield between every stage (`agents/team_pipeline.py`).

## 🛡️ Deeper Defensive Recon & Security Hygiene Audits
- [x] **HTTP Security Header Baseline Diff & Fix Advisor (`--header-diff`):** Compares authorized URL response headers against strict modern baselines (HSTS, CSP, Nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP) and emits Nginx hardening directives (`recon/header_diff.py`).
- [x] **Authorized `robots.txt` Sensitive Path Disclosure Reviewer (`--robots-audit`):** Read-only review of `robots.txt` flagging disclosed internal paths (`/admin`, `/backup`, `/.git`, `/staging`, `/db`) without probing those paths (`recon/robots_audit.py`).
- [x] **Bounded Multi-Domain TLS Certificate Expiry Calendar (`--tls-calendar`):** Audits up to 10 authorized domains (phone-safe batch), sorts chronologically by expiry, and flags EXPIRED / CRITICAL / WARNING certificates (`recon/tls_expiry_calendar.py`).
- [x] **Read-Only Server & Env Config Hardening Linter (`--lint-config`):** Pure-Python static hardening linter for `nginx.conf`, `apache2.conf`/`.htaccess`, `sshd_config`, and `.env` (`vuln/config_linter.py`).
- [x] **Offline Read-Only JWT Structure & Claims Inspector (`--jwt-inspect`):** Decodes JWTs completely offline to detect `alg: none`, missing `exp`/`iss`/`aud`, long TTLs (>30 days), and sensitive fields in plaintext payloads (no cracking/forging) (`vuln/jwt_inspector.py`).
- [x] **Offline Zero-Leak Secret Entropy & Strength Auditor (`--entropy-check`):** Computes Shannon entropy bits, charset diversity, and dictionary weaknesses strictly locally with redacted output (`vuln/entropy_audit.py`).
- [x] **Instant Offline Local CVE Search & Validated Updater (`--cve-search`):** Searches `config/cve_db.json` offline by keyword/CVE ID/severity for Termux field work (`vuln/cve_local_tool.py`).
- [x] **Sanitized Termux-Friendly Shareable Report Bundle (`--share-report`):** Exports redacted Markdown/HTML snapshots in `reports/share/` with SHA-256 integrity manifest, compact digest, and optional `termux-clipboard-set` integration (`reporting/termux_share.py`).

## 🚀 Phase 6 (v6): Expanded Specialist Agents (15 Built-in), Coding Safety Snapshots & Phone Utilities

### 🤖 4 New Offline Defensive & Engineering Specialist Agents (15 Built-in + Modular Plugins)
- [x] **Offline STRIDE Threat Modeling Agent (`threat_model` / `--threat-model`):** Bounded read-only workspace analyzer that detects assets, maps trust boundaries, generates concrete STRIDE threats and defensive mitigations, and renders a ready-to-save Markdown threat model (`agents/threat_model_agent.py`).
- [x] **Offline Workspace Documentation & README Generator Agent (`docs` / `--docs-gen`):** Pure-Python AST codebase inspector (max 25 files, 256 KB cap) generating clean Markdown module references & README skeletons offline with HITL-gated writes (`agents/docs_agent.py`).
- [x] **Safe Non-Destructive PoC & Remediation Explainer Agent (`poc` / `--poc-explain`):** Plain-language educational Safe PoC & remediation guide (`sqli`, `xss`, `rce`, `hsts`, `cors`, `tls`) with strict non-destructive safety guarantees (`agents/poc_agent.py`).
- [x] **Defensive Network & Firewall Rule Advisor Agent (`network` / `--network-advice`):** Strictly advisory least-privilege UFW, iptables, and Nginx rate-limiting recommendations (`web_server`, `ssh_host`, `database_local`, `termux_dev`) with zero automatic firewall execution (`agents/network_agent.py`).

### 💻 Coding Agent Multi-File Audit, Safe AST Fixes & Snapshot Rollback
- [x] **Bounded Multi-File Project Code Audit (`--code-audit-dir`):** Phone-safe read-only static AST & security lint across workspace Python files (capped at 30 files) (`agents/coding_agent.py`).
- [x] **Safe AST Security Fix Suggester (`--code-fix`):** Identifies `eval()`, `shell=True`, and bare `except:` and generates concrete syntax-verified safe replacements + unified diff previews with optional HITL `--code-out` writes (`agents/coding_agent.py`).
- [x] **Workspace Code Snapshot & HITL Rollback Manager (`--code-snapshots`, `--code-rollback`):** Automatically backs up existing workspace files (bounded max 20 snapshots in `.sayanox_code_backups/`) before any Coding Agent patch and provides diff-previewed HITL-gated rollback (`core/code_snapshots.py`).

### 🛡️ Defensive Recon, Offline Email Forensics & File Integrity
- [x] **Authorized Read-Only Redirect Chain & HTTPS Hygiene Auditor (`--redirect-chain`):** Traces up to 10 redirect hops on authorized targets, detects HTTP→HTTPS upgrades, HTTPS→HTTP downgrades, external redirects (recorded without fetching out-of-scope hosts), and excessive chains (`recon/redirect_chain.py`).
- [x] **Offline Email Header & Phishing Hygiene Analyzer (`--analyze-email`):** Bounded read-only `.eml`/raw header forensic analyzer checking SPF/DKIM/DMARC verdicts, `From` vs `Reply-To`/`Return-Path` domain mismatches, `Message-ID`, and `Received` hops (`recon/email_header_audit.py`).
- [x] **Streaming File Hash & Integrity Verifier (`--hash-file`):** 64 KB chunked SHA-256/SHA-512/MD5 file integrity hash computation with optional `--expected-hash` verification for low-RAM phones (`vuln/forensic_utils.py`).
- [x] **Safe Indicator Defanger & Refanger (`--defang`, `--refang`):** Neutralizes and restores URLs, domains, emails, and IPv4 addresses for safe report sharing (`vuln/forensic_utils.py`).

### 📱 Phone-First Utilities, Universal Local Search & Redacted CSV Export
- [x] **5-Second Phone Quick Check (`--quick-check`):** One-command sub-second Termux/Android health check combining PowerGovernor, tamper-evident audit hash-chain verification, strict policy HITL guard, and Workspace Doctor health (`core/quick_check.py`).
- [x] **Pure-Python Config File Syntax & Secret Validator (`--validate-file`):** Read-only `.json`, `.yaml`, `.toml`, and `.env` parser checking syntax errors, duplicate keys, and redacted hardcoded secrets (`core/config_validator.py`).
- [x] **Bounded Universal Local Search (`--search-all`):** Instant pure-Python search simultaneously across saved target sessions, audit log tail (500 entries), and local offline Knowledge Base (`core/universal_search.py`).
- [x] **RFC-4180 Redacted CSV Findings Exporter (`--export-csv`):** Exports findings to spreadsheet-ready CSV with secret redaction and CSV formula-injection neutralization (`=`, `+`, `-`, `@`) (`reporting/csv_export.py`).
- [x] **HITL-Gated Termux Quick Alias Helper (`--install-alias`):** Safely previews (`--alias-dry-run`) and installs a one-word `sayanox` shortcut alias inside `~/.bashrc` with explicit HITL confirmation and `$HOME` confinement (`core/termux_alias.py`).


