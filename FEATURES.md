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
