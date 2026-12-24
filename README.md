# Sayanox Framework

**Autonomous Multi-Agent Cybersecurity Platform powered by Local LLMs & llama.cpp API.**

Sayanox is a lightweight, safety-first multi-agent system designed to run fully offline against a local OpenAI-compatible LLM (`llama.cpp`, Ollama, LM Studio, etc.) across **Termux**, **Kali NetHunter**, and **standard Linux**.

## Strict Safety & Security Rules (Non-Negotiable)

Every feature in Sayanox strictly enforces these rules in code, YAML policy, prompts, and CLI execution:

1. **Hardcoded Blocklist (`core/safety.py`)** — Non-bypassable rejection of destructive commands (`rm -rf`, `mkfs`, `dd`, `shutdown`, `reboot`, `format`, fork bombs, pipe-to-shell), destructive SQL / `sqlmap --drop-*`/`--os-shell`, reverse shells, DoS floods, and brute-force/credential stuffing tools (`hydra`, `medusa`, `--brute`, wordlist stuffing).
2. **Strict Policy-as-Code (`core/policy.py`, `config/policy.yaml`)** — Enforces `passive_only` mode, per-agent tool allowlists, hard thread/path/rate limits, and organizational target allowlists. Hard invariants (blocklist & HITL) can never be disabled via policy YAML.
3. **Authorized Target Scope Guard (`core/safety.py`)** — Strict target validation blocks shell injection and unspecified addresses (`0.0.0.0`); active testing against external targets requires explicit `--authorized` confirmation and respects strict `--scope` allowlists.
4. **Human-in-the-Loop Approval (`y/n/review`) (`core/safety.py`)** — Every active command requires operator approval with full safety inspection (`y` / `n` / `review`). Non-interactive mode **always auto-rejects** active command execution.
5. **Safe Non-Destructive Validation & No Credential Stuffing** — PoC probes (`SQLi`, `XSS`, `RCE`), WAF simulation, CORS/Open Redirect checks, and TLS/HTTP/DNS hygiene audits are strictly non-destructive benign checks. Default credential exposure audits are strictly bounded to at most 2 factory-default pairs with lockout protection, HITL approval, and **zero** credential stuffing or brute-forcing.
6. **Rate Limiting & Tamper-Evident Audit Trail (`core/throttle.py`, `core/audit.py`, `core/audit_integrity.py`, `core/vault.py`)** — Active scans enforce rate limits; every decision is recorded in SHA-256 hash-chained `logs/audit.jsonl` with tamper verification (`--verify-audit`); secrets are stored in encrypted `.sayanox_vault.enc` and redacted from evidence artifacts.

## Implemented Features (46 Features — Phase 1 + Phase 2 v2 in `FEATURES.md`)

### Phase 1 Core (34 Features)
- **Core Intelligence:** Multi-Agent Orchestrator, Local LLM Integration (`llama.cpp`/Ollama/LM Studio), Small Model Optimization (`Qwen2.5-1.5B`), Context-Aware Memory, Dynamic YAML System Prompts, Self-Healing Error Recovery.
- **Dynamic Tool Management:** Platform-aware Auto-Dependency Installer, Tool Version Validator, Lightweight Fallbacks.
- **Reconnaissance & Validation:** Passive OSINT Validator (`Shodan`/`Censys`/`VirusTotal`), Subdomain Enumeration, Port & Service Fingerprinting, Tech Stack Detection, DNS History & Wayback Lookup, Safe PoC Generator, Automated CVE Mapper, WAF Bypass Simulation, Bounded Factory-Default Credential Audit (anti-stuffing), Context-Aware Directory Discovery.
- **Reporting & System:** Risk Scoring Engine, Redacted Evidence Capturer, Executive Summary Generator, Markdown Reports, JSON Export, Startup Health Check, Battery & Resource Monitor, Background Task Manager (`nohup`), Modular Plugin System, Cross-Platform Compatibility.

### Phase 2 Next-Gen Capabilities (12 New Features)
- **Interactive Mission Console (`--interactive`)** — Safety-first REPL for managing scope, missions, policy, prompts, findings, and reports (`core/repl.py`).
- **Target Profile & Session Manager (`--sessions`)** — Persistent per-target workspaces aggregating recon, findings, evidence, and notes (`core/session.py`).
- **TLS/SSL Certificate & Cipher Hygiene Auditor (`--tls-audit`)** — Pure stdlib TLS inspection flagging expired/expiring certs, self-signed certs, SANs, and TLS 1.0/1.1 (`recon/tls_audit.py`).
- **HTTP Security Header & Cookie Posture Auditor (`--http-audit`)** — Grades security headers (`HSTS`, `CSP`, `X-Frame-Options`, etc.), cookie flags (`Secure`/`HttpOnly`/`SameSite`), and version disclosure (`recon/http_audit.py`).
- **Safe CORS & Open Redirect Canary Checker (`--cors-audit`, `--open-redirect`)** — Benign `.invalid` Origin reflection/credentials check and non-following (`allow_redirects=False`) open redirect check (`vuln/cors_redirect_audit.py`).
- **Passive DNS & Email Security Auditor (`--dns-security`)** — Defensive SPF (`+all`/missing), DMARC (`p=none`/missing), and MX hygiene check (`vuln/dns_security_audit.py`).
- **Automated Full-Scope Authorized Assessment Pipeline (`--assess TARGET`)** — Safety-gated end-to-end assessment generating Markdown, JSON, and SARIF reports (`agents/assessment_pipeline.py`).
- **Local LLM Model Router & Offline Engine (`--models`, `--offline`)** — Auto-discovers local `llama.cpp`/Ollama/LM Studio models, tunes prompt tiers & token budgets, and works seamlessly offline (`core/model_router.py`).
- **Configurable Strict Policy Engine (`--policy`)** — YAML guardrails (`config/policy.yaml`) with non-weakenable safety invariants (`core/policy.py`).
- **Tamper-Evident Hash-Chained Audit Verifier (`--verify-audit`)** — SHA-256 hash-chained audit logs with integrity verification & compliance stats (`core/audit.py`, `core/audit_integrity.py`).
- **Findings Deduplication, Trend Diff & Remediation Roadmap (`--diff-baseline`)** — Canonical deduplication, baseline-vs-current diffing, and prioritized remediation roadmap (`reporting/finding_tracker.py`).
- **OASIS SARIF 2.1.0 Exporter & CI/CD Severity Gate (`--sarif`, `--fail-on-severity`)** — Exports SARIF 2.1.0 JSON and enforces exit-code gates (`reporting/sarif_export.py`).

## Usage Examples

```bash
# Startup health, strict policy, model discovery & audit integrity
python3 main.py --health --skip-llm-check
python3 main.py --policy --skip-llm-check
python3 main.py --models --skip-llm-check
python3 main.py --verify-audit --skip-llm-check

# Interactive safety-first console (REPL)
python3 main.py --interactive

# Full safety-gated authorized assessment (generates Markdown + JSON + SARIF)
python3 main.py --assess 127.0.0.1 --output-dir reports

# Defensive hygiene audits (authorized targets only)
python3 main.py --tls-audit example.com --authorized
python3 main.py --http-audit http://127.0.0.1
python3 main.py --cors-audit http://127.0.0.1
python3 main.py --open-redirect http://127.0.0.1 --param next
python3 main.py --dns-security example.com --authorized

# SARIF 2.1.0 export & CI/CD severity gate (exit code 2 if HIGH+ findings exist)
python3 main.py --sarif results.sarif --fail-on-severity HIGH --skip-llm-check
```

## Running Tests

```bash
pytest -v
```

## License

MIT – use responsibly and only on systems you own or have explicit written permission to test.
