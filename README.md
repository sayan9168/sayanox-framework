# Sayanox Framework

**Autonomous Multi-Agent Cybersecurity Platform powered by Local LLMs & llama.cpp API.**

Sayanox is a lightweight, safety-first multi-agent system designed to run fully offline against a local OpenAI-compatible LLM (`llama.cpp`, Ollama, LM Studio, etc.) across **Termux**, **Kali NetHunter**, and **standard Linux**.

## Strict Safety & Security Rules (Non-Negotiable)

Every feature in Sayanox strictly enforces these rules in code, prompts, and CLI execution:

1. **Hardcoded Blocklist (`core/safety.py`)** — Non-bypassable rejection of destructive commands (`rm -rf`, `mkfs`, `dd`, `shutdown`, `reboot`, `format`, fork bombs, pipe-to-shell), destructive SQL / `sqlmap --drop-*`/`--os-shell`, reverse shells, DoS floods, and brute-force/credential stuffing tools (`hydra`, `medusa`, `--brute`, wordlist stuffing).
2. **Authorized Target Scope Guard (`core/safety.py`)** — Strict target validation blocks shell injection and unspecified addresses (`0.0.0.0`); active testing against external targets requires explicit `--authorized` confirmation and respects strict `--scope` allowlists.
3. **Human-in-the-Loop Approval (`y/n/review`) (`core/safety.py`)** — Every active command requires operator approval with full safety inspection (`y` / `n` / `review`). Non-interactive mode **always auto-rejects** active command execution.
4. **Safe Non-Destructive PoC & No Credential Stuffing** — PoC probes (`SQLi`, `XSS`, `RCE`) are strictly benign canary checks. Default credential exposure audits are strictly bounded to at most 2 factory-default pairs with lockout protection, HITL approval, and **zero** credential stuffing or brute-forcing.
5. **Rate Limiting & Throttling (`core/throttle.py`)** — Active scans enforce minimum delays and bounded concurrency to prevent IP bans and accidental overload.
6. **Immutable Audit Logging & Secret Vault (`core/audit.py`, `core/vault.py`)** — Every proposed command, safety verdict, HITL decision, and outcome is logged to `logs/audit.jsonl`. Secrets are stored via env vars, `.env`, or encrypted `.sayanox_vault.enc` and automatically redacted from evidence artifacts.

## Implemented Features (All 34 Roadmap Features in `FEATURES.md`)

- **Core Intelligence & Architecture:** Multi-Agent Orchestrator, Local LLM Integration (`llama.cpp`/Ollama/LM Studio), Small Model Optimization (`Qwen2.5-1.5B` friendly), Context-Aware Persistent Memory, Dynamic YAML System Prompts, Self-Healing Error Recovery.
- **Dynamic Tool Management:** Auto-Dependency Installer (`pkg`/`apt`/`pip`/`git`), Tool Version Validator, Lightweight Fallbacks (`rustscan`/`masscan`/built-in Python fallbacks).
- **Advanced Reconnaissance (OSINT):** Passive OSINT Validator (`Shodan`, `Censys`, `VirusTotal`), Multi-threaded Subdomain Enumeration Engine, Port & Service Fingerprinting, Technology Stack Detection (`whatweb` + Wappalyzer rules), DNS History & Wayback Archive Lookup.
- **Authorized Vulnerability Validation:** Safe PoC Generator (`SQLi`, `XSS`, `RCE` non-destructive canaries), Automated CVE Mapper (local DB + optional NVD API), WAF Bypass Simulation (benign canary probes), Bounded Factory-Default Credential Exposure Audit (anti-stuffing), Context-Aware Rate-Limited Directory Discovery.
- **Reporting & Analysis:** CVSS-like Risk Scoring Engine, Evidence Screenshotter & Artifact Capturer, Non-Technical Executive Summary Generator, Automated Markdown Reports, Schema-Versioned JSON Export/Import.
- **System & Performance:** Startup Health Check, Battery & Resource Monitor, Background Task Manager (`nohup`), Modular Plugin System (`plugins/`), Cross-Platform Compatibility (`Termux` / `Kali NetHunter` / Linux).

## Architecture

```text
main.py
 ├── core/
 │    ├── orchestrator.py     # Multi-Agent Orchestrator + strict HITL/safety pipeline
 │    ├── llm_client.py       # Local llama.cpp / Ollama / LM Studio client
 │    ├── llm_optimizer.py    # Small-model (Qwen2.5-1.5B) prompt & output optimizer
 │    ├── prompts.py          # Dynamic YAML system prompt manager
 │    ├── memory.py           # Context-aware persistent memory & lessons
 │    ├── recovery.py         # Self-healing API retry & tool failure recovery
 │    ├── safety.py           # Hardcoded blocklist, scope guard, HITL (y/n/review)
 │    ├── throttle.py         # Thread-safe rate limiting & throttling
 │    ├── vault.py            # Secure credential vault (env / .env / encrypted vault)
 │    ├── audit.py            # Append-only structured JSONL audit logging
 │    ├── tool_manager.py     # Auto-installer, version validator, lightweight fallbacks
 │    ├── health.py           # Startup health check (LLM, safety, audit, resources)
 │    ├── system_monitor.py   # CPU / RAM / Battery monitor & pause guard
 │    ├── background_tasks.py # Background scan manager with nohup support
 │    ├── plugin_manager.py   # Modular agent & tool plugin loader
 │    └── platform_compat.py  # Termux, Kali NetHunter & standard Linux adapter
 ├── agents/
 │    ├── recon_agent.py      # Passive / safe recon specialist
 │    ├── exploit_agent.py    # Authorized safe PoC specialist
 │    └── report_agent.py     # Executive summary & structured Markdown reporting
 ├── recon/
 │    ├── subdomain_enum.py   # Multi-threaded subfinder/amass/dnsx enumeration
 │    ├── port_scanner.py     # Intelligent nmap/rustscan + bounded TCP fingerprinting
 │    ├── tech_detect.py      # whatweb + built-in Wappalyzer HTTP tech detection
 │    ├── dns_archive.py      # Live DNS, local DNS history diffs, Wayback archive lookup
 │    └── osint_validator.py  # Shodan / Censys / VirusTotal cross-referencing
 ├── vuln/
 │    ├── poc_generator.py    # Non-destructive SQLi / XSS / RCE canary PoCs
 │    ├── cve_mapper.py       # Offline local CVE DB + optional NVD mapper
 │    ├── waf_simulator.py    # Benign canary WAF rule posture tester
 │    ├── default_creds.py    # Bounded factory-default exposure audit (anti-stuffing)
 │    └── dir_bruteforce.py   # Context-aware rate-limited directory discovery
 ├── reporting/
 │    ├── risk_scorer.py      # CVSS-like risk & severity scoring engine
 │    ├── evidence_capture.py # Redacted terminal & webpage snapshot capturer
 │    ├── executive_summary.py# Non-technical stakeholder summary generator
 │    ├── markdown_report.py  # Professional Markdown report builder
 │    └── json_export.py      # Schema-versioned JSON export / import
 ├── plugins/
 │    └── safe_robots_check.py# Example modular agent & tool plugin
 └── config/
      ├── prompts.yaml       # Dynamic YAML system prompts (standard + small model)
      └── cve_db.json        # Offline-first local CVE database
```

## Requirements & Setup

- Python 3.8+ (compatible with Termux, Kali NetHunter, and standard Linux)
- Core dependencies: `requests`, `PyYAML`

```bash
pip3 install -r requirements.txt
```

Optional dependencies (auto-detected with stdlib fallbacks):
- `psutil` — enhanced CPU/RAM/battery monitoring
- `cryptography` — Fernet encryption backend for `.sayanox_vault.enc`
- `pytest` — run the automated test suite

## Usage Examples

```bash
# Full startup health check (LLM, safety rules, audit log, platform, resources)
python3 main.py --health --skip-llm-check

# Run an AI-assisted mission (requires local llama.cpp on http://127.0.0.1:8080)
python3 main.py "enumerate subdomains of example.com" --authorized

# Authorized reconnaissance
python3 main.py --subdomains example.com --authorized
python3 main.py --ports 127.0.0.1
python3 main.py --tech http://127.0.0.1
python3 main.py --dns-archive example.com --authorized
python3 main.py --osint-validate 127.0.0.1

# Authorized safe vulnerability validation & mapping
python3 main.py --safe-poc sqli --target 127.0.0.1 --param id
python3 main.py --cve-map "openssh 8.9"
python3 main.py --waf-sim http://127.0.0.1
python3 main.py --dir-discover http://127.0.0.1
python3 main.py --default-creds 127.0.0.1 --services http

# Reporting, plugins, audit & tool health
python3 main.py --tools-check recon
python3 main.py --resources
python3 main.py --plugins
python3 main.py --audit-log
python3 main.py --report-md report.md
python3 main.py --export-findings --export-json findings.json
```

## Running Tests

```bash
pytest -v
```

## License

MIT – use responsibly and only on systems you own or have explicit written permission to test.
