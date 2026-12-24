# 🚀 Sayanox Framework: Feature Roadmap

## 🧠 Core Intelligence & Architecture
- [ ] **Multi-Agent Orchestrator:** Autonomous routing of tasks to specialized agents (Recon, Exploit, Report).
- [ ] **Local LLM Integration:** Seamless connection with `llama.cpp` OpenAI-compatible API (`http://127.0.0.1:8080`).
- [ ] **Small Model Optimization:** Prompt engineering tailored for resource-constrained models like Qwen2.5-1.5B.
- [ ] **Context-Aware Memory:** Persistent storage of "Lessons Learned" to prevent repeating mistakes across sessions.
- [ ] **Dynamic System Prompts:** YAML-based configuration for easy prompt updates without code changes.
- [ ] **Self-Healing Error Recovery:** Automatic retry logic and fallback mechanisms for API timeouts or tool failures.

## 🛠️ Dynamic Tool Management
- [ ] **Auto-Dependency Installer:** Checks for required tools (`subfinder`, `nmap`, etc.) and installs them via `apt`, `pip`, or `git` if missing.
- [ ] **Tool Version Validator:** Ensures installed tools are up-to-date and compatible with current missions.
- [ ] **Lightweight Fallbacks:** Switches to lighter alternatives (e.g., `masscan` instead of `nmap`) if primary tools fail or are too heavy.

## 🕵️ Advanced Reconnaissance (OSINT)
- [ ] **Passive OSINT Validator:** Cross-references findings with Shodan, Censys, and VirusTotal APIs to reduce false positives.
- [ ] **Subdomain Enumeration Engine:** Multi-threaded subdomain discovery using `subfinder`, `amass`, and `dnsx`.
- [ ] **Port & Service Fingerprinting:** Intelligent port scanning with service version detection using `nmap` and `rustscan`.
- [ ] **Technology Stack Detection:** Identifies web technologies (CMS, frameworks) using `whatweb` or `wappalyzer` logic.
- [ ] **DNS History & Archive Lookup:** Retrieves historical DNS records and archived URLs for deeper reconnaissance.

## 💥 Vulnerability Validation & Exploitation
- [ ] **Safe PoC Generator:** Generates non-destructive Proof-of-Concept payloads for SQLi, XSS, and RCE.
- [ ] **Automated CVE Mapper:** Maps open services to known CVEs using local databases or lightweight API calls.
- [ ] **WAF Bypass Simulation:** Tests basic Web Application Firewall rules using encoded payloads and header manipulation.
- [ ] **Credential Stuffing Checker:** Safely checks for default credentials on common services (SSH, FTP, HTTP).
- [ ] **Directory Bruteforcing:** Intelligent path discovery using `gobuster` or `ffuf` with context-aware wordlists.

## 📊 Reporting & Analysis
- [ ] **Automated Markdown Reports:** Generates professional reports with Severity, Evidence, and Remediation steps.
- [ ] **Evidence Screenshotter:** Captures terminal output or webpage snapshots as proof of vulnerability.
- [ ] **Risk Scoring Engine:** Assigns CVSS-like scores to findings based on impact and exploitability.
- [ ] **Executive Summary Generator:** Creates high-level summaries for non-technical stakeholders.
- [ ] **JSON Export Support:** Exports raw findings in JSON format for integration with other security tools.

## 🛡️ Safety & Security Protocols
- [ ] **Hardcoded Blocklist:** Prevents execution of destructive commands (`rm -rf`, `mkfs`, `dd`, `shutdown`).
- [ ] **Human-in-the-Loop Approval:** Requires user confirmation (`y/n/review`) before executing any active command.
- [ ] **Rate Limiting & Throttling:** Prevents IP bans by adding delays between active scanning requests.
- [ ] **Secure Credential Vault:** Manages API keys and passwords using environment variables or encrypted `.env` files.
- [ ] **Audit Logging:** Records every command executed and its outcome for post-mission analysis.

## ⚙️ System & Performance
- [ ] **Startup Health Check:** Verifies `llama.cpp` API availability before starting any mission.
- [ ] **Battery & Resource Monitor:** Monitors CPU/RAM usage and pauses missions if thresholds are exceeded.
- [ ] **Background Task Manager:** Runs long-running scans in the background with `nohup` support.
- [ ] **Modular Plugin System:** Allows easy addition of new agents or tools without modifying core code.
- [ ] **Cross-Platform Compatibility:** Designed for Termux, Kali NetHunter, and standard Linux environments.
