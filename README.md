# Sayanox Framework

**Autonomous Multi-Agent Cybersecurity Platform powered by Local LLMs & llama.cpp API.**

Sayanox is a lightweight, safety-first multi-agent system designed to run fully offline against a local OpenAI-compatible LLM (llama.cpp, Ollama, LM Studio, etc.).

## Features

- **Dynamic Tool Installer** – Automatically detects missing tools (`subfinder`, `amass`, `nmap`, …) and attempts installation via `apt` / `pip` / `git`.
- **Self-Learning Memory** – Persists lessons learned in `.sayanox_memory.json` so the same mistakes are not repeated.
- **Multi-Agent Routing** – Classifies every mission as `recon`, `exploit`, or `report` and dispatches to the correct specialist agent.
- **Safety Blocklist** – Hard-coded rejection of destructive commands (`rm -rf`, `mkfs`, `dd`, `shutdown`, …).
- **Human-in-the-Loop** – Every command is shown and must be approved (`y/n`) before execution.
- **Local-First** – All inference targets `http://127.0.0.1:8080`. No cloud API keys required.

## Architecture

```
main.py
 ├── core/
 │    ├── llm_client.py   # Retry + timeout aware client
 │    ├── utils.py        # clean_command, is_safe, ensure_tool_installed
 │    └── memory.py       # Session memory & lessons
 ├── agents/
 │    ├── recon_agent.py  # subfinder / amass / whois / dnsx
 │    ├── exploit_agent.py# nmap / sqlmap / nikto (safe PoC only)
 │    └── report_agent.py # 3-bullet executive summary
 └── config/
      └── prompts.yaml    # All system prompts (easy to edit)
```

## Requirements

- Python 3.8+
- `requests`, `PyYAML`
- A running local LLM server on port **8080** that implements the OpenAI chat completions API.

```bash
pip3 install requests pyyaml
```

## Installation (Termux / NetHunter / Linux)

```bash
# 1. Clone
git clone https://github.com/sayan9168/sayanox-framework.git
cd sayanox-framework

# 2. Install Python deps
pip3 install requests pyyaml

# 3. Start your local LLM (example with llama.cpp)
# ./llama-server -m /path/to/model.gguf --port 8080 --host 127.0.0.1

# 4. Run a mission
python3 main.py "enumerate subdomains of example.com"
```

### Termux notes

```bash
pkg update && pkg install python git
pip install requests pyyaml
# For some recon tools you may need root or additional packages
```

## Usage

```bash
python3 main.py "recon example.com"
python3 main.py "quick nmap scan of 192.168.1.1"
python3 main.py "write a report of the last mission"
```

The framework will:

1. Health-check the local LLM.
2. Classify the mission.
3. Generate a single command.
4. Ask for your approval.
5. Execute (if approved) and store the result + lessons in memory.

## Safety

- Commands containing any of the following patterns are **always blocked**:
  `rm -rf`, `mkfs`, `dd`, `shutdown`, `reboot`, `format`
- Exploit agent is restricted to safe Proof-of-Concept usage only.
- You remain the final decision maker via the approval prompt.

## License

MIT – use responsibly and only on systems you own or have explicit permission to test.

---

Built with ❤️ for the Sayanox ecosystem.
