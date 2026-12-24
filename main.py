#!/usr/bin/env python3
"""
Sayanox Framework - Entry Point
Autonomous Multi-Agent Cybersecurity Platform powered by Local LLMs.
"""

import sys
import subprocess
import argparse
from typing import List, Dict, Any

from core.llm_client import ask_ai, health_check
from core.utils import is_safe
from core.memory import learn_from_session, get_recent_lessons
from agents.recon_agent import generate_command as recon_cmd
from agents.exploit_agent import generate_command as exploit_cmd
from agents.report_agent import generate_report


def classify_mission(mission: str) -> str:
    """Route the user mission to recon / exploit / report."""
    system = (
        "Classify the user mission into exactly one category: recon, exploit, or report. "
        "Reply with only the single word."
    )
    result = ask_ai(mission, system_prompt=system, temp=0.0).lower().strip()
    if "exploit" in result:
        return "exploit"
    if "report" in result:
        return "report"
    return "recon"


def execute_command(cmd: str) -> str:
    """Run an approved command and capture output."""
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        out = result.stdout or ""
        err = result.stderr or ""
        return (out + "\n" + err).strip() or "(no output)"
    except subprocess.TimeoutExpired:
        return "[TIMEOUT] Command exceeded 180 seconds"
    except Exception as e:
        return f"[ERROR] {e}"


def human_in_the_loop(cmd: str) -> bool:
    """Show command and ask for approval."""
    print("\n" + "=" * 60)
    print("[PROPOSED COMMAND]")
    print(cmd)
    print("=" * 60)
    try:
        answer = input("Approve? (y/n): ").strip().lower()
        return answer in ("y", "yes")
    except EOFError:
        # Non-interactive environment
        print("[WARN] Non-interactive mode – auto-rejecting.")
        return False


def run_mission(mission: str) -> None:
    """Main mission loop with human-in-the-loop and memory."""
    print(f"\n[SAYANOX] Mission received: {mission}")

    category = classify_mission(mission)
    print(f"[SAYANOX] Routed to: {category.upper()} agent")

    history: List[Dict[str, Any]] = []

    if category == "report":
        # Report agent needs previous history; for a fresh run we use empty
        report = generate_report(history, mission)
        print("\n[REPORT]")
        print(report)
        learn_from_session(mission, history)
        return

    # Generate one command
    if category == "exploit":
        cmd = exploit_cmd(mission)
    else:
        cmd = recon_cmd(mission)

    if not cmd:
        print("[SAYANOX] No safe command generated. Aborting.")
        return

    if not is_safe(cmd):
        print("[SAYANOX] Command failed safety check. Aborting.")
        return

    approved = human_in_the_loop(cmd)
    entry = {
        "command": cmd,
        "approved": approved,
        "output": "",
    }

    if approved:
        print("[SAYANOX] Executing...")
        output = execute_command(cmd)
        entry["output"] = output
        print("\n[OUTPUT]")
        print(output[:2000] + ("..." if len(output) > 2000 else ""))
    else:
        print("[SAYANOX] Command rejected by user.")

    history.append(entry)
    learn_from_session(mission, history)
    print("\n[SAYANOX] Mission complete. Memory updated.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sayanox Framework – Autonomous Multi-Agent Cybersecurity Platform"
    )
    parser.add_argument(
        "mission",
        nargs="?",
        help='Mission description, e.g. "enumerate subdomains of example.com"',
    )
    args = parser.parse_args()

    print("=" * 60)
    print("  SAYANOX FRAMEWORK")
    print("  Local LLM Multi-Agent Cybersecurity Platform")
    print("=" * 60)

    # Startup health check
    print("[HEALTH] Checking local LLM at http://127.0.0.1:8080 ...")
    if not health_check():
        print(
            "\n[ERROR] Local LLM server is not reachable at "
            "http://127.0.0.1:8080/v1/models\n"
            "Start llama.cpp server (or compatible OpenAI-compatible server) first.\n"
            "Example:\n"
            "  ./llama-server -m model.gguf --port 8080\n"
        )
        sys.exit(1)
    print("[HEALTH] LLM server is online.")

    if not args.mission:
        print("\nUsage: python3 main.py \"your mission here\"")
        print('Example: python3 main.py "recon example.com subdomains"')
        sys.exit(0)

    run_mission(args.mission)


if __name__ == "__main__":
    main()
