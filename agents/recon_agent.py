"""
Sayanox Framework - Recon Agent
Passive / active reconnaissance only. Never exploits.
"""

import yaml
import os
from core.llm_client import ask_ai
from core.utils import clean_command, is_safe, ensure_tool_installed
from core.memory import get_recent_lessons


def _load_prompt() -> str:
    path = os.path.join(os.path.dirname(__file__), "..", "config", "prompts.yaml")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            return data.get("recon_agent", "").strip()
    except Exception:
        return (
            "You are SAYANOX RECON AGENT. ONLY use subfinder, amass, whois, dnsx. "
            "NEVER exploit. Raw bash commands only. If tool missing, install it first."
        )


def generate_command(mission: str) -> str:
    """
    Generate a single safe recon command for the given mission.
    Calls ensure_tool_installed for common recon tools before asking the model.
    """
    # Pre-install common tools (best effort)
    for tool in ["subfinder", "amass", "whois", "dnsx"]:
        ensure_tool_installed(tool)

    system_prompt = _load_prompt()
    lessons = get_recent_lessons(5)
    lesson_text = ""
    if lessons:
        lesson_text = "\nRecent lessons (avoid repeating these mistakes):\n- " + "\n- ".join(lessons)

    user_prompt = f"Mission: {mission}\n{lesson_text}\nOutput one raw bash command only."

    raw = ask_ai(user_prompt, system_prompt=system_prompt, temp=0.1)
    cmd = clean_command(raw)

    if not is_safe(cmd):
        print(f"[RECON] Blocked unsafe command: {cmd}")
        return ""

    return cmd
