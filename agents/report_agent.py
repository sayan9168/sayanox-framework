"""
Sayanox Framework - Report Agent
Text-only analysis. No command execution.
"""

import json
import yaml
import os
from typing import List, Dict, Any
from core.llm_client import ask_ai


def _load_prompt() -> str:
    path = os.path.join(os.path.dirname(__file__), "..", "config", "prompts.yaml")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            return data.get("report_agent", "").strip()
    except Exception:
        return (
            "You are SAYANOX REPORT AGENT. Analyze the provided mission history (JSON). "
            "Produce a professional 3-bullet-point executive summary."
        )


def generate_report(history: List[Dict[str, Any]], mission: str = "") -> str:
    """
    Analyze JSON history and return a professional 3-bullet-point report.
    """
    system_prompt = _load_prompt()
    history_json = json.dumps(history, indent=2, ensure_ascii=False)

    user_prompt = (
        f"Mission: {mission}\n\n"
        f"History:\n{history_json}\n\n"
        "Write exactly 3 professional bullet points summarizing findings, "
        "risk level, and recommended next steps."
    )

    report = ask_ai(user_prompt, system_prompt=system_prompt, temp=0.3)
    return report.strip()
