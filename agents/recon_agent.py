"""
Sayanox Framework - Recon Agent
Passive / safe reconnaissance only. Never exploits. Strict safety rules enforced.
"""

from __future__ import annotations

from typing import Callable, Optional

from core.llm_client import ask_ai
from core.llm_optimizer import build_small_model_command_prompt, extract_command_resilient
from core.memory import get_recent_lessons
from core.prompts import DEFAULT_PROMPT_MANAGER, PromptManager
from core.safety import is_safe
from core.utils import ensure_tool_installed


RECON_TOOLS = ["subfinder", "amass", "whois", "dnsx", "whatweb"]


def _load_prompt(prompt_manager: Optional[PromptManager] = None, small_model: bool = False) -> str:
    pm = prompt_manager or DEFAULT_PROMPT_MANAGER
    return pm.get(
        "recon_agent",
        small_model=small_model,
        default=(
            "You are SAYANOX RECON AGENT. ONLY use safe recon tools: subfinder, amass, whois, dnsx, whatweb. "
            "NEVER exploit. Raw bash commands only."
        ),
    )


def generate_command(
    mission: str,
    ask_fn: Optional[Callable[..., str]] = None,
    prompt_manager: Optional[PromptManager] = None,
    auto_install: bool = False,
    small_model: bool = True,
    memory_file: Optional[str] = None,
) -> str:
    """
    Generate a single safe recon command for the given mission.
    Uses small-model-optimized prompt engineering and strict safety validation.
    """
    if auto_install:
        for tool in RECON_TOOLS:
            ensure_tool_installed(tool, auto_install=True)

    system_prompt = _load_prompt(prompt_manager=prompt_manager, small_model=small_model)
    lessons = get_recent_lessons(3 if small_model else 5, memory_file=memory_file)

    if small_model:
        user_prompt = build_small_model_command_prompt(mission, RECON_TOOLS, lessons=lessons)
    else:
        lesson_text = ""
        if lessons:
            lesson_text = "\nRecent lessons (avoid repeating these mistakes):\n- " + "\n- ".join(lessons)
        user_prompt = f"Mission: {mission}\n{lesson_text}\nOutput one raw bash command only."

    caller = ask_fn if ask_fn is not None else ask_ai
    raw = caller(user_prompt, system_prompt=system_prompt, temp=0.1, max_tokens=128)
    cmd = extract_command_resilient(raw, allowed_tools=RECON_TOOLS if small_model else None)

    # Retry once without strict tool filter if model gave a valid safe recon command
    if not cmd and not (raw or "").startswith("[ERROR]"):
        cmd = extract_command_resilient(raw, allowed_tools=None)

    if not is_safe(cmd):
        if cmd:
            print(f"[RECON] Blocked unsafe command: {cmd}")
        return ""

    return cmd
