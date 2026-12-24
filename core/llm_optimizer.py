"""
Sayanox Framework - Small Model Optimization Layer
Prompt engineering, token-budgeted context compaction, and resilient output parsing
tailored for resource-constrained local models such as Qwen2.5-1.5B, TinyLlama, Phi-3-mini, etc.
"""

from __future__ import annotations

import re
from typing import List, Optional, Sequence

from core.utils import clean_command


ERROR_PREFIXES = ("[ERROR]", "[LLM_ERROR]", "error:", "traceback")


def estimate_tokens(text: str) -> int:
    """Rough token estimate (~4 chars per token) suitable for lightweight local models."""
    if not text:
        return 0
    return max(1, len(text) // 4)


def is_small_model_name(model_name: str) -> bool:
    """Detect whether a model name indicates a resource-constrained small model (<=3B)."""
    if not model_name:
        return True  # Default conservative assumption for local-first Termux/NetHunter setups
    lower = model_name.lower()
    small_markers = ("0.5b", "1b", "1.5b", "2b", "3b", "tiny", "mini", "small", "qwen2.5-1.5b")
    return any(m in lower for m in small_markers)


def compact_text(text: str, max_chars: int = 1200) -> str:
    """Compress verbose logs/outputs so small-context local models don't overflow."""
    if not text:
        return ""
    cleaned = re.sub(r"\n{3,}", "\n\n", text.strip())
    if len(cleaned) <= max_chars:
        return cleaned
    head_len = int(max_chars * 0.7)
    tail_len = max_chars - head_len - 20
    return cleaned[:head_len].rstrip() + "\n...[truncated]...\n" + cleaned[-tail_len:].lstrip()


def format_lessons_for_small_model(lessons: Sequence[str], max_lessons: int = 3, max_chars: int = 400) -> str:
    """Format recent lessons concisely for small-model context windows."""
    if not lessons:
        return ""
    recent = list(lessons)[-max_lessons:]
    lines = ["Avoid past mistakes:"]
    total = len(lines[0])
    for item in recent:
        short = compact_text(str(item).replace("\n", " "), max_chars=120)
        if total + len(short) + 3 > max_chars:
            break
        lines.append(f"- {short}")
        total += len(short) + 3
    return "\n".join(lines) if len(lines) > 1 else ""


def build_small_model_command_prompt(
    mission: str,
    allowed_tools: Sequence[str],
    lessons: Optional[Sequence[str]] = None,
) -> str:
    """
    Construct a tight, high-signal prompt tailored for small models (e.g., Qwen2.5-1.5B)
    to reliably emit a single safe shell command.
    """
    tools_str = ", ".join(allowed_tools)
    parts = [
        f"Allowed tools: {tools_str}",
        f"Mission: {compact_text(mission, max_chars=400)}",
    ]
    lesson_block = format_lessons_for_small_model(lessons or [])
    if lesson_block:
        parts.append(lesson_block)
    parts.append("Reply with ONLY ONE raw bash command line. No quotes, no markdown, no explanation.")
    return "\n".join(parts)


def extract_command_resilient(raw_output: str, allowed_tools: Optional[Sequence[str]] = None) -> str:
    """
    Resiliently extract a single command from small-model output.
    Rejects error messages, conversational refusals, and disallowed tools if an allowlist is provided.
    """
    if not raw_output or not raw_output.strip():
        return ""
    stripped = raw_output.strip()
    if stripped.lower().startswith(ERROR_PREFIXES):
        return ""

    cmd = clean_command(stripped)
    if not cmd:
        return ""

    # Reject natural-language refusals or prose masquerading as a command
    lower = cmd.lower()
    if any(lower.startswith(p) for p in ("sorry", "i cannot", "i can't", "as an ai", "to perform")):
        return ""

    if allowed_tools:
        first_token = cmd.split()[0].lower()
        if first_token == "sudo" and len(cmd.split()) > 1:
            first_token = cmd.split()[1].lower()
        allowed_set = {t.lower() for t in allowed_tools}
        if first_token not in allowed_set:
            return ""

    return cmd


def heuristic_route_mission(mission: str) -> str:
    """
    Deterministic lightweight mission classifier used as a reliable complement/fallback
    to small local LLMs so routing remains accurate even on 1.5B models or transient errors.
    """
    text = (mission or "").lower()
    report_kw = ("report", "summary", "summarize", "export json", "markdown report", "executive summary", "findings report")
    exploit_kw = (
        "exploit", "vuln", "vulnerability", "cve", "poc", "sqli", "xss", "rce",
        "waf", "default cred", "credential check", "directory brute", "dirbust",
        "path discovery", "validate vuln", "nikto", "sqlmap",
    )
    recon_kw = (
        "recon", "subdomain", "enumerate", "dns", "whois", "osint", "shodan",
        "censys", "virustotal", "port", "scan", "fingerprint", "tech stack",
        "whatweb", "nmap", "archive", "wayback", "subfinder", "amass",
    )
    if any(k in text for k in report_kw):
        return "report"
    if any(k in text for k in exploit_kw):
        return "exploit"
    if any(k in text for k in recon_kw):
        return "recon"
    return "recon"
