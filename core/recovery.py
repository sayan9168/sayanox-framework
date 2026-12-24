"""
Sayanox Framework - Self-Healing Error Recovery
Automatic retry logic with exponential backoff for API timeouts,
and automated error classification + recovery planning for tool failures.
"""

from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional, Sequence, Tuple, TypeVar

from core.safety import is_safe

T = TypeVar("T")


@dataclass
class RecoveryPlan:
    """Diagnosed failure category and safe recovery strategy."""
    error_type: str  # "missing_tool", "timeout", "permission", "network", "llm_api", "unknown"
    can_recover: bool
    suggested_action: str
    retry_command: Optional[str] = None
    fallback_tool: Optional[str] = None


def retry_with_backoff(
    fn: Callable[[], T],
    retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 15.0,
    jitter: bool = True,
    retry_on: Tuple[type[BaseException], ...] = (Exception,),
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Tuple[Optional[T], Optional[BaseException], int]:
    """
    Execute `fn` with bounded exponential backoff + jitter.
    Returns (result, last_exception, attempts_made).
    """
    last_exc: Optional[BaseException] = None
    attempts = max(1, retries)
    for attempt in range(1, attempts + 1):
        try:
            return fn(), None, attempt
        except retry_on as exc:
            last_exc = exc
            if attempt < attempts:
                delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
                if jitter:
                    delay += random.uniform(0, min(0.5, delay * 0.25))
                sleep_fn(delay)
    return None, last_exc, attempts


def classify_tool_error(command: str, output: str) -> RecoveryPlan:
    """
    Inspect command failure output and determine a safe self-healing recovery action.
    """
    out = (output or "").lower()
    cmd = (command or "").strip()

    if "command not found" in out or "not found" in out and cmd and cmd.split()[0].lower() in out:
        missing_tool = _extract_missing_binary(cmd, out)
        fallback = suggest_lightweight_fallback(missing_tool) if missing_tool else None
        retry_cmd = _replace_primary_tool(cmd, fallback) if fallback else None
        if retry_cmd and not is_safe(retry_cmd):
            retry_cmd = None
        return RecoveryPlan(
            error_type="missing_tool",
            can_recover=bool(missing_tool),
            suggested_action=f"Install missing tool '{missing_tool}' or switch to lightweight fallback '{fallback}'."
            if missing_tool
            else "Install missing tool and retry.",
            retry_command=retry_cmd,
            fallback_tool=fallback,
        )

    if "[timeout]" in out or "timed out" in out or "timeout" in out:
        fallback = suggest_lightweight_fallback(cmd.split()[0]) if cmd else None
        return RecoveryPlan(
            error_type="timeout",
            can_recover=True,
            suggested_action="Reduce scope / switch to lighter scan flags or shorter timeout before retrying.",
            fallback_tool=fallback,
        )

    if "permission denied" in out or "operation not permitted" in out:
        return RecoveryPlan(
            error_type="permission",
            can_recover=True,
            suggested_action="Try unprivileged flags (e.g., TCP connect scan `-sT` instead of raw SYN `-sS`) or check Termux/root capabilities.",
            retry_command=_make_unprivileged_nmap(cmd),
        )

    if "connection refused" in out or "temporary failure in name resolution" in out or "network is unreachable" in out:
        return RecoveryPlan(
            error_type="network",
            can_recover=True,
            suggested_action="Verify target reachability, DNS resolution, and local service availability, then retry.",
        )

    if out.startswith("[error]"):
        return RecoveryPlan(
            error_type="llm_api",
            can_recover=True,
            suggested_action="Retry local LLM endpoint or switch to deterministic fallback logic.",
        )

    return RecoveryPlan(
        error_type="unknown",
        can_recover=False,
        suggested_action="Review command syntax and logs manually.",
    )


def _extract_missing_binary(command: str, output_lower: str) -> Optional[str]:
    m = re.search(r"([a-zA-Z0-9._-]+):\s*(?:command )?not found", output_lower)
    if m:
        return m.group(1)
    tokens = command.split()
    return tokens[0] if tokens else None


LIGHTWEIGHT_FALLBACKS = {
    "nmap": "rustscan",
    "rustscan": "masscan",
    "masscan": "nmap",
    "amass": "subfinder",
    "subfinder": "dnsx",
    "whatweb": "curl",
    "gobuster": "ffuf",
    "ffuf": "curl",
    "dig": "nslookup",
    "whois": "nslookup",
}


def suggest_lightweight_fallback(tool_name: str) -> Optional[str]:
    """Return a lighter alternative tool when primary tool fails or is missing."""
    if not tool_name:
        return None
    return LIGHTWEIGHT_FALLBACKS.get(tool_name.strip().lower())


def _replace_primary_tool(command: str, new_tool: str) -> Optional[str]:
    parts = command.split()
    if not parts:
        return None
    if parts[0].lower() == "sudo" and len(parts) > 1:
        parts[1] = new_tool
    else:
        parts[0] = new_tool
    return " ".join(parts)


def _make_unprivileged_nmap(command: str) -> Optional[str]:
    if not command or not command.lower().startswith("nmap "):
        return None
    # Replace raw SYN scan (-sS) with unprivileged TCP connect scan (-sT)
    replaced = re.sub(r"(^|\s)-sS(\s|$)", r"\1-sT\2", command)
    if "-sT" not in replaced:
        replaced = replaced.replace("nmap ", "nmap -sT ", 1)
    return replaced if is_safe(replaced) else None
