"""
Sayanox Framework - Utility helpers
Command cleaning, strict safety checks, and cross-platform dynamic tool installation.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from typing import List, Optional

from core.platform_compat import build_pkg_install_cmd, detect_platform, resolve_tool_path
from core.safety import (
    BLOCKLIST,
    ApprovalDecision,
    SafetyVerdict,
    check_command_safety,
    check_target_authorization,
    human_in_the_loop_approve,
    is_safe,
    validate_target,
)


KNOWN_TOOL_REPOS = {
    "subfinder": "https://github.com/projectdiscovery/subfinder.git",
    "amass": "https://github.com/owasp-amass/amass.git",
    "dnsx": "https://github.com/projectdiscovery/dnsx.git",
    "httpx": "https://github.com/projectdiscovery/httpx.git",
    "nuclei": "https://github.com/projectdiscovery/nuclei.git",
    "rustscan": "https://github.com/RustScan/RustScan.git",
    "ffuf": "https://github.com/ffuf/ffuf.git",
}


def clean_command(raw_text: str) -> str:
    """
    Strip markdown fences, backticks, prompt prefixes, and extra whitespace.
    Returns only the first valid bash command line (never returns an LLM error string as a command).
    """
    if not raw_text:
        return ""

    text = raw_text.strip()

    # Never turn LLM error messages into executable shell commands!
    if text.startswith("[ERROR]") or text.startswith("[LLM_ERROR]"):
        return ""

    # Remove ```bash ... ``` or ``` ... ``` blocks
    text = re.sub(r"```(?:bash|sh|shell|zsh)?\s*\n?", "", text, flags=re.IGNORECASE)
    text = re.sub(r"```", "", text)

    # Remove single backticks
    text = text.replace("`", "")

    # Remove common small-model leading prefixes like "Command:" or "$ "
    cleaned_lines: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^(?:command|cmd|bash)\s*:\s*", "", line, flags=re.IGNORECASE)
        line = re.sub(r"^\$\s+", "", line)
        if not line or line.startswith("#"):
            continue
        # Stop at first explanation-looking line
        if line.lower().startswith(("note:", "warning:", "this command", "explanation", "here is", "here's")):
            break
        cleaned_lines.append(line)

    if cleaned_lines:
        return cleaned_lines[0].strip()

    cleaned = " ".join(text.split())
    return cleaned.split("\n")[0].strip() if cleaned else ""


def ensure_tool_installed(
    tool_name: str,
    auto_install: bool = True,
    timeout: int = 120,
) -> bool:
    """
    Check if a tool is available on PATH or Sayanox's local bin directory.
    If missing and auto_install=True, attempt platform-aware installation (Termux pkg / apt / pip3 / git+go).
    Returns True if the tool is ready to use.
    """
    if not tool_name or not tool_name.strip():
        return False

    tool = tool_name.strip().split()[0]  # take binary name only
    if not re.match(r"^[a-zA-Z0-9._-]+$", tool):
        return False

    # Already present?
    if resolve_tool_path(tool):
        print(f"[UTILS] Tool '{tool}' already installed.")
        return True

    if not auto_install:
        return False

    plat = detect_platform()
    print(f"[UTILS] Tool '{tool}' not found on {plat.distro}. Attempting installation...")

    # 1. Platform package manager (pkg on Termux, apt/apt-get on Kali/Debian Linux)
    pkg_cmd = build_pkg_install_cmd(tool, plat)
    if pkg_cmd:
        try:
            result = subprocess.run(
                pkg_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if result.returncode == 0 and resolve_tool_path(tool):
                print(f"[UTILS] Successfully installed '{tool}' via {pkg_cmd[0]}.")
                return True
        except Exception as e:
            print(f"[UTILS] {pkg_cmd[0]} install failed: {e}")

    # 2. pip3
    pip_exe = "pip" if plat.is_termux and not resolve_tool_path("pip3") else "pip3"
    if resolve_tool_path(pip_exe):
        try:
            result = subprocess.run(
                [pip_exe, "install", tool],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if result.returncode == 0 and resolve_tool_path(tool):
                print(f"[UTILS] Successfully installed '{tool}' via {pip_exe}.")
                return True
        except Exception as e:
            print(f"[UTILS] {pip_exe} install failed: {e}")

    # 3. Simple git clone + go install fallback for known recon tools
    if tool in KNOWN_TOOL_REPOS:
        try:
            target = os.path.join("/tmp", f"sayanox_{tool}")
            if not os.path.exists(target):
                subprocess.run(
                    ["git", "clone", "--depth", "1", KNOWN_TOOL_REPOS[tool], target],
                    capture_output=True,
                    timeout=180,
                )
            if resolve_tool_path("go"):
                subprocess.run(
                    ["go", "install", "./..."],
                    cwd=target,
                    capture_output=True,
                    timeout=180,
                )
            if resolve_tool_path(tool):
                print(f"[UTILS] Tool '{tool}' available after git clone.")
                return True
        except Exception as e:
            print(f"[UTILS] git clone fallback failed: {e}")

    print(f"[UTILS] Could not install '{tool}'. Continuing anyway.")
    return False


__all__ = [
    "BLOCKLIST",
    "ApprovalDecision",
    "SafetyVerdict",
    "check_command_safety",
    "check_target_authorization",
    "clean_command",
    "ensure_tool_installed",
    "human_in_the_loop_approve",
    "is_safe",
    "validate_target",
]
