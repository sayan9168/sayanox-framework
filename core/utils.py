"""
Sayanox Framework - Utility helpers
Command cleaning, safety checks, and dynamic tool installation.
"""

import re
import subprocess
import shutil
import os
from typing import Optional


BLOCKLIST = [
    "rm -rf",
    "mkfs",
    "dd ",
    "dd\t",
    "shutdown",
    "reboot",
    "format",
    "rm -fr",
    "rm -r /",
    ":(){:|:&};:",
]


def clean_command(raw_text: str) -> str:
    """
    Strip markdown fences, backticks and extra whitespace.
    Returns only the first valid bash command line.
    """
    if not raw_text:
        return ""

    text = raw_text.strip()

    # Remove ```bash ... ``` or ``` ... ``` blocks
    text = re.sub(r"```(?:bash|sh|shell)?\s*\n?", "", text, flags=re.IGNORECASE)
    text = re.sub(r"```", "", text)

    # Remove single backticks
    text = text.replace("`", "")

    # Split into lines and take the first non-empty, non-comment line
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Stop at first explanation-looking line
        if line.lower().startswith(("note:", "warning:", "this command", "explanation")):
            break
        return line

    # Fallback: return first non-empty cleaned line
    cleaned = " ".join(text.split())
    return cleaned.split("\n")[0].strip() if cleaned else ""


def is_safe(command: str) -> bool:
    """
    Return False if the command contains any blocked destructive pattern.
    """
    if not command:
        return False
    cmd_lower = command.lower()
    for blocked in BLOCKLIST:
        if blocked in cmd_lower:
            return False
    return True


def ensure_tool_installed(tool_name: str) -> bool:
    """
    Check if a tool is available on PATH.
    If missing, attempt installation via apt, then pip3, then git clone fallback.
    Returns True if the tool is ready to use.
    """
    if not tool_name or not tool_name.strip():
        return False

    tool = tool_name.strip().split()[0]  # take binary name only

    # Already present?
    if shutil.which(tool):
        print(f"[UTILS] Tool '{tool}' already installed.")
        return True

    print(f"[UTILS] Tool '{tool}' not found. Attempting installation...")

    # 1. apt (common on Debian/Termux/NetHunter)
    try:
        result = subprocess.run(
            ["sudo", "apt", "install", "-y", tool],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode == 0 and shutil.which(tool):
            print(f"[UTILS] Successfully installed '{tool}' via apt.")
            return True
    except Exception as e:
        print(f"[UTILS] apt install failed: {e}")

    # 2. pip3
    try:
        result = subprocess.run(
            ["pip3", "install", tool],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode == 0 and shutil.which(tool):
            print(f"[UTILS] Successfully installed '{tool}' via pip3.")
            return True
    except Exception as e:
        print(f"[UTILS] pip3 install failed: {e}")

    # 3. Simple git clone fallback (best-effort for known tools)
    #    This is intentionally limited; real projects should map tools properly.
    known_repos = {
        "subfinder": "https://github.com/projectdiscovery/subfinder.git",
        "amass": "https://github.com/owasp-amass/amass.git",
        "dnsx": "https://github.com/projectdiscovery/dnsx.git",
        "httpx": "https://github.com/projectdiscovery/httpx.git",
        "nuclei": "https://github.com/projectdiscovery/nuclei.git",
    }
    if tool in known_repos:
        try:
            target = f"/tmp/{tool}"
            if not os.path.exists(target):
                subprocess.run(
                    ["git", "clone", "--depth", "1", known_repos[tool], target],
                    capture_output=True,
                    timeout=180,
                )
            # Attempt a simple go install if go is present
            if shutil.which("go"):
                subprocess.run(
                    ["go", "install"],
                    cwd=target,
                    capture_output=True,
                    timeout=180,
                )
            if shutil.which(tool):
                print(f"[UTILS] Tool '{tool}' available after git clone.")
                return True
        except Exception as e:
            print(f"[UTILS] git clone fallback failed: {e}")

    print(f"[UTILS] Could not install '{tool}'. Continuing anyway.")
    return False
