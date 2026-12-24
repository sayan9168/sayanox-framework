"""
Sayanox Framework - Command Dry-Run & Flag Safety Analyzer
Analyzes shell commands BEFORE execution to catch risky shell syntax (`;`, `&&`, `|`, `>`,
backticks, subshells, eval, unquoted targets, destructive flags) and produce a clean
dry-run execution breakdown. Protects against small local LLM hallucinations.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import List, Optional

from core.safety import check_command_safety


SHELL_CHAIN_OPERATORS = (";", "&&", "||", "`", "$(", ">", ">>")
RISKY_FLAGS = {
    "sqlmap": {"--os-shell", "--os-pwn", "--file-write", "--file-del", "--drop-", "--priv-esc"},
    "nmap": {"--script=vuln", "--script=exploit", "-T5", "-T6", "--min-rate"},
    "nikto": {"-Cgidirs", "-mutate"},
    "curl": {"-X", "--data", "-d", "--upload-file", "-T"},
    "wget": {"--post-data", "--post-file"},
    "find": {"-exec", "-delete", "-ok"},
    "git": {"push", "--force", "reset", "clean"},
}


@dataclass
class DryRunReport:
    command: str
    executable: str
    argv: List[str]
    safe_to_preview: bool
    has_shell_chaining: bool
    network_risky_flags: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    dry_run_summary: str = ""


def analyze_command_dry_run(command: str) -> DryRunReport:
    """
    Statically inspect a shell command without executing it.
    Flags shell injection/chaining, risky flags, and summarizes intent clearly.
    """
    raw = (command or "").strip()
    if not raw:
        return DryRunReport(
            command="",
            executable="",
            argv=[],
            safe_to_preview=False,
            has_shell_chaining=False,
            warnings=["Empty command."],
            dry_run_summary="(no command)",
        )

    warnings: List[str] = []
    verdict = check_command_safety(raw)
    if not verdict.safe:
        warnings.append("BLOCKED BY HARDCODED SAFETY BLOCKLIST: " + "; ".join(verdict.reasons))

    has_chaining = False
    for op in SHELL_CHAIN_OPERATORS:
        if op in raw:
            has_chaining = True
            warnings.append(f"Shell operator '{op}' detected — potential command chaining or output redirection.")

    if "|" in raw:
        warnings.append("Pipe operator '|' detected — verify piped command is benign.")

    try:
        tokens = shlex.split(raw)
    except ValueError as e:
        return DryRunReport(
            command=raw,
            executable="",
            argv=[],
            safe_to_preview=False,
            has_shell_chaining=has_chaining,
            warnings=warnings + [f"Malformed shell quoting: {e}"],
            dry_run_summary=f"[INVALID QUOTING] {raw}",
        )

    if not tokens:
        return DryRunReport(command=raw, executable="", argv=[], safe_to_preview=False, has_shell_chaining=has_chaining, warnings=warnings)

    executable = tokens[0].lower()
    argv = tokens[1:]
    risky_found: List[str] = []

    # Check sudo usage
    if executable == "sudo":
        warnings.append("Elevated privilege wrapper 'sudo' detected.")
        if argv:
            executable = argv[0].lower()
            argv = argv[1:]

    # Check tool-specific risky flags
    tool_risky = RISKY_FLAGS.get(executable, set())
    for tok in argv:
        low = tok.lower()
        for rf in tool_risky:
            if low == rf or low.startswith(rf):
                risky_found.append(tok)
                warnings.append(f"Risky or aggressive flag '{tok}' used with '{executable}'.")

    # Check URL / host / IP arguments
    targets = []
    for tok in argv:
        if tok.startswith("-"):
            continue
        cleaned = re.sub(r"^https?://", "", tok, flags=re.IGNORECASE).split("/")[0]
        if cleaned:
            targets.append(cleaned)

    target_desc = ", ".join(targets) if targets else "(default/unspecified)"
    summary = (
        f"DRY-RUN: execute `{executable}` with {len(argv)} arg(s) | "
        f"Target(s): {target_desc} | "
        f"Warnings: {len(warnings)}"
    )
    return DryRunReport(
        command=raw,
        executable=executable,
        argv=argv,
        safe_to_preview=verdict.safe and not has_chaining and len(risky_found) == 0,
        has_shell_chaining=has_chaining,
        network_risky_flags=risky_found,
        warnings=warnings,
        dry_run_summary=summary,
    )
