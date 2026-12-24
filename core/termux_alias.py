"""
Sayanox Framework - Phone-Friendly Termux Quick Alias Helper (`--install-alias`)
Helps Termux / Linux phone operators launch Sayanox with a short 1-word command
(`sayanox`) without long `python3 main.py` paths.

STRICT RULES:
  - NEVER silently modifies `~/.bashrc` or `~/.zshrc` without explicit HITL approval!
  - Always previews the exact line before writing; auto-rejects in non-interactive mode.
  - Supports `--dry-run` / print-only mode to just display the copy-pasteable alias line.
  - Strictly confined to the user's own shell rc file inside `$HOME` and audit-logged.
"""

from __future__ import annotations

import os
import sys
from typing import Any, Callable, Dict, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


def build_sayanox_alias_line(alias_name: str = "sayanox", workspace_root: Optional[str] = None) -> str:
    """Build a safe POSIX shell alias line pointing to this workspace's Python interpreter & main.py."""
    safe_alias = "".join(c for c in (alias_name or "sayanox").strip() if c.isalnum() or c in "-_")
    if not safe_alias:
        safe_alias = "sayanox"
    root = os.path.abspath(workspace_root or os.getcwd())
    main_py = os.path.join(root, "main.py")
    py_bin = sys.executable or "python3"
    return f"alias {safe_alias}='cd \"{root}\" && \"{py_bin}\" \"{main_py}\"'"


def install_termux_alias(
    alias_name: str = "sayanox",
    rc_path: Optional[str] = None,
    workspace_root: Optional[str] = None,
    dry_run: bool = False,
    input_fn: Callable[[str], str] = input,
    non_interactive: bool = False,
    audit_logger: Optional[AuditLogger] = None,
) -> Dict[str, Any]:
    """Preview and (with explicit HITL approval) install a Sayanox shortcut alias in ~/.bashrc."""
    home = os.path.abspath(os.path.expanduser("~"))
    target_rc = os.path.abspath(os.path.expanduser(rc_path or os.path.join(home, ".bashrc")))
    if not target_rc.startswith(home + os.sep) and target_rc != home:
        return {"ok": False, "approved": False, "error": "STRICT RULE: Shell RC file must reside inside user home directory."}

    alias_line = build_sayanox_alias_line(alias_name=alias_name, workspace_root=workspace_root)
    existing = ""
    if os.path.isfile(target_rc):
        try:
            with open(target_rc, "r", encoding="utf-8", errors="ignore") as f:
                existing = f.read(262_144)
        except Exception as e:
            return {"ok": False, "approved": False, "error": str(e)}

    already_present = alias_line in existing
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "rc_path": target_rc,
            "alias_line": alias_line,
            "already_present": already_present,
        }

    if already_present:
        return {
            "ok": True,
            "approved": True,
            "already_present": True,
            "rc_path": target_rc,
            "alias_line": alias_line,
            "message": "Alias is already configured in your shell RC file.",
        }

    if non_interactive:
        return {
            "ok": False,
            "approved": False,
            "rc_path": target_rc,
            "alias_line": alias_line,
            "error": "STRICT RULE: Non-interactive mode auto-rejects shell RC modification. Re-run interactively or use --dry-run to print the snippet.",
        }

    print(f"\n[TERMUX ALIAS INSTALL PREVIEW] Target RC: {target_rc}")
    print(f"  {alias_line}")
    try:
        ans = input_fn("Append this safe alias to your shell RC file? (y/n): ").strip().lower()
    except EOFError:
        ans = "n"
    if ans not in ("y", "yes"):
        return {"ok": False, "approved": False, "error": "Alias installation rejected by operator."}

    with open(target_rc, "a", encoding="utf-8") as f:
        if existing and not existing.endswith("\n"):
            f.write("\n")
        f.write("# Sayanox Framework quick launch alias\n")
        f.write(alias_line + "\n")

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="termux_alias_installed",
        mission="Termux Quick Alias Install",
        target=target_rc,
        command=f"install_alias {alias_name}",
        safety_status="SAFE_USER_RC",
        approved=True,
    )
    return {
        "ok": True,
        "approved": True,
        "already_present": False,
        "rc_path": target_rc,
        "alias_line": alias_line,
        "reload_hint": f"Run `source {target_rc}` (or open a new Termux tab) and type `{alias_name}`!",
    }
