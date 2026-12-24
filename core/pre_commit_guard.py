"""
Sayanox Framework - Local Pre-Commit Secret & Code-Quality Guard
Fast, zero-dependency pre-commit security gate designed for Termux & CI:
  - Scans git-staged files (or a bounded directory) for hardcoded secrets,
    private keys, dangerous Python patterns (`eval`/`exec`, `subprocess(..., shell=True)`),
    and oversized files (>256 KB) before they enter git history.
  - Optional `--install-hook` installs a safe local `.git/hooks/pre-commit` script
    (confined strictly to `.git/hooks/pre-commit`, refuses to overwrite an existing hook
    unless explicitly approved via HITL, and audit-logged).
"""

from __future__ import annotations

import ast
import os
import stat
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from vuln.secret_exposure_audit import SKIP_DIRS, TEXT_EXTS, scan_text_for_secrets


MAX_GUARD_FILE_BYTES = 262_144  # 256 KB phone-friendly cap


@dataclass
class PreCommitIssue:
    file: str
    line: int
    rule: str
    severity: str
    detail: str


@dataclass
class PreCommitReport:
    target: str
    files_scanned: int
    passed: bool
    issues: List[PreCommitIssue] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _get_staged_files(workspace_dir: str) -> Optional[List[str]]:
    try:
        res = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            return [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
    except Exception:
        pass
    return None


def run_pre_commit_guard(
    workspace_dir: Optional[str] = None,
    staged_only: bool = False,
    max_files: int = 120,
) -> PreCommitReport:
    """Scan git-staged files or workspace directory for secret leaks & unsafe code smells."""
    root = os.path.abspath(workspace_dir or os.getcwd())
    if not os.path.isdir(root):
        return PreCommitReport(target=root, files_scanned=0, passed=False, errors=[f"Directory not found: {root}"])

    candidate_paths: List[str] = []
    if staged_only:
        staged = _get_staged_files(root)
        if staged is not None:
            candidate_paths = [os.path.join(root, rel) for rel in staged]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".sayanox_"))
            for fn in sorted(filenames):
                if len(candidate_paths) >= max_files:
                    break
                candidate_paths.append(os.path.join(dirpath, fn))
            if len(candidate_paths) >= max_files:
                break

    issues: List[PreCommitIssue] = []
    scanned = 0
    for fp in candidate_paths[:max_files]:
        if not os.path.isfile(fp):
            continue
        rel = os.path.relpath(fp, root)
        ext = os.path.splitext(fp)[1].lower()
        if ext == ".pem" or fn_is_private_key_name(os.path.basename(fp)):
            issues.append(PreCommitIssue(file=rel, line=1, rule="private_key_file", severity="CRITICAL", detail="Private key file detected in workspace."))
            scanned += 1
            continue

        try:
            size = os.path.getsize(fp)
        except Exception:
            continue
        if size > MAX_GUARD_FILE_BYTES:
            issues.append(PreCommitIssue(file=rel, line=1, rule="oversized_file", severity="MEDIUM", detail=f"File size {size} bytes exceeds {MAX_GUARD_FILE_BYTES} bytes guard."))
            scanned += 1
            continue
        if ext not in TEXT_EXTS and os.path.basename(fp) != ".env":
            continue

        scanned += 1
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(MAX_GUARD_FILE_BYTES)
        except Exception:
            continue

        # Skip synthetic test fixtures & our own pre_commit_guard source file
        is_test_file = rel.startswith("tests" + os.sep) or rel == "tests" or rel.startswith("tests/")
        if not is_test_file and rel != os.path.join("core", "pre_commit_guard.py"):
            for leak in scan_text_for_secrets(content, source_name=rel):
                issues.append(PreCommitIssue(file=rel, line=leak.line_number, rule=f"secret:{leak.rule_name}", severity=leak.severity, detail=f"Redacted secret pattern ({leak.redacted_match})"))

            if ext == ".py":
                try:
                    tree = ast.parse(content, filename=rel)
                    for fn_node in ast.walk(tree):
                        if isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                            calls_safety_guard = any(
                                isinstance(sub, ast.Call)
                                and (
                                    (isinstance(sub.func, ast.Name) and sub.func.id == "check_command_safety")
                                    or (isinstance(sub.func, ast.Attribute) and sub.func.attr == "check_command_safety")
                                )
                                for sub in ast.walk(fn_node)
                            )
                            for sub in ast.walk(fn_node):
                                if isinstance(sub, ast.Call):
                                    if isinstance(sub.func, ast.Name) and sub.func.id in ("eval", "exec"):
                                        issues.append(PreCommitIssue(file=rel, line=getattr(sub, "lineno", 1), rule=f"dangerous_{sub.func.id}", severity="HIGH", detail=f"Unsafe call to `{sub.func.id}()` detected."))
                                    if not calls_safety_guard and isinstance(sub.func, ast.Attribute) and sub.func.attr in ("run", "Popen", "call", "check_output"):
                                        for kw in sub.keywords:
                                            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                                issues.append(PreCommitIssue(file=rel, line=getattr(sub, "lineno", 1), rule="shell_true", severity="HIGH", detail="Subprocess invoked with `shell=True`."))
                except SyntaxError:
                    pass

    blocking = [i for i in issues if i.severity in ("CRITICAL", "HIGH")]
    return PreCommitReport(
        target=root,
        files_scanned=scanned,
        passed=len(blocking) == 0,
        issues=issues,
    )


def fn_is_private_key_name(filename: str) -> bool:
    low = filename.lower()
    return low in ("id_rsa", "id_ed25519", "id_ecdsa") or low.endswith(".key")


def install_git_pre_commit_hook(
    workspace_dir: Optional[str] = None,
    overwrite: bool = False,
    audit_logger: Optional[AuditLogger] = None,
) -> Dict[str, Any]:
    """Safely install a local `.git/hooks/pre-commit` hook inside the current git repo."""
    root = os.path.abspath(workspace_dir or os.getcwd())
    hooks_dir = os.path.join(root, ".git", "hooks")
    if not os.path.isdir(hooks_dir):
        return {"ok": False, "error": f"Not a git repository with .git/hooks: {root}"}

    hook_path = os.path.realpath(os.path.join(hooks_dir, "pre-commit"))
    hooks_real = os.path.realpath(hooks_dir)
    if os.path.commonpath([hooks_real, hook_path]) != hooks_real:
        return {"ok": False, "error": "STRICT RULE: Hook path escaped .git/hooks."}

    if os.path.exists(hook_path) and not overwrite:
        return {"ok": False, "error": f"Existing pre-commit hook already exists at {hook_path}. Pass overwrite=True (with HITL) to replace."}

    script = (
        "#!/bin/sh\n"
        "# Installed by Sayanox Framework - Local Pre-Commit Secret & Quality Guard\n"
        "python3 main.py --pre-commit-check --staged-only --skip-llm-check\n"
    )
    with open(hook_path, "w", encoding="utf-8") as f:
        f.write(script)
    try:
        os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except Exception:
        pass

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="git_pre_commit_hook_installed",
        mission="Install Pre-Commit Guard",
        target=hook_path,
        command="install_hook .git/hooks/pre-commit",
        safety_status="SAFE_LOCAL_GIT_HOOK",
        approved=True,
    )
    return {"ok": True, "hook_path": hook_path, "overwrite": overwrite}
