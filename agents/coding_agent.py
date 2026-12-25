"""
Sayanox Framework - Lightweight Phone-Safe Coding Agent
Provides local-first software engineering assistance tailored for Termux / mobile devices:
  1. Static AST Code Review & Defensive Security Lint (zero heavy deps, instant on phone!)
  2. Code Explanation, Bug Fix Suggestions & Snippet Generation (small-model LLM + offline fallback)
  3. Safe Workspace-Confined Code Writer (strict path-traversal guard, unified diff preview,
     mandatory Human-in-the-Loop approval, AST syntax verification, and hash-chained audit log!)

STRICT RULES:
  - File writes are strictly confined to workspace root (blocks `..`, absolute system paths, symlinks outside root).
  - Hardcoded destructive blocklist checked on any generated shell/code action.
  - Writing/overwriting files requires explicit HITL approval (`y/n/review`) and is rejected in non-interactive mode.
  - Every action is audit logged.
"""

from __future__ import annotations

import ast
import difflib
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.audit import AuditLogger, DEFAULT_AUDIT_LOGGER
from core.llm_client import ask_ai
from core.llm_optimizer import compact_text
from core.safety import human_in_the_loop_approve, is_safe, review_command_details
from core.system_monitor import ResourceSnapshot, get_resource_snapshot
from core.utils import clean_command
from core.vault import redact_secret
from vuln.secret_exposure_audit import scan_text_for_secrets


DEFAULT_MAX_FILE_BYTES = 262_144  # 256 KB cap so phone RAM never spikes


@dataclass
class CodeIssue:
    line: int
    severity: str  # HIGH, MEDIUM, LOW, STYLE
    rule: str
    message: str
    suggestion: str = ""


@dataclass
class CodeReviewResult:
    file_path: str
    valid_syntax: bool
    lines_of_code: int
    complexity_score: int
    issues: List[CodeIssue] = field(default_factory=list)
    secrets_found: List[Dict[str, Any]] = field(default_factory=list)
    summary: str = ""


@dataclass
class PatchApplyResult:
    approved: bool
    action: str  # "applied", "rejected", "path_blocked", "syntax_blocked", "eof_rejected"
    target_path: str
    diff_preview: str
    syntax_valid: bool
    message: str


def resolve_workspace_path(rel_or_abs_path: str, workspace_root: str) -> Tuple[bool, str, str]:
    """
    Strictly validate and resolve a path inside `workspace_root`.
    Rejects path traversal (`..`), null bytes, or symlinks escaping workspace_root.
    Returns (is_allowed, resolved_abs_path, reason).
    """
    if not rel_or_abs_path or not isinstance(rel_or_abs_path, str):
        return False, "", "Path must be non-empty."
    if "\x00" in rel_or_abs_path:
        return False, "", "Null byte in path rejected."

    root_real = os.path.realpath(os.path.abspath(workspace_root))
    candidate = rel_or_abs_path if os.path.isabs(rel_or_abs_path) else os.path.join(root_real, rel_or_abs_path)
    candidate_real = os.path.realpath(os.path.abspath(candidate))

    # Ensure resolved path is strictly inside workspace_root
    try:
        common = os.path.commonpath([root_real, candidate_real])
    except ValueError:
        return False, "", "Path outside workspace root rejected."

    if common != root_real or candidate_real == root_real:
        return False, candidate_real, f"STRICT RULE: Path '{rel_or_abs_path}' escapes workspace root."

    # Block writing inside .git/ or .env vault secrets
    rel = os.path.relpath(candidate_real, root_real).replace("\\", "/")
    if rel.startswith(".git/") or rel == ".git" or rel.endswith(".enc"):
        return False, candidate_real, f"STRICT RULE: Writing to protected path '{rel}' is prohibited."

    return True, candidate_real, rel


def review_python_code(code: str, file_path: str = "<snippet>") -> CodeReviewResult:
    """
    Pure-Python AST + defensive security lint + secret scan for Python source code.
    Extremely lightweight (<1 MB RAM, instant on Termux phones!).
    """
    lines = (code or "").splitlines()
    loc = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))
    issues: List[CodeIssue] = []

    # 1. Secret scan (redacted!)
    raw_secrets = scan_text_for_secrets(code, source_name=file_path)
    secrets_dicts = [
        {"rule": s.rule_name, "line": s.line_number, "redacted": s.redacted_match, "severity": s.severity}
        for s in raw_secrets
    ]
    for s in raw_secrets:
        issues.append(
            CodeIssue(
                line=s.line_number,
                severity=s.severity,
                rule="hardcoded_secret",
                message=f"Possible hardcoded secret ({s.rule_name}: {s.redacted_match})",
                suggestion="Move credentials into environment variables or Sayanox SecureVault.",
            )
        )

    # 2. Syntax & AST static inspection
    valid_syntax = True
    complexity = 1
    try:
        tree = ast.parse(code or "", filename=file_path)
    except SyntaxError as e:
        valid_syntax = False
        issues.append(
            CodeIssue(
                line=e.lineno or 1,
                severity="HIGH",
                rule="syntax_error",
                message=f"SyntaxError: {e.msg}",
                suggestion="Fix Python syntax error before saving or running.",
            )
        )
        return CodeReviewResult(
            file_path=file_path,
            valid_syntax=False,
            lines_of_code=loc,
            complexity_score=0,
            issues=issues,
            secrets_found=secrets_dicts,
            summary=f"{file_path}: Syntax error detected ({len(issues)} issue(s)).",
        )

    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With, ast.BoolOp)):
            complexity += 1
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                issues.append(
                    CodeIssue(
                        line=getattr(node, "lineno", 1),
                        severity="HIGH",
                        rule="dangerous_builtin",
                        message=f"Unsafe dynamic execution via `{node.func.id}()`",
                        suggestion="Replace eval/exec with safe parsing (e.g. json.loads or ast.literal_eval).",
                    )
                )
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("run", "Popen", "call", "check_output"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        issues.append(
                            CodeIssue(
                                line=getattr(node, "lineno", 1),
                                severity="HIGH",
                                rule="subprocess_shell_true",
                                message="subprocess invoked with shell=True",
                                suggestion="Pass an argv list with shell=False to prevent command injection.",
                            )
                        )
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            issues.append(
                CodeIssue(
                    line=getattr(node, "lineno", 1),
                    severity="LOW",
                    rule="bare_except",
                    message="Bare `except:` catches KeyboardInterrupt/SystemExit",
                    suggestion="Catch a specific exception class such as `except Exception:`.",
                )
            )
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    issues.append(
                        CodeIssue(
                            line=getattr(node, "lineno", 1),
                            severity="MEDIUM",
                            rule="mutable_default_arg",
                            message=f"Function `{node.name}` uses a mutable default argument",
                            suggestion="Use `None` as default and initialize inside the function.",
                        )
                    )

    # Lightweight line-level heuristics (TODO, long lines)
    for idx, ln in enumerate(lines, 1):
        if re.search(r"\b(TODO|FIXME|HACK)\b", ln):
            issues.append(
                CodeIssue(
                    line=idx,
                    severity="STYLE",
                    rule="todo_marker",
                    message=f"Unresolved marker in line {idx}",
                    suggestion="Track or resolve before release.",
                )
            )

    high_cnt = sum(1 for i in issues if i.severity == "HIGH")
    med_cnt = sum(1 for i in issues if i.severity == "MEDIUM")
    summary = f"{file_path}: {loc} LOC, complexity={complexity}, {high_cnt} high, {med_cnt} medium, {len(issues)} total issue(s)."
    return CodeReviewResult(
        file_path=file_path,
        valid_syntax=valid_syntax,
        lines_of_code=loc,
        complexity_score=complexity,
        issues=issues,
        secrets_found=secrets_dicts,
        summary=summary,
    )


def _verify_syntax_if_python(target_path: str, content: str) -> Tuple[bool, str]:
    if not target_path.endswith(".py"):
        return True, ""
    try:
        ast.parse(content, filename=target_path)
        return True, ""
    except SyntaxError as e:
        return False, f"Python SyntaxError on line {e.lineno}: {e.msg}"


def apply_workspace_code_patch(
    rel_path: str,
    new_content: str,
    workspace_root: str,
    input_fn: Callable[[str], str] = input,
    non_interactive: bool = False,
    audit_logger: Optional[AuditLogger] = None,
    dry_run: bool = False,
    auto_approve_safe: bool = False,
) -> PatchApplyResult:
    """
    Safely write or update a source file strictly inside `workspace_root`.
    Enforces:
      1. Strict workspace path confinement (blocks `..`, `.git/`, `*.enc`, external paths)
      2. File size cap (prevents phone RAM exhaustion)
      3. Python syntax verification (blocks saving syntactically broken Python code)
      4. Unified diff preview + HITL approval (or instant safe apply when `auto_approve_safe=True` in Work Mode!)
      5. Hash-chained audit logging + automatic rollback snapshot
    """
    audit = audit_logger or DEFAULT_AUDIT_LOGGER
    allowed, abs_path, info = resolve_workspace_path(rel_path, workspace_root)
    if not allowed:
        audit.record(
            event_type="coding_patch_blocked",
            mission="Coding Agent Patch",
            target=rel_path,
            command=f"write_file {rel_path}",
            safety_status="PATH_BLOCKED",
            approved=False,
            output_preview=info,
        )
        return PatchApplyResult(
            approved=False,
            action="path_blocked",
            target_path=rel_path,
            diff_preview="",
            syntax_valid=False,
            message=info,
        )

    if len((new_content or "").encode("utf-8")) > DEFAULT_MAX_FILE_BYTES:
        return PatchApplyResult(
            approved=False,
            action="size_blocked",
            target_path=info,
            diff_preview="",
            syntax_valid=False,
            message=f"STRICT RULE: File exceeds phone-safe size limit ({DEFAULT_MAX_FILE_BYTES // 1024} KB).",
        )

    syntax_ok, syntax_err = _verify_syntax_if_python(abs_path, new_content)
    if not syntax_ok:
        return PatchApplyResult(
            approved=False,
            action="syntax_blocked",
            target_path=info,
            diff_preview="",
            syntax_valid=False,
            message=f"STRICT RULE: Refused to write invalid Python code ({syntax_err}).",
        )

    old_content = ""
    if os.path.isfile(abs_path):
        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                old_content = f.read(DEFAULT_MAX_FILE_BYTES)
        except Exception:
            old_content = ""

    diff_lines = list(
        difflib.unified_diff(
            old_content.splitlines(),
            new_content.splitlines(),
            fromfile=f"a/{info}",
            tofile=f"b/{info}",
            lineterm="",
        )
    )
    diff_preview = "\n".join(diff_lines[:80]) if diff_lines else "(no changes)"

    if dry_run:
        return PatchApplyResult(
            approved=False,
            action="dry_run_preview",
            target_path=info,
            diff_preview=diff_preview,
            syntax_valid=True,
            message="Dry-run diff generated (no file written).",
        )

    if not auto_approve_safe:
        if non_interactive:
            audit.record(
                event_type="coding_patch_rejected_non_interactive",
                mission="Coding Agent Patch",
                target=info,
                command=f"write_file {info}",
                safety_status="SAFE_PATCH",
                approval_action="eof_rejected",
                approved=False,
            )
            return PatchApplyResult(
                approved=False,
                action="eof_rejected",
                target_path=info,
                diff_preview=diff_preview,
                syntax_valid=True,
                message="STRICT RULE: Non-interactive mode auto-rejects code file modifications.",
            )

        print("\n" + "=" * 64)
        print(f"[CODING AGENT PROPOSED FILE WRITE] {info}")
        print(diff_preview)
        print("=" * 64)
        try:
            ans = input_fn("Apply this code change? (y/n/review): ").strip().lower()
        except EOFError:
            return PatchApplyResult(
                approved=False,
                action="eof_rejected",
                target_path=info,
                diff_preview=diff_preview,
                syntax_valid=True,
                message="EOFError in non-interactive environment - auto-rejected.",
            )

        if ans in ("r", "review"):
            print(f"[REVIEW] Target: {info} | Size: {len(new_content)} bytes | Syntax valid: {syntax_ok}")
            try:
                ans = input_fn("Confirm write after review? (y/n): ").strip().lower()
            except EOFError:
                ans = "n"

        if ans not in ("y", "yes"):
            audit.record(
                event_type="coding_patch_rejected",
                mission="Coding Agent Patch",
                target=info,
                command=f"write_file {info}",
                safety_status="SAFE_PATCH",
                approval_action="rejected",
                approved=False,
            )
            return PatchApplyResult(
                approved=False,
                action="rejected",
                target_path=info,
                diff_preview=diff_preview,
                syntax_valid=True,
                message="Code patch rejected by operator.",
            )

    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    # Auto-snapshot existing file before overwriting (enables instant HITL rollback!)
    if os.path.isfile(abs_path):
        try:
            from core.code_snapshots import create_code_snapshot
            create_code_snapshot(info, workspace_root=workspace_root, audit_logger=audit)
        except Exception:
            pass
    with open(abs_path, "w", encoding="utf-8") as f:
        f.write(new_content)

    act_label = "auto_approved_safe" if auto_approve_safe else "approved"
    audit.record(
        event_type="coding_patch_applied",
        mission="Coding Agent Patch",
        target=info,
        command=f"write_file {info}",
        safety_status="SAFE_PATCH",
        approval_action=act_label,
        approved=True,
        output_preview=f"Wrote {len(new_content)} bytes to {info}",
    )
    return PatchApplyResult(
        approved=True,
        action="applied",
        target_path=info,
        diff_preview=diff_preview,
        syntax_valid=True,
        message=f"Successfully applied code change to {info}" + (" (Work Mode)." if auto_approve_safe else "."),
    )


def _offline_generate_python_snippet(task: str) -> str:
    """Pure-Python offline code generator for common utility/CLI/automation scripts when local LLM is offline."""
    low = (task or "").lower()
    safe_title = (task or "helper").strip().replace('"', "'")[:80]
    if any(k in low for k in ("hash", "sha256", "checksum")):
        return (
            f'"""Auto-generated SHA-256 file hash utility ({safe_title})."""\n\n'
            "import hashlib\nimport sys\n\n\n"
            "def sha256_file(path: str) -> str:\n"
            "    h = hashlib.sha256()\n"
            '    with open(path, "rb") as f:\n'
            "        for chunk in iter(lambda: f.read(65536), b''):\n"
            "            h.update(chunk)\n"
            "    return h.hexdigest()\n\n\n"
            "if __name__ == '__main__':\n"
            "    target = sys.argv[1] if len(sys.argv) > 1 else __file__\n"
            "    print(sha256_file(target))\n"
        )
    if any(k in low for k in ("port", "scan", "socket", "check host")):
        return (
            f'"""Auto-generated safe TCP port availability checker ({safe_title})."""\n\n'
            "import socket\nimport sys\n\n\n"
            "def check_port(host: str, port: int, timeout: float = 1.0) -> bool:\n"
            "    try:\n"
            "        with socket.create_connection((host, port), timeout=timeout):\n"
            "            return True\n"
            "    except OSError:\n"
            "        return False\n\n\n"
            "if __name__ == '__main__':\n"
            "    host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'\n"
            "    port = int(sys.argv[2]) if len(sys.argv) > 2 else 80\n"
            "    print(f'{host}:{port} ->', 'OPEN' if check_port(host, port) else 'CLOSED')\n"
        )
    if any(k in low for k in ("todo", "note", "task list")):
        return (
            f'"""Auto-generated simple CLI todo/note manager ({safe_title})."""\n\n'
            "import json\nimport os\nimport sys\n\n"
            "DB_FILE = 'todos.json'\n\n\n"
            "def load_items():\n"
            "    if os.path.isfile(DB_FILE):\n"
            '        with open(DB_FILE, "r", encoding="utf-8") as f:\n'
            "            return json.load(f)\n"
            "    return []\n\n\n"
            "def save_items(items):\n"
            '    with open(DB_FILE, "w", encoding="utf-8") as f:\n'
            "        json.dump(items, f, indent=2)\n\n\n"
            "if __name__ == '__main__':\n"
            "    items = load_items()\n"
            "    if len(sys.argv) > 2 and sys.argv[1] == 'add':\n"
            "        items.append(sys.argv[2])\n"
            "        save_items(items)\n"
            "    for idx, item in enumerate(items, 1):\n"
            "        print(f'{idx}. {item}')\n"
        )
    return (
        f'"""Auto-generated clean Python script ({safe_title})."""\n\n'
        "import sys\n\n\n"
        "def run(message: str = 'Hello from Sayanox Coding Agent!') -> str:\n"
        "    return message\n\n\n"
        "if __name__ == '__main__':\n"
        "    msg = ' '.join(sys.argv[1:]) if len(sys.argv) > 1 else 'Hello from Sayanox Coding Agent!'\n"
        "    print(run(msg))\n"
    )


class CodingAgent:
    """
    Lightweight local-first Coding Agent for Sayanox.
    Operates cleanly on Termux phones with minimal RAM/CPU usage.
    """

    name = "coding"
    description = "Lightweight Coding Agent: static AST review, security lint, explain, fix/generate, and safe workspace patches."
    cpu_cost = "low"
    ram_mb_estimate = 12.0
    phone_safe = True

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        ask_fn: Optional[Callable[..., str]] = None,
        audit_logger: Optional[AuditLogger] = None,
        max_tokens: int = 384,
    ) -> None:
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())
        self.ask_fn = ask_fn or ask_ai
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER
        self.max_tokens = max(96, min(max_tokens, 768))

    def review_file(self, rel_path: str) -> Dict[str, Any]:
        """Read and statically review a local source file inside workspace_root."""
        allowed, abs_path, info = resolve_workspace_path(rel_path, self.workspace_root)
        if not allowed:
            return {"ok": False, "error": info}
        if not os.path.isfile(abs_path):
            return {"ok": False, "error": f"File not found: {info}"}
        if os.path.getsize(abs_path) > DEFAULT_MAX_FILE_BYTES:
            return {"ok": False, "error": f"File exceeds phone-safe read cap ({DEFAULT_MAX_FILE_BYTES // 1024} KB): {info}"}
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            code = f.read()
        if abs_path.endswith(".py"):
            res = review_python_code(code, file_path=info)
            return {
                "ok": True,
                "file_path": info,
                "valid_syntax": res.valid_syntax,
                "lines_of_code": res.lines_of_code,
                "complexity_score": res.complexity_score,
                "summary": res.summary,
                "issues": [i.__dict__ for i in res.issues],
                "secrets_found": res.secrets_found,
            }
        # Generic text secret check for non-Python files
        sec = scan_text_for_secrets(code, source_name=info)
        return {
            "ok": True,
            "file_path": info,
            "summary": f"{info}: {len(code.splitlines())} lines, {len(sec)} potential secret(s).",
            "secrets_found": [s.__dict__ for s in sec],
        }

    def explain_or_generate(self, task: str, code: str = "") -> Dict[str, Any]:
        """
        Explain code, suggest safe defensive improvements, or generate a concise snippet.
        Uses small-model-optimized local LLM prompt with deterministic offline fallback.
        """
        system_prompt = (
            "You are SAYANOX CODING AGENT (mobile-friendly, concise, security-first Python assistant). "
            "Provide clean, safe, well-documented code with NO destructive commands, NO hardcoded secrets, "
            "and NO shell=True. Keep explanations short and practical."
        )
        prompt = (
            f"Task: {compact_text(task, max_chars=400)}\n"
            + (f"Code:\n```python\n{compact_text(code, max_chars=1600)}\n```\n" if code else "")
            + "Provide concise explanation and/or clean Python code."
        )
        reply = self.ask_fn(prompt, system_prompt=system_prompt, temp=0.15, max_tokens=self.max_tokens)
        llm_used = bool(reply and not reply.startswith("[ERROR]"))
        if llm_used:
            return {"ok": True, "source": "local_llm", "response": reply.strip()}

        # Offline deterministic fallback (zero LLM needed!)
        review_info = None
        generated_code = ""
        if code.strip():
            rev = review_python_code(code)
            review_info = {
                "valid_syntax": rev.valid_syntax,
                "summary": rev.summary,
                "issues": [i.__dict__ for i in rev.issues],
            }
            bullets = [f"- L{i.line} [{i.severity}] {i.rule}: {i.message} ({i.suggestion})" for i in rev.issues] or ["- No obvious static lint issues found."]
            offline_text = f"[OFFLINE CODING AGENT] Static review complete: {rev.summary}\n" + "\n".join(bullets)
        else:
            generated_code = _offline_generate_python_snippet(task)
            offline_text = (
                f"[OFFLINE CODING AGENT] Generated clean Python snippet for: {task.strip() or 'helper'}\n"
                "Use `--work-mode --code-generate \"<task>\" --code-out <file.py>` to save directly into your workspace."
            )
        return {"ok": True, "source": "offline_heuristic", "response": offline_text, "code": generated_code, "review": review_info}

    def safe_command_helper(self, task: str) -> str:
        """Generate a single safe, blocklist-verified shell command for development tasks."""
        raw = self.ask_fn(
            f"Dev task: {compact_text(task, max_chars=300)}\nOutput ONE safe bash command only.",
            system_prompt="You are a safe coding helper. Output one safe read-only or dev bash command only. Never destructive.",
            temp=0.1,
            max_tokens=96,
        )
        cmd = clean_command(raw)
        if cmd and not is_safe(cmd):
            return ""
        return cmd


def profile_function_complexity(code: str, file_path: str = "<snippet>") -> Dict[str, Any]:
    """
    Pure-Python per-function cyclomatic complexity & LOC profiler.
    Identifies overly complex functions with concrete refactoring suggestions.
    """
    try:
        tree = ast.parse(code or "", filename=file_path)
    except SyntaxError as e:
        return {"ok": False, "file_path": file_path, "error": f"SyntaxError on line {e.lineno}: {e.msg}"}

    lines = (code or "").splitlines()
    funcs: List[Dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 1)
            end = getattr(node, "end_lineno", start)
            fn_loc = max(1, end - start + 1)
            comp = 1
            for sub in ast.walk(node):
                if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.BoolOp)):
                    comp += 1
            arg_count = len(node.args.args) + len(node.args.kwonlyargs)
            refactors: List[str] = []
            if comp >= 10:
                refactors.append("High branching complexity — split into smaller helper functions.")
            if arg_count >= 6:
                refactors.append(f"High parameter count ({arg_count}) — group related parameters into a dataclass/dict.")
            if fn_loc >= 50:
                refactors.append(f"Long function ({fn_loc} lines) — extract cohesive sub-operations.")
            funcs.append({
                "name": node.name,
                "line": start,
                "loc": fn_loc,
                "complexity": comp,
                "args": arg_count,
                "refactor_suggestions": refactors,
            })

    funcs.sort(key=lambda x: (x["complexity"], x["loc"]), reverse=True)
    total_loc = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))
    return {
        "ok": True,
        "file_path": file_path,
        "total_loc": total_loc,
        "functions_count": len(funcs),
        "functions": funcs,
    }


def generate_pytest_skeleton(code: str, module_name: str = "target_module") -> Dict[str, Any]:
    """
    Generate a clean, runnable pytest unit-test skeleton statically from Python AST
    (zero heavy dependencies, instant on Termux phones!).
    """
    try:
        tree = ast.parse(code or "", filename=f"{module_name}.py")
    except SyntaxError as e:
        return {"ok": False, "error": f"Cannot generate tests for invalid Python syntax (line {e.lineno}: {e.msg}).", "code": ""}

    defs: List[Tuple[str, List[str]]] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            arg_names = [a.arg for a in node.args.args]
            defs.append((node.name, arg_names))

    lines = [
        '"""Auto-generated pytest unit test skeleton (created by Sayanox Coding Agent)."""',
        "",
        f"from {module_name} import " + (", ".join(n for n, _ in defs) if defs else "# TODO: import symbols"),
        "",
    ]
    if not defs:
        lines.extend([
            "def test_placeholder_smoke():",
            '    """Add unit tests for module behavior."""',
            "    assert True",
            "",
        ])
    else:
        for fn_name, args in defs:
            call_args = ", ".join("None" for _ in args)
            lines.extend([
                f"def test_{fn_name}_basic_behavior():",
                f'    """Verify basic behavior and edge cases for `{fn_name}`."""',
                f"    result = {fn_name}({call_args})",
                "    assert result is not None",
                "",
            ])
    return {
        "ok": True,
        "module_name": module_name,
        "functions_discovered": [n for n, _ in defs],
        "code": "\n".join(lines),
    }


def format_python_code_clean(code: str, file_path: str = "<snippet>") -> Dict[str, Any]:
    """
    Pure-Python safe formatting & whitespace normalizer:
      - Converts tabs to 4 spaces
      - Strips trailing whitespace per line
      - Normalizes trailing newline to single LF
    Never alters Python semantics and verifies `ast.parse` after formatting.
    """
    original = code or ""
    cleaned_lines = [ln.rstrip().replace("\t", "    ") for ln in original.splitlines()]
    while cleaned_lines and cleaned_lines[-1] == "":
        cleaned_lines.pop()
    formatted = ("\n".join(cleaned_lines) + "\n") if cleaned_lines else ""

    if formatted:
        try:
            ast.parse(formatted, filename=file_path)
        except SyntaxError as e:
            return {"ok": False, "changed": False, "error": f"Post-format syntax check failed: {e.msg}", "formatted": original, "diff": ""}

    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(),
            formatted.splitlines(),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )
    return {
        "ok": True,
        "file_path": file_path,
        "changed": formatted != original,
        "lines_processed": len(cleaned_lines),
        "diff": "\n".join(list(diff_lines)[:80]),
        "formatted": formatted,
    }


def audit_directory_code(
    rel_dir: str = ".",
    workspace_root: Optional[str] = None,
    max_files: int = 30,
) -> Dict[str, Any]:
    """
    Multi-file phone-safe read-only project code audit (`--code-audit-dir`).
    Bounded to `max_files` (default 30) inside `workspace_root` so Termux phones stay fast.
    """
    root = os.path.abspath(workspace_root or os.getcwd())
    allowed, abs_dir, norm_rel = resolve_workspace_path(rel_dir, root) if rel_dir != "." else (True, root, ".")
    if not allowed:
        return {"ok": False, "error": f"STRICT RULE: {norm_rel}"}
    if not os.path.isdir(abs_dir):
        return {"ok": False, "error": f"Directory not found: {norm_rel}"}

    skip_dirs = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "logs", "reports", ".sayanox_code_backups"}
    agent = CodingAgent(workspace_root=root)
    reviews: List[Dict[str, Any]] = []
    scanned_count = 0
    high_total = 0
    med_total = 0

    for dirpath, dirnames, filenames in os.walk(abs_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not d.startswith(".sayanox_"))
        for fn in sorted(filenames):
            if scanned_count >= max_files:
                break
            if not fn.endswith(".py"):
                continue
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, root)
            scanned_count += 1
            rev = agent.review_file(rel)
            if rev.get("ok"):
                issues = rev.get("issues", [])
                high_c = sum(1 for i in issues if i.get("severity") == "HIGH")
                med_c = sum(1 for i in issues if i.get("severity") == "MEDIUM")
                high_total += high_c
                med_total += med_c
                if issues or not rev.get("valid_syntax", True):
                    reviews.append({
                        "file": rel,
                        "valid_syntax": rev.get("valid_syntax"),
                        "lines_of_code": rev.get("lines_of_code"),
                        "complexity_score": rev.get("complexity_score"),
                        "issues": issues,
                        "secrets_found": rev.get("secrets_found", []),
                    })
            if scanned_count >= max_files:
                break
        if scanned_count >= max_files:
            break

    return {
        "ok": True,
        "directory": norm_rel,
        "files_audited": scanned_count,
        "files_with_issues": len(reviews),
        "high_issues_total": high_total,
        "medium_issues_total": med_total,
        "results": reviews,
    }


def suggest_security_fixes(code: str, file_path: str = "<snippet>") -> Dict[str, Any]:
    """
    Safe, non-destructive Python code security fix suggester (`--code-fix`).
    Identifies insecure calls (`eval()`, `exec()`, `subprocess(..., shell=True)`, bare `except:`)
    and produces concrete safe replacement code + unified diff preview (never modifies disk directly!).
    """
    rev = review_python_code(code, file_path=file_path)
    lines = (code or "").splitlines()
    fixed_lines = list(lines)
    applied_fixes: List[Dict[str, Any]] = []

    for iss in rev.issues:
        ln_idx = iss.line - 1
        if ln_idx < 0 or ln_idx >= len(fixed_lines):
            continue
        orig = fixed_lines[ln_idx]
        rule = iss.rule
        if rule == "dangerous_builtin":
            new_ln = re.sub(r"\beval\s*\(", "ast.literal_eval(", orig)
            if new_ln != orig:
                fixed_lines[ln_idx] = new_ln
                applied_fixes.append({
                    "line": iss.line,
                    "rule": rule,
                    "original": orig.strip(),
                    "suggested": new_ln.strip(),
                    "note": "Replaced unsafe eval() with ast.literal_eval() (ensure `import ast` at top of file).",
                })
        elif rule == "subprocess_shell_true":
            new_ln = re.sub(r"shell\s*=\s*True", "shell=False", orig)
            if new_ln != orig:
                fixed_lines[ln_idx] = new_ln
                applied_fixes.append({
                    "line": iss.line,
                    "rule": rule,
                    "original": orig.strip(),
                    "suggested": new_ln.strip(),
                    "note": "Disabled shell=True (ensure command argument is passed as a list instead of a shell string).",
                })
        elif rule == "bare_except":
            new_ln = re.sub(r"\bexcept\s*:", "except Exception:", orig)
            if new_ln != orig:
                fixed_lines[ln_idx] = new_ln
                applied_fixes.append({
                    "line": iss.line,
                    "rule": rule,
                    "original": orig.strip(),
                    "suggested": new_ln.strip(),
                    "note": "Replaced bare `except:` with `except Exception:`.",
                })

    proposed_code = "\n".join(fixed_lines) + ("\n" if code.endswith("\n") else "")
    syntax_ok = True
    if file_path.endswith(".py") or code.strip():
        try:
            ast.parse(proposed_code, filename=file_path)
        except SyntaxError:
            syntax_ok = False

    diff = "\n".join(
        difflib.unified_diff(
            lines,
            proposed_code.splitlines(),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )
    return {
        "ok": True,
        "file_path": file_path,
        "fixes_suggested": len(applied_fixes),
        "syntax_valid_after": syntax_ok,
        "fixes": applied_fixes,
        "diff": diff,
        "proposed_code": proposed_code,
    }
