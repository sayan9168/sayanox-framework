"""
Sayanox Framework - Offline Docs & README Generator Agent (`docs`)
Inspects local workspace Python files statically (bounded for phone RAM) and generates
clean Markdown documentation / README summaries completely offline.
Writing documentation to disk strictly requires HITL approval & workspace confinement!

STRICT RULES: Read-only static inspection, workspace confinement, HITL required for any file write.
"""

from __future__ import annotations

import ast
import os
from typing import Any, Dict, List, Optional

from agents.coding_agent import apply_workspace_code_patch
from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


MAX_DOC_FILES = 25
MAX_FILE_BYTES = 262_144


class DocsGeneratorAgent:
    """Lightweight offline documentation & README skeleton generator agent."""

    name = "docs"
    description = "Offline static codebase inspector generating Markdown docs / README skeletons (HITL-gated writes)."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True
    passive_only_capable = True

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def generate_docs_markdown(self, project_name: Optional[str] = None, max_files: int = MAX_DOC_FILES) -> Dict[str, Any]:
        """Inspect workspace Python files read-only and generate a clean Markdown documentation summary."""
        root = self.workspace_root
        proj = project_name or os.path.basename(root) or "Project"
        entries: List[Dict[str, Any]] = []

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in (".git", ".venv", "venv", "__pycache__", ".pytest_cache", "logs", "reports"))
            for fn in sorted(filenames):
                if len(entries) >= max_files:
                    break
                if not fn.endswith(".py"):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(fp) > MAX_FILE_BYTES:
                        continue
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        src = f.read(MAX_FILE_BYTES)
                    tree = ast.parse(src)
                    docstring = ast.get_docstring(tree) or ""
                    funcs = [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")][:10]
                    classes = [n.name for n in tree.body if isinstance(n, ast.ClassDef)][:10]
                    rel = os.path.relpath(fp, root)
                    entries.append({
                        "file": rel,
                        "summary": docstring.splitlines()[0].strip() if docstring else "(no module docstring)",
                        "classes": classes,
                        "functions": funcs,
                    })
                except Exception:
                    continue
            if len(entries) >= max_files:
                break

        lines = [
            f"# {proj} — Auto-Generated Module Reference",
            "",
            f"Generated offline by **Sayanox Docs Agent** (`{len(entries)}` Python module(s) analyzed).",
            "",
            "## Module Index",
            "",
        ]
        for item in entries:
            lines.append(f"### `{item['file']}`")
            lines.append(f"- **Summary:** {item['summary']}")
            if item["classes"]:
                lines.append(f"- **Classes:** {', '.join(f'`{c}`' for c in item['classes'])}")
            if item["functions"]:
                lines.append(f"- **Functions:** {', '.join(f'`{fn}`' for fn in item['functions'])}")
            lines.append("")

        markdown = "\n".join(lines).strip() + "\n"
        self.audit_logger.record(
            event_type="docs_skeleton_generated",
            mission="Offline Docs Generator",
            target=proj,
            command=f"docs_generate ({len(entries)} files)",
            safety_status="SAFE_OFFLINE_READ_ONLY",
            approved=True,
        )
        return {
            "ok": True,
            "project": proj,
            "files_documented": len(entries),
            "modules": entries,
            "markdown": markdown,
        }

    def write_docs_with_hitl(
        self,
        rel_output_path: str,
        project_name: Optional[str] = None,
        input_fn=input,
        non_interactive: bool = False,
    ) -> Dict[str, Any]:
        """Generate Markdown docs and write strictly inside workspace via HITL patch gate."""
        gen = self.generate_docs_markdown(project_name=project_name)
        patch = apply_workspace_code_patch(
            rel_path=rel_output_path,
            new_content=gen["markdown"],
            workspace_root=self.workspace_root,
            input_fn=input_fn,
            non_interactive=non_interactive,
            audit_logger=self.audit_logger,
        )
        return {"generation": {k: v for k, v in gen.items() if k != "markdown"}, "markdown": gen["markdown"], "patch": patch.__dict__}
