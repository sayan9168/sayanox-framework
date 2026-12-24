"""
Sayanox Framework - Safe Workspace Code Snapshot & Rollback Manager
Before Coding Agent applies any HITL-approved workspace patch, creates a bounded
local backup snapshot inside `.sayanox_code_backups/` so operators can inspect
and safely roll back any file with explicit HITL confirmation.

STRICT RULES:
  - Backups stored strictly inside `<workspace>/.sayanox_code_backups/` (max 20 snapshots).
  - Rollback strictly confined to `workspace_root`, previews unified diff, requires
    explicit HITL approval (auto-rejected in non-interactive mode), and logs to audit chain.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from agents.coding_agent import resolve_workspace_path
from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


DEFAULT_SNAPSHOT_DIR = ".sayanox_code_backups"
MAX_SNAPSHOTS = 20


def _snapshot_slug(rel_path: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in rel_path.replace("/", "__"))


def create_code_snapshot(
    rel_path: str,
    workspace_root: Optional[str] = None,
    snapshot_dir: Optional[str] = None,
    audit_logger: Optional[AuditLogger] = None,
) -> Optional[Dict[str, Any]]:
    """Save a bounded backup snapshot of an existing workspace file before patching."""
    root = os.path.abspath(workspace_root or os.getcwd())
    allowed, abs_path, norm_rel = resolve_workspace_path(rel_path, root)
    if not allowed or not os.path.isfile(abs_path):
        return None

    snap_root = os.path.abspath(snapshot_dir or os.path.join(root, DEFAULT_SNAPSHOT_DIR))
    os.makedirs(snap_root, exist_ok=True)
    try:
        if os.path.getsize(abs_path) > 262_144:
            return None
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(262_144)
    except Exception:
        return None

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    snap_id = f"{ts}_{_snapshot_slug(norm_rel)}"
    snap_file = os.path.join(snap_root, f"{snap_id}.snap")
    meta_file = os.path.join(snap_root, f"{snap_id}.meta.json")

    sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    with open(snap_file, "w", encoding="utf-8") as f:
        f.write(content)
    meta = {
        "snapshot_id": snap_id,
        "rel_path": norm_rel,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "size_bytes": len(content.encode("utf-8")),
        "sha256": sha,
    }
    with open(meta_file, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    # Prune old snapshots strictly beyond MAX_SNAPSHOTS so phone storage stays small
    existing = sorted(fn for fn in os.listdir(snap_root) if fn.endswith(".meta.json"))
    while len(existing) > MAX_SNAPSHOTS:
        oldest = existing.pop(0)[:-len(".meta.json")]
        for ext in (".snap", ".meta.json"):
            p = os.path.join(snap_root, oldest + ext)
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except Exception:
                    pass

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="code_snapshot_created",
        mission="Pre-Patch Code Snapshot",
        target=norm_rel,
        command=f"snapshot {norm_rel}",
        safety_status="SAFE_LOCAL_BACKUP",
        approved=True,
        metadata={"snapshot_id": snap_id, "sha256": sha[:16]},
    )
    return meta


def list_code_snapshots(
    workspace_root: Optional[str] = None,
    snapshot_dir: Optional[str] = None,
    rel_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List saved workspace code snapshots (newest first), optionally filtered by rel_path."""
    root = os.path.abspath(workspace_root or os.getcwd())
    snap_root = os.path.abspath(snapshot_dir or os.path.join(root, DEFAULT_SNAPSHOT_DIR))
    if not os.path.isdir(snap_root):
        return []
    items: List[Dict[str, Any]] = []
    for fn in sorted(os.listdir(snap_root), reverse=True):
        if not fn.endswith(".meta.json"):
            continue
        try:
            with open(os.path.join(snap_root, fn), "r", encoding="utf-8") as f:
                meta = json.load(f)
            if rel_path and meta.get("rel_path") != rel_path.replace("\\", "/"):
                continue
            items.append(meta)
        except Exception:
            continue
    return items


def rollback_code_snapshot(
    rel_path: str,
    workspace_root: Optional[str] = None,
    snapshot_id: Optional[str] = None,
    snapshot_dir: Optional[str] = None,
    input_fn: Callable[[str], str] = input,
    non_interactive: bool = False,
    audit_logger: Optional[AuditLogger] = None,
) -> Dict[str, Any]:
    """Safely restore a workspace file from its latest (or specified) snapshot with HITL approval."""
    root = os.path.abspath(workspace_root or os.getcwd())
    allowed, abs_path, norm_rel = resolve_workspace_path(rel_path, root)
    if not allowed:
        return {"ok": False, "approved": False, "error": f"STRICT RULE: {norm_rel}"}

    snaps = list_code_snapshots(workspace_root=root, snapshot_dir=snapshot_dir, rel_path=norm_rel)
    if snapshot_id:
        snaps = [s for s in snaps if s.get("snapshot_id") == snapshot_id]
    if not snaps:
        return {"ok": False, "approved": False, "error": f"No snapshot found for '{norm_rel}'."}

    chosen = snaps[0]
    snap_root = os.path.abspath(snapshot_dir or os.path.join(root, DEFAULT_SNAPSHOT_DIR))
    snap_file = os.path.join(snap_root, f"{chosen['snapshot_id']}.snap")
    if not os.path.isfile(snap_file):
        return {"ok": False, "approved": False, "error": "Snapshot payload missing on disk."}

    with open(snap_file, "r", encoding="utf-8", errors="ignore") as f:
        restored_content = f.read(262_144)
    current_content = ""
    if os.path.isfile(abs_path):
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            current_content = f.read(262_144)

    diff = "\n".join(
        list(
            difflib.unified_diff(
                current_content.splitlines(),
                restored_content.splitlines(),
                fromfile=f"current/{norm_rel}",
                tofile=f"snapshot/{norm_rel}",
                lineterm="",
            )
        )[:60]
    )
    if non_interactive:
        return {"ok": False, "approved": False, "error": "STRICT RULE: Non-interactive mode auto-rejects code rollback."}

    print(f"\n[CODE ROLLBACK PREVIEW] {norm_rel} <- snapshot {chosen['snapshot_id']}")
    print(diff or "(identical content)")
    try:
        ans = input_fn("Restore this snapshot? (y/n): ").strip().lower()
    except EOFError:
        ans = "n"
    if ans not in ("y", "yes"):
        return {"ok": False, "approved": False, "error": "Rollback rejected by operator."}

    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    with open(abs_path, "w", encoding="utf-8") as f:
        f.write(restored_content)

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="code_rollback_applied",
        mission="Workspace Code Rollback",
        target=norm_rel,
        command=f"rollback {norm_rel} {chosen['snapshot_id']}",
        safety_status="SAFE_ROLLBACK",
        approved=True,
    )
    return {"ok": True, "approved": True, "rel_path": norm_rel, "snapshot_id": chosen["snapshot_id"], "diff": diff}
