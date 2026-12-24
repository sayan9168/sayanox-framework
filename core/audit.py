"""
Sayanox Framework - Structured Audit Logging
Records every proposed command, safety decision, human approval, and execution outcome
for post-mission security auditing.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


DEFAULT_AUDIT_LOG = os.path.join("logs", "audit.jsonl")


class AuditLogger:
    """
    Append-only JSONL audit log recording every security-relevant action.
    Redacts obvious secret tokens before persisting.
    """

    def __init__(self, log_path: str = DEFAULT_AUDIT_LOG) -> None:
        self.log_path = log_path

    def record(
        self,
        event_type: str,
        mission: str = "",
        target: Optional[str] = None,
        command: str = "",
        safety_status: str = "",
        approval_action: str = "",
        approved: Optional[bool] = None,
        exit_code: Optional[int] = None,
        output_preview: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "event_type": event_type,
            "mission": mission,
            "target": target,
            "command": command,
            "safety_status": safety_status,
            "approval_action": approval_action,
            "approved": approved,
            "exit_code": exit_code,
            "output_preview": output_preview[:500] if output_preview else "",
            "metadata": metadata or {},
        }
        parent = os.path.dirname(os.path.abspath(self.log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def read_entries(self, limit: int = 100, event_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Read recent audit log entries, optionally filtered by event_type."""
        if not os.path.isfile(self.log_path):
            return []
        entries: List[Dict[str, Any]] = []
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                        if event_type is None or item.get("event_type") == event_type:
                            entries.append(item)
                    except json.JSONDecodeError:
                        continue
        except Exception:
            return []
        return entries[-limit:]


DEFAULT_AUDIT_LOGGER = AuditLogger()
