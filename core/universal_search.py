"""
Sayanox Framework - Universal Bounded Local Search (`--search-all <QUERY>`)
Searches across ALL local knowledge stores in one instant pure-Python pass:
  - Saved target sessions (targets, notes, finding titles/IDs)
  - Tamper-evident audit log (`logs/audit.jsonl`, last 500 entries)
  - Local offline Knowledge Base (built-in notes + workspace docs)

Strictly bounded so Termux / Android phones stay responsive with minimal RAM usage!
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOG
from core.knowledge_base import LocalKnowledgeBase
from core.session import SessionManager


MAX_RESULTS_PER_SOURCE = 10


def search_everywhere_locally(
    query: str,
    session_manager: Optional[SessionManager] = None,
    audit_log_path: str = DEFAULT_AUDIT_LOG,
    kb: Optional[LocalKnowledgeBase] = None,
) -> Dict[str, Any]:
    """Search saved sessions, audit log entries, and local Knowledge Base simultaneously."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "query": "", "error": "Search query must be non-empty."}

    q_low = q.lower()
    tokens = [t for t in re.findall(r"[a-z0-9_-]{2,}", q_low)]

    # 1. Saved sessions (bounded max 30 sessions)
    sess_mgr = session_manager or SessionManager()
    session_hits: List[Dict[str, Any]] = []
    for summary in sess_mgr.list_sessions()[:30]:
        sid = summary.get("session_id", "")
        full = sess_mgr.load_session(sid) or {}
        blob = json.dumps(full).lower()
        if q_low in blob or (tokens and all(t in blob for t in tokens)):
            session_hits.append({
                "session_id": sid,
                "target": full.get("target", ""),
                "findings_count": len(full.get("findings", [])),
                "notes_count": len(full.get("notes", [])),
            })
            if len(session_hits) >= MAX_RESULTS_PER_SOURCE:
                break

    # 2. Audit log tail (last 500 lines max)
    audit_hits: List[Dict[str, Any]] = []
    if audit_log_path and os.path.isfile(audit_log_path):
        try:
            with open(audit_log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[-500:]
            for raw in reversed(lines):
                try:
                    entry = json.loads(raw)
                    if q_low in raw.lower() or (tokens and all(t in raw.lower() for t in tokens)):
                        audit_hits.append({
                            "timestamp": entry.get("timestamp", ""),
                            "event_type": entry.get("event_type", ""),
                            "target": entry.get("target", ""),
                            "safety_status": entry.get("safety_status", ""),
                        })
                        if len(audit_hits) >= MAX_RESULTS_PER_SOURCE:
                            break
                except Exception:
                    continue
        except Exception:
            pass

    # 3. Local Knowledge Base
    kb_obj = kb or LocalKnowledgeBase(max_docs=30)
    kb_obj.load(include_builtins=True)
    kb_hits = [h.__dict__ for h in kb_obj.search(q, top_k=MAX_RESULTS_PER_SOURCE)]

    total = len(session_hits) + len(audit_hits) + len(kb_hits)
    return {
        "ok": True,
        "query": q,
        "total_matches": total,
        "sessions": session_hits,
        "audit_log": audit_hits,
        "knowledge_base": kb_hits,
    }
