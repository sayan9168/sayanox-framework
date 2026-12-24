"""
Sayanox Framework - Target Profile & Mission Session Manager
Persists structured mission workspaces per authorized target in `.sayanox_sessions/`,
aggregating recon results, discovered tech, ports, CVEs, and findings so downstream
agents and reports share verified context automatically.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


DEFAULT_SESSIONS_DIR = ".sayanox_sessions"


def _slug(name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "").strip().lower())
    return cleaned.strip("_")[:64] or "default"


class SessionManager:
    """Create, load, update, list, and summarize structured assessment sessions."""

    def __init__(self, sessions_dir: str = DEFAULT_SESSIONS_DIR) -> None:
        self.sessions_dir = sessions_dir
        self.index_file = os.path.join(sessions_dir, "index.json")

    def _ensure_dir(self) -> None:
        os.makedirs(self.sessions_dir, exist_ok=True)

    def _session_path(self, session_id: str) -> str:
        return os.path.join(self.sessions_dir, f"{_slug(session_id)}.json")

    def create_session(
        self,
        target: str,
        authorized: bool = False,
        scope: Optional[List[str]] = None,
        name: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._ensure_dir()
        sid = _slug(name or target)
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        data: Dict[str, Any] = {
            "session_id": sid,
            "name": name or target,
            "target": target,
            "authorized": bool(authorized),
            "scope": scope or [],
            "created_at": now,
            "updated_at": now,
            "recon": {},
            "findings": [],
            "evidence": [],
            "notes": [],
        }
        with open(self._session_path(sid), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return data

    def load_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        path = self._session_path(session_id)
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def list_sessions(self) -> List[Dict[str, Any]]:
        if not os.path.isdir(self.sessions_dir):
            return []
        sessions: List[Dict[str, Any]] = []
        for fn in sorted(os.listdir(self.sessions_dir)):
            if not fn.endswith(".json") or fn == "index.json":
                continue
            try:
                with open(os.path.join(self.sessions_dir, fn), "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    sessions.append({
                        "session_id": d.get("session_id", fn[:-5]),
                        "name": d.get("name", ""),
                        "target": d.get("target", ""),
                        "authorized": d.get("authorized", False),
                        "findings_count": len(d.get("findings", [])),
                        "updated_at": d.get("updated_at", ""),
                    })
            except Exception:
                continue
        return sessions

    def update_recon(self, session_id: str, key: str, value: Any) -> Dict[str, Any]:
        data = self.load_session(session_id)
        if not data:
            raise KeyError(f"Session '{session_id}' not found.")
        data.setdefault("recon", {})[key] = value
        data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with open(self._session_path(session_id), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return data

    def add_findings(self, session_id: str, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        data = self.load_session(session_id)
        if not data:
            raise KeyError(f"Session '{session_id}' not found.")
        existing = data.setdefault("findings", [])
        existing_ids = {f.get("id") for f in existing if isinstance(f, dict) and f.get("id")}
        for f in findings:
            if not isinstance(f, dict):
                continue
            fid = f.get("id")
            if not fid or fid not in existing_ids:
                existing.append(f)
                if fid:
                    existing_ids.add(fid)
        data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with open(self._session_path(session_id), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return data

    def add_evidence(self, session_id: str, evidence_artifact: Dict[str, Any]) -> Dict[str, Any]:
        data = self.load_session(session_id)
        if not data:
            raise KeyError(f"Session '{session_id}' not found.")
        data.setdefault("evidence", []).append(evidence_artifact)
        data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with open(self._session_path(session_id), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return data

    def add_note(self, session_id: str, note: str) -> Dict[str, Any]:
        data = self.load_session(session_id)
        if not data:
            raise KeyError(f"Session '{session_id}' not found.")
        data.setdefault("notes", []).append({
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "text": note.strip(),
        })
        data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with open(self._session_path(session_id), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return data
