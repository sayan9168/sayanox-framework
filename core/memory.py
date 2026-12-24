"""
Sayanox Framework - Context-Aware Persistent Memory
Persists lessons learned, mission sessions, and discovered findings across sessions
in .sayanox_memory.json to prevent repeating mistakes and enrich reports.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


MEMORY_FILE = os.environ.get("SAYANOX_MEMORY_FILE", ".sayanox_memory.json")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _empty_memory() -> Dict[str, Any]:
    return {
        "sessions": [],
        "lessons": [],
        "findings": [],
        "target_notes": {},
        "last_updated": None,
    }


def load_memory(memory_file: Optional[str] = None) -> Dict[str, Any]:
    """Load the persistent memory JSON file. Returns empty structure if missing or corrupted."""
    path = memory_file or MEMORY_FILE
    if not os.path.exists(path):
        return _empty_memory()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return _empty_memory()
        data.setdefault("sessions", [])
        data.setdefault("lessons", [])
        data.setdefault("findings", [])
        data.setdefault("target_notes", {})
        data.setdefault("last_updated", None)
        return data
    except Exception as e:
        print(f"[MEMORY] Failed to load: {e}")
        return _empty_memory()


def save_memory(data: Dict[str, Any], memory_file: Optional[str] = None) -> None:
    """Write the memory structure back to disk safely."""
    path = memory_file or MEMORY_FILE
    data["last_updated"] = _utc_now()
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print("[MEMORY] Saved successfully.")
    except Exception as e:
        print(f"[MEMORY] Failed to save: {e}")


def learn_from_session(
    task: str,
    history: List[Dict[str, Any]],
    findings: Optional[List[Dict[str, Any]]] = None,
    target: Optional[str] = None,
    memory_file: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Extract lessons learned from a completed mission and store them persistently.
    Prevents repeating mistakes across sessions and retains structured findings.
    """
    memory = load_memory(memory_file)

    session_entry: Dict[str, Any] = {
        "task": task,
        "target": target,
        "timestamp": _utc_now(),
        "history": history,
    }
    if findings:
        session_entry["findings_count"] = len(findings)
    memory["sessions"].append(session_entry)

    lessons: List[str] = []
    for item in history:
        cmd = str(item.get("command", ""))
        output = str(item.get("output", "")).lower()
        approved = item.get("approved", False)

        if not approved:
            lessons.append(f"User rejected command: {cmd[:80]}")
        if "not found" in output or "command not found" in output:
            lessons.append(f"Tool missing for command: {cmd[:60]}")
        if "permission denied" in output:
            lessons.append(f"Permission issue with: {cmd[:60]}")
        if "timeout" in output or "timed out" in output:
            lessons.append(f"Command timed out: {cmd[:60]}")
        if "[safety block]" in output:
            lessons.append(f"Unsafe command blocked: {cmd[:60]}")

    existing = set(memory.get("lessons", []))
    for lesson in lessons:
        if lesson not in existing:
            memory["lessons"].append(lesson)
            existing.add(lesson)

    if findings:
        existing_ids = {f.get("id") for f in memory.get("findings", []) if isinstance(f, dict)}
        for finding in findings:
            if isinstance(finding, dict):
                fid = finding.get("id")
                if not fid or fid not in existing_ids:
                    memory["findings"].append(finding)
                    if fid:
                        existing_ids.add(fid)

    if target:
        notes = memory.get("target_notes", {})
        tnote = notes.get(target, {"runs": 0, "last_seen": None})
        tnote["runs"] = int(tnote.get("runs", 0)) + 1
        tnote["last_seen"] = _utc_now()
        notes[target] = tnote
        memory["target_notes"] = notes

    # Cap stored sizes to keep memory lightweight
    if len(memory["sessions"]) > 50:
        memory["sessions"] = memory["sessions"][-50:]
    if len(memory["lessons"]) > 100:
        memory["lessons"] = memory["lessons"][-100:]
    if len(memory["findings"]) > 300:
        memory["findings"] = memory["findings"][-300:]

    save_memory(memory, memory_file=memory_file)
    print(f"[MEMORY] Learned {len(lessons)} new lesson(s) from this session.")
    return memory


def get_recent_lessons(limit: int = 10, memory_file: Optional[str] = None) -> List[str]:
    """Return the most recent lessons for injection into agent prompts."""
    memory = load_memory(memory_file)
    return list(memory.get("lessons", []))[-limit:]


def get_recent_history(limit: int = 5, target: Optional[str] = None, memory_file: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve recent mission sessions, optionally filtered by target, for reporting & context."""
    memory = load_memory(memory_file)
    sessions = list(memory.get("sessions", []))
    if target:
        filtered = [s for s in sessions if s.get("target") == target or target in str(s.get("task", ""))]
        if filtered:
            sessions = filtered
    return sessions[-limit:]


def get_stored_findings(target: Optional[str] = None, memory_file: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve stored security findings, optionally filtered by target."""
    memory = load_memory(memory_file)
    findings = list(memory.get("findings", []))
    if target:
        findings = [f for f in findings if f.get("target") == target]
    return findings


def build_context_summary(target: Optional[str] = None, max_lessons: int = 5, memory_file: Optional[str] = None) -> str:
    """
    Build a compact context summary from past sessions and lessons learned,
    optimized for injection into small local LLMs.
    """
    memory = load_memory(memory_file)
    lessons = list(memory.get("lessons", []))[-max_lessons:]
    sessions = memory.get("sessions", [])
    target_runs = 0
    if target and target in memory.get("target_notes", {}):
        target_runs = int(memory["target_notes"][target].get("runs", 0))

    parts: List[str] = []
    if target:
        parts.append(f"Target context: {target} (prior sessions: {target_runs})")
    else:
        parts.append(f"Total recorded sessions: {len(sessions)}")
    if lessons:
        parts.append("Lessons learned:")
        for lesson in lessons:
            parts.append(f"- {lesson}")
    return "\n".join(parts)
