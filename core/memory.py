"""
Sayanox Framework - Session Memory
Persists lessons learned across missions in .sayanox_memory.json
"""

import json
import os
from typing import Any, Dict, List
from datetime import datetime


MEMORY_FILE = ".sayanox_memory.json"


def load_memory() -> Dict[str, Any]:
    """Load the memory JSON file. Returns empty structure if missing."""
    if not os.path.exists(MEMORY_FILE):
        return {
            "sessions": [],
            "lessons": [],
            "last_updated": None,
        }
    try:
        with open(MEMORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"[MEMORY] Failed to load: {e}")
        return {
            "sessions": [],
            "lessons": [],
            "last_updated": None,
        }


def save_memory(data: Dict[str, Any]) -> None:
    """Write the memory structure back to disk."""
    data["last_updated"] = datetime.utcnow().isoformat() + "Z"
    try:
        with open(MEMORY_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print("[MEMORY] Saved successfully.")
    except Exception as e:
        print(f"[MEMORY] Failed to save: {e}")


def learn_from_session(task: str, history: List[Dict[str, Any]]) -> None:
    """
    Extract simple lessons from a completed mission and store them.
    Prevents repeating the same mistakes on future runs.
    """
    memory = load_memory()

    session_entry = {
        "task": task,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "history": history,
    }
    memory["sessions"].append(session_entry)

    # Very lightweight lesson extraction
    lessons = []
    for item in history:
        cmd = item.get("command", "")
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

    # Keep unique lessons, limited size
    existing = set(memory.get("lessons", []))
    for lesson in lessons:
        if lesson not in existing:
            memory["lessons"].append(lesson)
            existing.add(lesson)

    # Cap history
    if len(memory["sessions"]) > 50:
        memory["sessions"] = memory["sessions"][-50:]
    if len(memory["lessons"]) > 100:
        memory["lessons"] = memory["lessons"][-100:]

    save_memory(memory)
    print(f"[MEMORY] Learned {len(lessons)} new lesson(s) from this session.")


def get_recent_lessons(limit: int = 10) -> List[str]:
    """Return the most recent lessons for injection into prompts."""
    memory = load_memory()
    return memory.get("lessons", [])[-limit:]
