"""
Sayanox Framework - Background Task Manager
Runs long-running approved scans in the background using `nohup` (when available)
or detached subprocesses, with strict safety blocklist enforcement, PID tracking,
status inspection, log tailing, and safe termination.
"""

from __future__ import annotations

import json
import os
import signal
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.platform_compat import detect_platform
from core.safety import check_command_safety


DEFAULT_TASKS_DIR = os.path.join("logs", "bg_tasks")


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


class BackgroundTaskManager:
    """
    Manages long-running background scans with nohup support.
    Strictly enforces hardcoded safety blocklist before launching ANY background job.
    """

    def __init__(
        self,
        tasks_dir: str = DEFAULT_TASKS_DIR,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.tasks_dir = tasks_dir
        self.state_file = os.path.join(tasks_dir, "tasks.json")
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER
        os.makedirs(self.tasks_dir, exist_ok=True)

    def _load_state(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.isfile(self.state_file):
            return {}
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_state(self, state: Dict[str, Dict[str, Any]]) -> None:
        os.makedirs(self.tasks_dir, exist_ok=True)
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)

    def start_background_command(
        self,
        task_id: str,
        command: str,
        mission: str = "Background Scan",
        authorized_approved: bool = True,
        use_nohup: bool = True,
    ) -> Dict[str, Any]:
        """
        Launch an approved, safety-checked command in the background (with `nohup` if supported).
        """
        safe_id = "".join(c for c in (task_id or "scan") if c.isalnum() or c in ("-", "_"))[:40] or "scan"
        verdict = check_command_safety(command)
        if not verdict.safe:
            self.audit_logger.record(
                event_type="bg_task_blocked",
                mission=mission,
                command=command,
                safety_status="BLOCKED",
                approved=False,
                output_preview="; ".join(verdict.reasons),
            )
            raise ValueError(f"STRICT SAFETY BLOCK: Background command rejected: {'; '.join(verdict.reasons)}")

        if not authorized_approved:
            raise PermissionError("STRICT RULE: Background active command requires explicit prior HITL approval.")

        plat = detect_platform()
        log_path = os.path.join(self.tasks_dir, f"{safe_id}.log")
        actual_cmd = command
        if use_nohup and plat.supports_nohup and shutil.which("nohup"):
            actual_cmd = f"nohup {command} > {json.dumps(log_path)} 2>&1 & echo $!"
        else:
            actual_cmd = f"{command} > {json.dumps(log_path)} 2>&1 & echo $!"

        try:
            proc = subprocess.Popen(
                actual_cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            out, _ = proc.communicate(timeout=5)
            pid_str = (out or "").strip().splitlines()[-1] if (out or "").strip() else ""
            pid = int(pid_str) if pid_str.isdigit() else proc.pid
        except Exception as e:
            raise RuntimeError(f"Failed to launch background task: {e}") from e

        state = self._load_state()
        record = {
            "task_id": safe_id,
            "command": command,
            "pid": pid,
            "log_path": log_path,
            "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "running",
            "used_nohup": bool(use_nohup and plat.supports_nohup and shutil.which("nohup")),
        }
        state[safe_id] = record
        self._save_state(state)

        self.audit_logger.record(
            event_type="bg_task_started",
            mission=mission,
            target=verdict.target,
            command=command,
            safety_status="SAFE",
            approval_action="approved",
            approved=True,
            metadata={"task_id": safe_id, "pid": pid, "log_path": log_path},
        )
        return record

    def get_task_status(self, task_id: str, tail_lines: int = 40) -> Optional[Dict[str, Any]]:
        state = self._load_state()
        rec = state.get(task_id)
        if not rec:
            return None
        alive = _is_pid_alive(int(rec.get("pid", -1)))
        rec["alive"] = alive
        rec["status"] = "running" if alive else "completed_or_stopped"
        log_tail = ""
        log_path = rec.get("log_path", "")
        if log_path and os.path.isfile(log_path):
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                log_tail = "".join(lines[-tail_lines:])
            except Exception:
                pass
        rec["log_tail"] = log_tail
        return rec

    def list_tasks(self) -> List[Dict[str, Any]]:
        state = self._load_state()
        items = []
        for tid in sorted(state.keys()):
            st = self.get_task_status(tid, tail_lines=0)
            if st:
                items.append(st)
        return items

    def stop_task(self, task_id: str) -> bool:
        state = self._load_state()
        rec = state.get(task_id)
        if not rec:
            return False
        pid = int(rec.get("pid", -1))
        if _is_pid_alive(pid):
            try:
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except Exception:
                try:
                    os.kill(pid, signal.SIGTERM)
                except Exception:
                    pass
        rec["status"] = "stopped"
        self._save_state(state)
        self.audit_logger.record(
            event_type="bg_task_stopped",
            mission="Background Scan",
            command=rec.get("command", ""),
            safety_status="SAFE",
            approved=True,
            metadata={"task_id": task_id, "pid": pid},
        )
        return True
