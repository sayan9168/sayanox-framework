"""
Sayanox Framework - Lightweight Cron-Free Mission Scheduler
Designed for Termux, Kali NetHunter, and Linux environments where system `cron`
may be absent or restricted. Stores scheduled authorized assessments in `.sayanox_schedule.json`
with strict target validation, policy checks, and safe execution ticks.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.policy import StrictPolicy, evaluate_target_against_policy, load_policy
from core.safety import validate_target


DEFAULT_SCHEDULE_FILE = ".sayanox_schedule.json"
VALID_INTERVALS = {"once": timedelta(0), "hourly": timedelta(hours=1), "daily": timedelta(days=1), "weekly": timedelta(days=7)}


@dataclass
class ScheduledJob:
    job_id: str
    target: str
    interval: str  # "once", "hourly", "daily", "weekly"
    authorized: bool
    passive_only: bool
    next_run: str
    last_run: Optional[str] = None
    run_count: int = 0
    enabled: bool = True


class ScheduleManager:
    """Manage recurring authorized assessment jobs without requiring system cron."""

    def __init__(self, schedule_file: str = DEFAULT_SCHEDULE_FILE) -> None:
        self.schedule_file = schedule_file

    def _load(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.isfile(self.schedule_file):
            return {}
        try:
            with open(self.schedule_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self, data: Dict[str, Dict[str, Any]]) -> None:
        parent = os.path.dirname(os.path.abspath(self.schedule_file))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.schedule_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def add_job(
        self,
        target: str,
        interval: str = "daily",
        authorized: bool = False,
        passive_only: bool = True,
        policy: Optional[StrictPolicy] = None,
        job_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> ScheduledJob:
        """
        Register a recurring authorized assessment job. Strictly validates target & policy first!
        """
        iv = (interval or "daily").strip().lower()
        if iv not in VALID_INTERVALS:
            raise ValueError(f"Invalid interval '{interval}'. Choose from: {', '.join(VALID_INTERVALS.keys())}")

        active_policy = policy or load_policy()
        ok, msg = evaluate_target_against_policy(target, active_policy, authorized=authorized)
        if not ok:
            raise PermissionError(f"STRICT RULE: Cannot schedule unauthorized/out-of-scope target: {msg}")

        _, norm_host = validate_target(target)
        cur = now or datetime.now(timezone.utc)
        jid = (job_id or f"job-{norm_host}-{iv}").strip()
        effective_passive = True if active_policy.passive_only else bool(passive_only)

        job = ScheduledJob(
            job_id=jid,
            target=norm_host,
            interval=iv,
            authorized=bool(authorized),
            passive_only=effective_passive,
            next_run=cur.isoformat().replace("+00:00", "Z"),
            enabled=True,
        )
        jobs = self._load()
        jobs[jid] = job.__dict__
        self._save(jobs)
        return job

    def list_jobs(self) -> List[ScheduledJob]:
        jobs = self._load()
        return [ScheduledJob(**v) for v in jobs.values() if isinstance(v, dict)]

    def remove_job(self, job_id: str) -> bool:
        jobs = self._load()
        if job_id in jobs:
            del jobs[job_id]
            self._save(jobs)
            return True
        return False

    def get_due_jobs(self, now: Optional[datetime] = None) -> List[ScheduledJob]:
        cur = now or datetime.now(timezone.utc)
        due: List[ScheduledJob] = []
        for job in self.list_jobs():
            if not job.enabled:
                continue
            try:
                nxt = datetime.fromisoformat(job.next_run.replace("Z", "+00:00"))
            except Exception:
                nxt = cur
            if cur >= nxt:
                due.append(job)
        return due

    def mark_executed(self, job_id: str, now: Optional[datetime] = None) -> Optional[ScheduledJob]:
        cur = now or datetime.now(timezone.utc)
        jobs = self._load()
        raw = jobs.get(job_id)
        if not raw:
            return None
        job = ScheduledJob(**raw)
        job.last_run = cur.isoformat().replace("+00:00", "Z")
        job.run_count += 1
        if job.interval == "once":
            job.enabled = False
            job.next_run = job.last_run
        else:
            job.next_run = (cur + VALID_INTERVALS[job.interval]).isoformat().replace("+00:00", "Z")
        jobs[job_id] = job.__dict__
        self._save(jobs)
        return job

    def run_due_jobs(
        self,
        executor: Optional[Callable[[ScheduledJob], Any]] = None,
        now: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """Execute all currently due jobs and advance their schedules."""
        cur = now or datetime.now(timezone.utc)
        results: List[Dict[str, Any]] = []
        for job in self.get_due_jobs(now=cur):
            if executor is not None:
                res = executor(job)
            else:
                from agents.assessment_pipeline import run_full_assessment

                res = run_full_assessment(
                    job.target,
                    authorized=job.authorized,
                    run_active_stages=not job.passive_only,
                    non_interactive=True,
                    skip_resource_check=True,
                )
            self.mark_executed(job.job_id, now=cur)
            results.append({"job_id": job.job_id, "target": job.target, "result": str(type(res).__name__)})
        return results
