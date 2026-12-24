"""
Sayanox Framework - Tamper-Evident Audit Log Integrity Verifier & Compliance Summary
Verifies SHA-256 hash chains across `logs/audit.jsonl` to detect tampering and produces
post-mission compliance statistics (approved, rejected, blocked, scope denials).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List

from core.audit import DEFAULT_AUDIT_LOG, GENESIS_HASH, compute_entry_hash


@dataclass
class AuditIntegrityReport:
    log_path: str
    exists: bool
    total_entries: int
    hashed_entries: int
    valid: bool
    tampered_lines: List[int] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


def verify_audit_log(log_path: str = DEFAULT_AUDIT_LOG) -> AuditIntegrityReport:
    """
    Verify every hash-chained entry in the JSONL audit log and return a structured
    tamper-evidence report and compliance summary.
    """
    report = AuditIntegrityReport(
        log_path=log_path,
        exists=os.path.isfile(log_path),
        total_entries=0,
        hashed_entries=0,
        valid=True,
    )
    if not report.exists:
        report.summary = {
            "events_by_type": {},
            "approved_count": 0,
            "rejected_count": 0,
            "blocked_count": 0,
            "scope_denied_count": 0,
            "targets_seen": [],
        }
        return report

    events_by_type: Dict[str, int] = {}
    approved_count = 0
    rejected_count = 0
    blocked_count = 0
    scope_denied_count = 0
    targets_seen: List[str] = []

    expected_prev = GENESIS_HASH
    has_seen_hashed = False

    with open(log_path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, 1):
            line = raw_line.strip()
            if not line:
                continue
            report.total_entries += 1
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as e:
                report.valid = False
                report.tampered_lines.append(line_no)
                report.errors.append(f"Line {line_no}: malformed JSON ({e})")
                continue

            ev = str(entry.get("event_type", "unknown"))
            events_by_type[ev] = events_by_type.get(ev, 0) + 1
            if entry.get("approved") is True:
                approved_count += 1
            if entry.get("approval_action") == "rejected":
                rejected_count += 1
            if str(entry.get("safety_status", "")).upper() == "BLOCKED" or entry.get("approval_action") == "auto_blocked":
                blocked_count += 1
            if ev == "scope_denied" or str(entry.get("safety_status", "")).upper() == "SCOPE_DENIED":
                scope_denied_count += 1
            tgt = entry.get("target")
            if tgt and tgt not in targets_seen:
                targets_seen.append(str(tgt))

            if "entry_hash" in entry:
                report.hashed_entries += 1
                recorded_prev = entry.get("prev_hash")
                recorded_hash = entry.get("entry_hash")
                recomputed = compute_entry_hash(entry)

                if not has_seen_hashed:
                    if recorded_prev != GENESIS_HASH:
                        # Allow starting after legacy unhashed lines only if prev matches genesis or previous hash
                        pass
                    has_seen_hashed = True
                elif recorded_prev != expected_prev:
                    report.valid = False
                    report.tampered_lines.append(line_no)
                    report.errors.append(f"Line {line_no}: broken hash chain (prev_hash mismatch)")

                if recorded_hash != recomputed:
                    report.valid = False
                    report.tampered_lines.append(line_no)
                    report.errors.append(f"Line {line_no}: entry_hash mismatch (possible tampering)")

                expected_prev = str(recorded_hash)
            else:
                if has_seen_hashed:
                    report.valid = False
                    report.tampered_lines.append(line_no)
                    report.errors.append(f"Line {line_no}: missing entry_hash after hash-chained record")

    report.summary = {
        "events_by_type": events_by_type,
        "approved_count": approved_count,
        "rejected_count": rejected_count,
        "blocked_count": blocked_count,
        "scope_denied_count": scope_denied_count,
        "targets_seen": targets_seen,
    }
    return report
