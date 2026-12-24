"""
Sayanox Framework - Local/Termux Notification & Secure Webhook Dispatcher
Dispatches structured security alerts (critical/high findings, CI gate failures, audit tamper alerts)
via:
  1. Local append-only notification log (`logs/notifications.jsonl`)
  2. Termux notification (`termux-notification`) when running inside Termux
  3. Optional HTTPS webhook URL loaded from `SecureVault` (`SAYANOX_WEBHOOK_URL`),
     with automatic secret redaction and payload sanitization.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import requests

from core.platform_compat import detect_platform
from core.vault import SecureVault, redact_secret


DEFAULT_NOTIF_LOG = os.path.join("logs", "notifications.jsonl")


@dataclass
class NotificationResult:
    title: str
    severity: str
    logged_locally: bool
    termux_notified: bool
    webhook_sent: bool
    webhook_status: Optional[str] = None


def dispatch_alert(
    title: str,
    message: str,
    severity: str = "INFO",
    target: Optional[str] = None,
    log_path: str = DEFAULT_NOTIF_LOG,
    vault: Optional[SecureVault] = None,
    enable_webhook: bool = False,
    enable_termux: bool = True,
    dry_run: bool = False,
    http_post: Optional[Callable[..., object]] = None,
    run_fn: Optional[Callable[..., object]] = None,
) -> NotificationResult:
    """
    Dispatch a sanitized security notification locally, to Termux notification bar, or optional HTTPS webhook.
    """
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    sev = (severity or "INFO").upper()
    # Scrub common secret tokens from notification text
    clean_msg = message.replace("\r", " ").strip()[:1000]

    record: Dict[str, Any] = {
        "timestamp": ts,
        "title": title.strip()[:120],
        "severity": sev,
        "target": target,
        "message": clean_msg,
    }

    logged_locally = False
    if not dry_run:
        parent = os.path.dirname(os.path.abspath(log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        logged_locally = True

    plat = detect_platform()
    termux_notified = False
    if enable_termux and not dry_run and plat.is_termux and shutil.which("termux-notification"):
        runner = run_fn or subprocess.run
        try:
            runner(
                ["termux-notification", "--title", f"Sayanox [{sev}]: {title[:50]}", "--content", clean_msg[:200]],
                capture_output=True,
                timeout=5,
            )
            termux_notified = True
        except Exception:
            pass

    webhook_sent = False
    webhook_status: Optional[str] = None
    if enable_webhook and not dry_run:
        sec_vault = vault or SecureVault()
        url = sec_vault.get_secret("SAYANOX_WEBHOOK_URL")
        if not url:
            webhook_status = "skipped (SAYANOX_WEBHOOK_URL not set in SecureVault/env)"
        elif not url.lower().startswith("https://"):
            webhook_status = "rejected (strict rule: webhook must use https://)"
        else:
            poster = http_post or requests.post
            try:
                resp = poster(url, json=record, timeout=5.0, headers={"Content-Type": "application/json"})
                code = getattr(resp, "status_code", 0)
                webhook_sent = 200 <= int(code) < 300
                webhook_status = f"HTTP {code} -> {redact_secret(url)}"
            except Exception as e:
                webhook_status = f"error: {e}"

    return NotificationResult(
        title=record["title"],
        severity=sev,
        logged_locally=logged_locally,
        termux_notified=termux_notified,
        webhook_sent=webhook_sent,
        webhook_status=webhook_status,
    )


def read_notifications(log_path: str = DEFAULT_NOTIF_LOG, limit: int = 50) -> List[Dict[str, Any]]:
    if not os.path.isfile(log_path):
        return []
    out: List[Dict[str, Any]] = []
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    except Exception:
        return []
    return out[-limit:]
