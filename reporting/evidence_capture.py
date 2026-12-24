"""
Sayanox Framework - Evidence Screenshotter & Artifact Capturer
Captures terminal/command outputs and webpage snapshots (headers + HTML/text proof,
plus optional screenshot artifact hook) with SHA-256 integrity hashes and automatic secret redaction.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import requests

from core.vault import redact_secret


@dataclass
class EvidenceArtifact:
    evidence_id: str
    evidence_type: str  # "terminal_output", "webpage_snapshot", "screenshot"
    target: str
    timestamp: str
    file_path: str
    sha256: str
    summary: str


def _sanitize_filename(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", (text or "evidence").strip())
    return cleaned.strip("_")[:64] or "evidence"


def _scrub_secrets(text: str) -> str:
    """Redact common API key / password / Bearer token patterns before saving evidence artifacts."""
    if not text:
        return ""
    scrubbed = re.sub(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)(\S+)", r"\1[REDACTED]", text)
    scrubbed = re.sub(r"(?i)(api[_-]?key|password|passwd|secret|token)\s*([=:])\s*([^\s'\"&]+)", r"\1\2 [REDACTED]", scrubbed)
    return scrubbed


def _save_artifact(
    evidence_dir: str,
    evidence_id: str,
    evidence_type: str,
    target: str,
    content: str,
    extension: str = "txt",
    summary: str = "",
) -> EvidenceArtifact:
    os.makedirs(evidence_dir, exist_ok=True)
    ts = datetime.now(timezone.utc)
    ts_str = ts.isoformat().replace("+00:00", "Z")
    safe_target = _sanitize_filename(target or "target")
    ts_compact = ts.strftime("%Y%m%dT%H%M%SZ")
    file_name = f"{_sanitize_filename(evidence_id)}_{safe_target}_{ts_compact}.{extension}"
    file_path = os.path.join(evidence_dir, file_name)

    sanitized = _scrub_secrets(content)
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(sanitized)

    digest = hashlib.sha256(sanitized.encode("utf-8")).hexdigest()
    return EvidenceArtifact(
        evidence_id=evidence_id,
        evidence_type=evidence_type,
        target=target,
        timestamp=ts_str,
        file_path=file_path,
        sha256=digest,
        summary=summary or sanitized[:160].replace("\n", " "),
    )


def capture_terminal_evidence(
    target: str,
    command: str,
    output: str,
    evidence_id: Optional[str] = None,
    evidence_dir: str = "evidence",
) -> EvidenceArtifact:
    """Capture command and terminal output as a hashed, redacted proof artifact."""
    eid = evidence_id or f"ev-term-{hashlib.sha256((target + command).encode('utf-8')).hexdigest()[:8]}"
    body = (
        f"=== SAYANOX TERMINAL EVIDENCE ===\n"
        f"Target  : {target}\n"
        f"Command : {_scrub_secrets(command)}\n"
        f"--------------------------------\n"
        f"{output or '(no output)'}\n"
    )
    return _save_artifact(
        evidence_dir=evidence_dir,
        evidence_id=eid,
        evidence_type="terminal_output",
        target=target,
        content=body,
        extension="txt",
        summary=f"Terminal output for `{command[:80]}` ({len(output or '')} bytes)",
    )


def capture_webpage_snapshot(
    url: str,
    evidence_id: Optional[str] = None,
    evidence_dir: str = "evidence",
    http_get: Optional[Callable[..., object]] = None,
    timeout: float = 8.0,
    max_body_chars: int = 20000,
) -> EvidenceArtifact:
    """
    Capture a lightweight webpage proof snapshot (URL, HTTP status, headers, and HTML excerpt)
    as a structured JSON evidence file for vulnerability verification.
    """
    eid = evidence_id or f"ev-web-{hashlib.sha256(url.encode('utf-8')).hexdigest()[:8]}"
    getter = http_get or requests.get
    snapshot: Dict[str, Any] = {"url": url, "captured_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}
    try:
        resp = getter(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Sayanox-EvidenceCapture/1.0"},
        )
        headers = {str(k): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
        snapshot["status_code"] = getattr(resp, "status_code", None)
        snapshot["headers"] = headers
        snapshot["body_excerpt"] = (getattr(resp, "text", "") or "")[:max_body_chars]
        summary = f"HTTP {snapshot['status_code']} snapshot of {url}"
    except Exception as e:
        snapshot["error"] = str(e)
        summary = f"Webpage snapshot error for {url}: {e}"

    return _save_artifact(
        evidence_dir=evidence_dir,
        evidence_id=eid,
        evidence_type="webpage_snapshot",
        target=url,
        content=json.dumps(snapshot, indent=2, ensure_ascii=False),
        extension="json",
        summary=summary,
    )


def list_evidence_artifacts(evidence_dir: str = "evidence") -> List[str]:
    if not os.path.isdir(evidence_dir):
        return []
    return sorted(
        os.path.join(evidence_dir, fn)
        for fn in os.listdir(evidence_dir)
        if os.path.isfile(os.path.join(evidence_dir, fn))
    )
