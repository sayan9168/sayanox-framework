"""
Sayanox Framework - Phone-Friendly Sanitized Report Share & Checksum Utility
Creates a self-contained, secret-redacted Markdown/HTML report snapshot in `reports/share/`
with a SHA-256 integrity manifest and a compact phone-readable plain-text digest.
Supports optional `termux-clipboard-set` and `termux-share` on Android/Termux with
graceful pure-Python fallback on Linux.

STRICT RULES: Secrets redacted before sharing, hash-chained integrity included, audit logged.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.vault import redact_secret
from reporting.posture_score import compute_posture_score
from reporting.risk_scorer import score_findings_list


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secret(obj)
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(s in str(k).lower() for s in ("secret", "password", "token", "api_key")) and isinstance(v, str) and v:
                out[k] = redact_secret(v)
            else:
                out[k] = _redact_obj(v)
        return out
    return obj


def build_shareable_report_bundle(
    findings: Sequence[Dict[str, Any]],
    target: str = "Authorized Target",
    output_dir: str = "reports/share",
    fmt: str = "md",
    clipboard: bool = False,
    audit_logger: Optional[AuditLogger] = None,
) -> Dict[str, Any]:
    """
    Generate a sanitized, checksum-verified shareable report file and phone-friendly summary text.
    """
    sanitized = _redact_obj(list(findings))
    scored = score_findings_list(sanitized)
    card = compute_posture_score(scored, target=target)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    digest_lines = [
        f"[SAYANOX SECURITY DIGEST] {target}",
        f"Posture: {card.overall_score}/100 (Grade {card.grade}) | Findings: {len(scored)}",
    ]
    for idx, f in enumerate(scored[:5], 1):
        digest_lines.append(f" {idx}. [{f.get('severity', 'INFO')}] {f.get('title', 'Finding')}")
    summary_text = "\n".join(digest_lines)

    os.makedirs(output_dir, exist_ok=True)
    ext = "html" if fmt.lower() == "html" else "md"
    slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in target.lower())[:32] or "report"
    out_path = os.path.join(output_dir, f"sayanox_{slug}_{ts}.{ext}")

    if ext == "html":
        from reporting.html_report import render_html_report
        content = render_html_report(scored, target=target)
    else:
        from reporting.markdown_report import render_markdown_report
        content = render_markdown_report(scored, target=target, mission="Sanitized Shareable Security Report")

    sha256_hex = hashlib.sha256(content.encode("utf-8")).hexdigest()
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "target": target,
        "file_path": out_path,
        "format": ext,
        "posture_score": card.overall_score,
        "grade": card.grade,
        "findings_count": len(scored),
        "sha256": sha256_hex,
        "summary_text": summary_text,
    }
    manifest_path = out_path + ".sha256.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    clipboard_copied = False
    if clipboard and shutil.which("termux-clipboard-set"):
        try:
            subprocess.run(["termux-clipboard-set", summary_text], timeout=3, check=False)
            clipboard_copied = True
        except Exception:
            pass

    (audit_logger or DEFAULT_AUDIT_LOGGER).record(
        event_type="shareable_report_created",
        mission="Sanitized Shareable Report Export",
        target=target,
        command=f"share_report {out_path}",
        safety_status="SAFE_REDACTED_EXPORT",
        approved=True,
        metadata={"sha256": sha256_hex[:16], "format": ext, "findings": len(scored)},
    )
    return {
        "ok": True,
        "report_file": out_path,
        "manifest_file": manifest_path,
        "sha256": sha256_hex,
        "clipboard_copied": clipboard_copied,
        "summary_text": summary_text,
    }
