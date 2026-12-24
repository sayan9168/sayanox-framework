"""
Sayanox Framework - Intelligent Context-Aware Directory & Path Discovery
Uses `gobuster` or `ffuf` (with strict rate limiting) OR built-in rate-limited Python HTTP discovery
with context-aware wordlists tailored to detected technologies (CMS, API, general web).

STRICT RULES:
  - Authorized targets only (strict scope enforcement)
  - Rate-limited active probes (prevents IP bans & overload)
  - Bounded wordlist size (hard safety cap to prevent aggressive flooding)
  - Read-only non-destructive GET/HEAD requests only
  - Audit logged
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

import requests

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter
from core.tool_manager import DEFAULT_TOOL_MANAGER, ToolManager


CONTEXT_WORDLISTS: Dict[str, List[str]] = {
    "general": [
        "robots.txt", "sitemap.xml", ".well-known/security.txt", "admin", "login",
        "dashboard", "backup", "status", "health", "docs", "swagger", "config",
    ],
    "cms": [
        "wp-login.php", "wp-admin/", "wp-json/", "xmlrpc.php", "readme.html",
        "administrator/", "admin/login.php",
    ],
    "api": [
        "api", "api/v1", "api/v2", "openapi.json", "swagger.json", "graphql",
        "api/docs", "api/health", "metrics",
    ],
    "sensitive": [
        ".env", ".git/HEAD", "server-status", "actuator/health", "phpinfo.php",
    ],
}


@dataclass
class DiscoveredPath:
    path: str
    url: str
    status_code: int
    content_length: Optional[int] = None
    note: str = ""


@dataclass
class DirDiscoveryResult:
    target: str
    scanner_used: str
    wordlist_contexts: List[str]
    discovered: List[DiscoveredPath] = field(default_factory=list)
    tested_count: int = 0
    errors: List[str] = field(default_factory=list)


def select_context_wordlist(technologies: Optional[Sequence[str]] = None, contexts: Optional[Sequence[str]] = None) -> tuple[List[str], List[str]]:
    """
    Build a context-aware path list based on detected technologies (e.g., WordPress -> cms,
    Express/Next.js/API -> api) plus standard web and sensitive-file hygiene checks.
    """
    chosen_contexts: List[str] = list(contexts) if contexts else ["general", "sensitive"]
    tech_blob = " ".join(technologies or []).lower()

    if any(k in tech_blob for k in ("wordpress", "joomla", "drupal", "cms")):
        if "cms" not in chosen_contexts:
            chosen_contexts.append("cms")
    if any(k in tech_blob for k in ("api", "swagger", "graphql", "express", "django", "laravel", "next.js", "spring")):
        if "api" not in chosen_contexts:
            chosen_contexts.append("api")

    seen = set()
    paths: List[str] = []
    for ctx in chosen_contexts:
        for p in CONTEXT_WORDLISTS.get(ctx.lower(), []):
            if p not in seen:
                seen.add(p)
                paths.append(p)
    return paths, chosen_contexts


def discover_directories(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    technologies: Optional[Sequence[str]] = None,
    contexts: Optional[Sequence[str]] = None,
    max_paths: int = 40,
    rate_limit_per_sec: int = 5,
    use_external_tool: bool = True,
    tool_manager: Optional[ToolManager] = None,
    http_get: Optional[Callable[..., object]] = None,
    run_fn: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
    timeout: float = 5.0,
) -> DirDiscoveryResult:
    """
    Perform intelligent, context-aware, rate-limited directory/path discovery using gobuster/ffuf
    or built-in Python HTTP prober. Strictly enforces scope, safety blocklist, rate limits, and audit logging.
    """
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return DirDiscoveryResult(target=target_url, scanner_used="blocked", wordlist_contexts=[], errors=[scope_msg])

    _, host = validate_target(target_url)
    base_url = target_url.strip().rstrip("/")
    if not base_url.lower().startswith(("http://", "https://")):
        base_url = f"http://{host}"

    paths, chosen_contexts = select_context_wordlist(technologies=technologies, contexts=contexts)
    bounded_paths = paths[: max(1, min(max_paths, 100))]  # Strict safety cap <= 100 paths

    tm = tool_manager or DEFAULT_TOOL_MANAGER
    audit = audit_logger or DEFAULT_AUDIT_LOGGER
    delay = max(0.2, 1.0 / max(1, rate_limit_per_sec))
    limiter = rate_limiter or RateLimiter(min_delay=delay)

    discovered: List[DiscoveredPath] = []
    errors: List[str] = []
    scanner_used = "builtin_dir_prober"

    # Try gobuster / ffuf if explicitly requested and installed
    if use_external_tool:
        ext_tool = None
        if tm.is_installed("ffuf"):
            ext_tool = "ffuf"
        elif tm.is_installed("gobuster"):
            ext_tool = "gobuster"

        if ext_tool:
            runner = run_fn or subprocess.run
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
                tf.write("\n".join(bounded_paths) + "\n")
                wl_path = tf.name
            try:
                if ext_tool == "ffuf":
                    cmd = ["ffuf", "-u", f"{base_url}/FUZZ", "-w", wl_path, "-rate", str(max(1, min(rate_limit_per_sec, 20))), "-s"]
                else:
                    cmd = ["gobuster", "dir", "-u", base_url, "-w", wl_path, "-q", "--delay", f"{int(delay * 1000)}ms"]
                if is_safe(" ".join(cmd)):
                    limiter.wait()
                    res = runner(cmd, capture_output=True, text=True, timeout=60)
                    out = getattr(res, "stdout", "") or ""
                    for line in out.splitlines():
                        m = re.search(r"(/?[A-Za-z0-9._/-]+)\s+\(Status:\s*(\d+)\)", line) or re.search(r"\[Status:\s*(\d+),\s*Size:\s*(\d+),\s*Words:\s*\d+,\s*Lines:\s*\d+,\s*Duration:[^\]]*\]\s*\|\s*URL\s*\|\s*(\S+)", line)
                        if m:
                            if ext_tool == "gobuster":
                                p, code = m.group(1).lstrip("/"), int(m.group(2))
                                u = f"{base_url}/{p}"
                                sz = None
                            else:
                                code, sz, u = int(m.group(1)), int(m.group(2)), m.group(3)
                                p = u.replace(base_url + "/", "")
                            if code in (200, 201, 204, 301, 302, 401, 403):
                                discovered.append(DiscoveredPath(path=p, url=u, status_code=code, content_length=sz))
                    scanner_used = ext_tool
            except Exception as e:
                errors.append(f"{ext_tool} failed ({e}); using built-in rate-limited prober.")
            finally:
                try:
                    os.unlink(wl_path)
                except Exception:
                    pass

    if scanner_used == "builtin_dir_prober":
        getter = http_get or requests.get
        for path in bounded_paths:
            limiter.wait()
            full_url = f"{base_url}/{path.lstrip('/')}"
            try:
                resp = getter(
                    full_url,
                    timeout=timeout,
                    allow_redirects=False,
                    headers={"User-Agent": "Sayanox-Authorized-PathAudit/1.0"},
                )
                code = getattr(resp, "status_code", None)
                headers = getattr(resp, "headers", {}) or {}
                clen = int(headers.get("content-length")) if str(headers.get("content-length", "")).isdigit() else len(getattr(resp, "text", "") or "")
                if code in (200, 201, 204, 301, 302, 401, 403):
                    note = "Requires authentication" if code in (401, 403) else "Accessible resource"
                    if path in (".env", ".git/HEAD") and code == 200:
                        note = "HIGH RISK: Sensitive file publicly accessible!"
                    discovered.append(DiscoveredPath(path=path, url=full_url, status_code=code, content_length=clen, note=note))
            except Exception as e:
                errors.append(f"{path}: {e}")
                break  # Stop early if target unreachable

    audit.record(
        event_type="dir_discovery",
        mission="Intelligent Directory Discovery",
        target=host,
        command=f"{scanner_used} {base_url}",
        safety_status="SAFE_RATE_LIMITED",
        approved=True,
        metadata={"tested": len(bounded_paths), "found": len(discovered), "contexts": chosen_contexts},
    )

    return DirDiscoveryResult(
        target=host,
        scanner_used=scanner_used,
        wordlist_contexts=chosen_contexts,
        discovered=discovered,
        tested_count=len(bounded_paths),
        errors=errors,
    )
