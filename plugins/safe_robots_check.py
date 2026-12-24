"""
Sayanox Framework - Sample Modular Plugin (Safe Security.txt / Robots.txt Hygiene Check)
Demonstrates adding new agents and tools cleanly without modifying core code.
"""

from __future__ import annotations

from typing import Any, Callable, Dict

import requests

from core.safety import check_target_authorization, validate_target


AGENT_SPEC = {
    "name": "hygiene",
    "description": "Safe HTTP security.txt and robots.txt hygiene audit agent (authorized targets only).",
    "version": "1.0.0",
}

TOOL_SPEC = {
    "name": "hygiene_headers",
    "description": "Checks /.well-known/security.txt and /robots.txt on an authorized target.",
    "version": "1.0.0",
}


def generate_command(mission: str) -> str:
    """Produce a safe, read-only curl HEAD/command for the hygiene agent."""
    valid, host = validate_target(mission.split()[-1] if mission else "")
    if not valid:
        return "whois localhost"
    return f"curl -sS -I http://{host}/.well-known/security.txt"


def run_tool(
    target: str,
    authorized: bool = False,
    http_get: Callable[..., object] = requests.get,
) -> Dict[str, Any]:
    """Check presence of /.well-known/security.txt and /robots.txt safely on an authorized target."""
    ok, msg = check_target_authorization(target, authorized=authorized)
    if not ok:
        return {"target": target, "allowed": False, "error": msg}
    _, host = validate_target(target)
    base = target if target.lower().startswith(("http://", "https://")) else f"http://{host}"
    results: Dict[str, Any] = {"target": host, "allowed": True, "checks": {}}
    for path in ("/.well-known/security.txt", "/robots.txt"):
        try:
            r = http_get(f"{base.rstrip('/')}{path}", timeout=5)
            results["checks"][path] = {"status_code": getattr(r, "status_code", None)}
        except Exception as e:
            results["checks"][path] = {"error": str(e)}
    return results
