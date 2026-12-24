"""
Sayanox Framework - Subdomain Enumeration Engine
Multi-threaded subdomain discovery using subfinder, amass, and dnsx,
with strict target validation, scope authorization, bounded concurrency,
and offline/passive fallback when external CLI tools are not installed.
"""

from __future__ import annotations

import json
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter
from core.tool_manager import DEFAULT_TOOL_MANAGER, ToolManager


COMMON_SUBDOMAIN_PREFIXES = (
    "www", "api", "mail", "dev", "staging", "admin", "app", "portal",
    "cdn", "vpn", "test", "m", "docs", "status", "auth",
)


@dataclass
class SubdomainResult:
    target: str
    subdomains: List[str] = field(default_factory=list)
    sources: Dict[str, List[str]] = field(default_factory=dict)
    resolved: Dict[str, List[str]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    authorized_scope: str = ""


def _clean_subdomain(line: str, root_domain: str) -> Optional[str]:
    token = line.strip().lower().rstrip(".")
    token = re.sub(r"^\*\.", "", token)
    if not token:
        return None
    if token == root_domain or token.endswith("." + root_domain):
        valid, norm = validate_target(token)
        if valid:
            return norm
    return None


def _run_enum_tool(
    tool: str,
    domain: str,
    run_fn: Callable[..., object],
    timeout: int = 60,
) -> Tuple[str, List[str], Optional[str]]:
    if tool == "subfinder":
        cmd = ["subfinder", "-silent", "-d", domain]
    elif tool == "amass":
        cmd = ["amass", "enum", "-passive", "-d", domain]
    elif tool == "dnsx":
        # Passive candidate probe via dnsx
        candidates = "\n".join(f"{p}.{domain}" for p in COMMON_SUBDOMAIN_PREFIXES)
        cmd = ["dnsx", "-silent", "-a"]
        try:
            res = run_fn(cmd, input=candidates, capture_output=True, text=True, timeout=timeout)
            if getattr(res, "returncode", 1) == 0:
                found = [_clean_subdomain(ln, domain) for ln in (getattr(res, "stdout", "") or "").splitlines()]
                return tool, [s for s in found if s], None
            return tool, [], f"dnsx exited with code {getattr(res, 'returncode', -1)}"
        except Exception as e:
            return tool, [], str(e)
    else:
        return tool, [], f"Unsupported enum tool: {tool}"

    # Verify command string passes strict safety blocklist
    if not is_safe(" ".join(cmd)):
        return tool, [], f"Command blocked by safety policy: {cmd}"

    try:
        res = run_fn(cmd, capture_output=True, text=True, timeout=timeout)
        out = getattr(res, "stdout", "") or ""
        found = [_clean_subdomain(ln, domain) for ln in out.splitlines()]
        return tool, sorted({s for s in found if s}), None
    except Exception as e:
        return tool, [], str(e)


def _resolve_host(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({item[4][0] for item in infos if item[4]})
    except Exception:
        return []


def enumerate_subdomains(
    target: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    tools: Sequence[str] = ("subfinder", "amass", "dnsx"),
    max_workers: int = 4,
    resolve_dns: bool = True,
    timeout: int = 60,
    tool_manager: Optional[ToolManager] = None,
    run_fn: Optional[Callable[..., object]] = None,
    resolver_fn: Optional[Callable[[str], List[str]]] = None,
    offline_candidates: Optional[Sequence[str]] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> SubdomainResult:
    """
    Multi-threaded subdomain discovery using subfinder, amass, and dnsx.
    Strictly validates target and authorization scope. Falls back gracefully
    to bounded passive DNS resolution when external CLI tools are missing.
    """
    ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return SubdomainResult(target=target, errors=[scope_msg], authorized_scope="DENIED")

    _, domain = validate_target(target)
    tm = tool_manager or DEFAULT_TOOL_MANAGER
    runner = run_fn or subprocess.run
    resolver = resolver_fn or _resolve_host
    limiter = rate_limiter or RateLimiter(min_delay=0.1)

    available_tools = [t for t in tools if tm.is_installed(t)]
    sources: Dict[str, List[str]] = {}
    errors: List[str] = []
    discovered: Set[str] = set()

    bounded_workers = max(1, min(max_workers, 8))

    if available_tools:
        with ThreadPoolExecutor(max_workers=min(bounded_workers, len(available_tools))) as pool:
            futures = {
                pool.submit(_run_enum_tool, tool, domain, runner, timeout): tool
                for tool in available_tools
            }
            for fut in as_completed(futures):
                tool_name, subs, err = fut.result()
                sources[tool_name] = subs
                discovered.update(subs)
                if err:
                    errors.append(f"{tool_name}: {err}")
    else:
        # Lightweight built-in passive DNS candidate fallback (strictly rate-limited, bounded threads)
        prefixes = list(offline_candidates) if offline_candidates is not None else list(COMMON_SUBDOMAIN_PREFIXES[:8])
        resolved_map: Dict[str, List[str]] = {}

        def _probe(prefix: str) -> Tuple[str, List[str]]:
            host = f"{prefix.strip().lower()}.{domain}"
            limiter.wait()
            ips = resolver(host)
            return host, ips

        with ThreadPoolExecutor(max_workers=bounded_workers) as pool:
            futs = [pool.submit(_probe, p) for p in prefixes[:20]]
            for fut in as_completed(futs):
                host, ips = fut.result()
                if ips:
                    discovered.add(host)
                    resolved_map[host] = ips
        sources["builtin_passive_dns"] = sorted(discovered)
        if resolve_dns:
            return SubdomainResult(
                target=domain,
                subdomains=sorted(discovered),
                sources=sources,
                resolved=resolved_map,
                errors=errors,
                authorized_scope=scope_msg,
            )

    resolved: Dict[str, List[str]] = {}
    if resolve_dns and discovered:
        subs_list = sorted(discovered)[:50]
        with ThreadPoolExecutor(max_workers=bounded_workers) as pool:
            futs = {pool.submit(resolver, sub): sub for sub in subs_list}
            for fut in as_completed(futs):
                sub = futs[fut]
                ips = fut.result()
                if ips:
                    resolved[sub] = ips

    return SubdomainResult(
        target=domain,
        subdomains=sorted(discovered),
        sources=sources,
        resolved=resolved,
        errors=errors,
        authorized_scope=scope_msg,
    )
