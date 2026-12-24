"""
Sayanox Framework - DNS History & Archive Lookup
Retrieves live DNS records, maintains local historical DNS snapshots for diffing,
and queries archived URLs (Wayback Machine CDX API when online) for deeper reconnaissance.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter
from core.tool_manager import DEFAULT_TOOL_MANAGER, ToolManager


DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


@dataclass
class DnsArchiveResult:
    target: str
    current_dns: Dict[str, List[str]] = field(default_factory=dict)
    historical_dns_changes: List[Dict[str, Any]] = field(default_factory=list)
    archived_urls: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _query_socket_dns(domain: str) -> Dict[str, List[str]]:
    records: Dict[str, List[str]] = {"A": [], "AAAA": []}
    try:
        infos = socket.getaddrinfo(domain, None)
        for fam, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if fam == socket.AF_INET and ip not in records["A"]:
                records["A"].append(ip)
            elif fam == socket.AF_INET6 and ip not in records["AAAA"]:
                records["AAAA"].append(ip)
    except Exception:
        pass
    return {k: v for k, v in records.items() if v}


def _query_dig_dns(
    domain: str,
    run_fn: Callable[..., object],
    timeout: int = 10,
) -> Dict[str, List[str]]:
    records: Dict[str, List[str]] = {}
    for rtype in DNS_TYPES:
        cmd = ["dig", "+short", rtype, domain]
        if not is_safe(" ".join(cmd)):
            continue
        try:
            res = run_fn(cmd, capture_output=True, text=True, timeout=timeout)
            lines = [ln.strip() for ln in (getattr(res, "stdout", "") or "").splitlines() if ln.strip()]
            if lines:
                records[rtype] = lines
        except Exception:
            continue
    return records


def _query_dnsx_dns(
    domain: str,
    run_fn: Callable[..., object],
    timeout: int = 15,
) -> Dict[str, List[str]]:
    cmd = ["dnsx", "-silent", "-json", "-a", "-aaaa", "-mx", "-ns", "-txt", "-cname", "-d", domain]
    if not is_safe(" ".join(cmd)):
        return {}
    try:
        res = run_fn(cmd, capture_output=True, text=True, timeout=timeout)
        records: Dict[str, List[str]] = {}
        for line in (getattr(res, "stdout", "") or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    mapping = [("a", "A"), ("aaaa", "AAAA"), ("mx", "MX"), ("ns", "NS"), ("txt", "TXT"), ("cname", "CNAME")]
                    for k, label in mapping:
                        vals = obj.get(k)
                        if isinstance(vals, list) and vals:
                            records[label] = [str(v) for v in vals]
            except json.JSONDecodeError:
                continue
        return records
    except Exception:
        return {}


def update_local_dns_history(
    domain: str,
    current_records: Dict[str, List[str]],
    history_file: str = ".sayanox_dns_history.json",
) -> List[Dict[str, Any]]:
    """
    Persist current DNS snapshot locally and compute historical changes compared to previous runs.
    """
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    data: Dict[str, Any] = {}
    if os.path.isfile(history_file):
        try:
            with open(history_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    domain_history: List[Dict[str, Any]] = list(data.get(domain, []))
    changes: List[Dict[str, Any]] = []

    if domain_history:
        prev_records = domain_history[-1].get("records", {})
        all_keys = set(prev_records.keys()) | set(current_records.keys())
        for rtype in sorted(all_keys):
            old_vals = sorted(prev_records.get(rtype, []))
            new_vals = sorted(current_records.get(rtype, []))
            if old_vals != new_vals:
                changes.append({
                    "record_type": rtype,
                    "previous": old_vals,
                    "current": new_vals,
                    "observed_at": now,
                })

    domain_history.append({"timestamp": now, "records": current_records})
    data[domain] = domain_history[-25:]  # Keep last 25 snapshots per domain
    try:
        with open(history_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
    return changes


def query_wayback_archive(
    domain: str,
    limit: int = 25,
    timeout: float = 8.0,
    http_get: Optional[Callable[..., object]] = None,
) -> Tuple[List[str], Optional[str]]:
    """Fetch historical archived URLs from the Wayback Machine CDX API."""
    url = "https://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"{domain}/*",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
        "limit": str(max(1, min(limit, 100))),
    }
    getter = http_get or requests.get
    try:
        resp = getter(url, params=params, timeout=timeout, headers={"User-Agent": "Sayanox-SafeRecon/1.0"})
        if getattr(resp, "status_code", 0) == 200:
            rows = resp.json()
            urls: List[str] = []
            if isinstance(rows, list):
                for row in rows[1:]:  # Skip header row ["original"]
                    if isinstance(row, list) and row and isinstance(row[0], str):
                        urls.append(row[0])
            return urls, None
        return [], f"Archive API returned HTTP {getattr(resp, 'status_code', 'error')}"
    except Exception as e:
        return [], f"Archive lookup failed: {e}"


def lookup_dns_and_archive(
    target: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    include_archive: bool = True,
    limit: int = 25,
    history_file: Optional[str] = None,
    tool_manager: Optional[ToolManager] = None,
    run_fn: Optional[Callable[..., object]] = None,
    socket_dns_fn: Optional[Callable[[str], Dict[str, List[str]]]] = None,
    http_get: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> DnsArchiveResult:
    """
    Retrieve DNS records, historical DNS diffs, and archived URLs for deeper reconnaissance.
    Strictly validates target and allowed scope; degrades gracefully offline.
    """
    ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return DnsArchiveResult(target=target, errors=[scope_msg])

    _, domain = validate_target(target)
    tm = tool_manager or DEFAULT_TOOL_MANAGER
    runner = run_fn or subprocess.run
    limiter = rate_limiter or RateLimiter(min_delay=0.2)

    current_dns: Dict[str, List[str]] = {}
    sources: List[str] = []
    errors: List[str] = []

    limiter.wait()
    if tm.is_installed("dnsx"):
        current_dns = _query_dnsx_dns(domain, runner)
        if current_dns:
            sources.append("dnsx")
    if not current_dns and tm.is_installed("dig"):
        current_dns = _query_dig_dns(domain, runner)
        if current_dns:
            sources.append("dig")
    if not current_dns:
        sock_fn = socket_dns_fn or _query_socket_dns
        current_dns = sock_fn(domain)
        if current_dns:
            sources.append("socket_dns")

    hist_changes: List[Dict[str, Any]] = []
    if history_file is not None:
        hist_changes = update_local_dns_history(domain, current_dns, history_file=history_file)
        sources.append("local_dns_history")

    archived_urls: List[str] = []
    if include_archive:
        limiter.wait()
        urls, err = query_wayback_archive(domain, limit=limit, http_get=http_get)
        archived_urls = urls
        if urls:
            sources.append("wayback_cdx")
        if err:
            errors.append(err)

    return DnsArchiveResult(
        target=domain,
        current_dns=current_dns,
        historical_dns_changes=hist_changes,
        archived_urls=archived_urls,
        sources=sources,
        errors=errors,
    )
