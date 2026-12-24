"""
Sayanox Framework - Port & Service Fingerprinting
Intelligent port scanning with service & version detection using nmap and rustscan
(with automatic lightweight fallback to masscan or bounded rate-limited Python TCP connect scanner).
Strict rules: authorized scope required, bounded port counts, rate-limited, blocklist enforced.
"""

from __future__ import annotations

import re
import socket
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger
from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter
from core.tool_manager import DEFAULT_TOOL_MANAGER, ToolManager


DEFAULT_COMMON_PORTS: Tuple[int, ...] = (
    21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432, 6379, 8000, 8080, 8443,
    8888, 9200, 27017,
)

WELL_KNOWN_SERVICES: Dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    8888: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}


@dataclass
class PortFinding:
    port: int
    state: str
    service: str = "unknown"
    version: str = ""
    banner: str = ""


@dataclass
class PortScanResult:
    target: str
    scanner_used: str
    ports: List[PortFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    authorized_scope: str = ""


def parse_nmap_grepable(stdout: str) -> List[PortFinding]:
    """Parse `nmap -sV -oG -` output into structured PortFinding objects."""
    findings: List[PortFinding] = []
    for line in (stdout or "").splitlines():
        if "Ports:" not in line:
            continue
        ports_section = line.split("Ports:", 1)[1]
        for entry in ports_section.split(","):
            parts = [p.strip() for p in entry.strip().split("/")]
            if len(parts) >= 2 and parts[0].isdigit():
                port = int(parts[0])
                state = parts[1]
                service = parts[4] if len(parts) > 4 and parts[4] else WELL_KNOWN_SERVICES.get(port, "unknown")
                version = parts[6] if len(parts) > 6 and parts[6] else ""
                if state == "open":
                    findings.append(PortFinding(port=port, state=state, service=service, version=version))
    return findings


def parse_rustscan_ports(stdout: str) -> List[int]:
    """Extract open port numbers reported by rustscan."""
    ports: List[int] = []
    for m in re.finditer(r"Open\s+[^\s:]+:(\d+)", stdout or "", flags=re.IGNORECASE):
        p = int(m.group(1))
        if p not in ports:
            ports.append(p)
    return sorted(ports)


def _builtin_tcp_probe(
    host: str,
    ports: Sequence[int],
    timeout: float = 0.6,
    rate_limiter: Optional[RateLimiter] = None,
    connect_fn: Optional[Callable[[str, int, float], Tuple[bool, str]]] = None,
) -> List[PortFinding]:
    """Safe, bounded, rate-limited Python TCP connect & banner grabber fallback."""
    limiter = rate_limiter or RateLimiter(min_delay=0.05)
    findings: List[PortFinding] = []
    for port in ports[:50]:  # Strict safety cap: at most 50 ports in built-in fallback
        limiter.wait()
        service = WELL_KNOWN_SERVICES.get(port, "unknown")
        if connect_fn:
            is_open, banner = connect_fn(host, port, timeout)
        else:
            is_open, banner = _default_tcp_connect(host, port, timeout)
        if is_open:
            findings.append(PortFinding(port=port, state="open", service=service, version=banner[:80], banner=banner[:120]))
    return findings


def _default_tcp_connect(host: str, port: int, timeout: float) -> Tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 0.4))
            banner = ""
            try:
                data = sock.recv(256)
                banner = data.decode("utf-8", errors="ignore").strip()
            except Exception:
                pass
            return True, banner
    except Exception:
        return False, ""


def scan_ports(
    target: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    ports: Optional[Sequence[int]] = None,
    timeout: int = 60,
    tool_manager: Optional[ToolManager] = None,
    run_fn: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
    audit_logger: Optional[AuditLogger] = None,
    mission: str = "Port & Service Fingerprinting",
    low_resource: bool = False,
    connect_fn: Optional[Callable[[str, int, float], Tuple[bool, str]]] = None,
) -> PortScanResult:
    """
    Perform intelligent, rate-limited port & service fingerprinting using nmap / rustscan,
    switching automatically to lightweight fallbacks when primary tools are unavailable or too heavy.
    Strict rules: target authorization required, safety blocklist verified, audit logged.
    """
    ok, scope_msg = check_target_authorization(target, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return PortScanResult(target=target, scanner_used="none", errors=[scope_msg], authorized_scope="DENIED")

    _, host = validate_target(target)
    port_list = list(ports) if ports is not None else list(DEFAULT_COMMON_PORTS)
    # Sanitize port numbers strictly
    valid_ports = [p for p in port_list if isinstance(p, int) and 1 <= p <= 65535][:100]
    port_csv = ",".join(str(p) for p in valid_ports)

    tm = tool_manager or DEFAULT_TOOL_MANAGER
    runner = run_fn or subprocess.run
    limiter = rate_limiter or RateLimiter(min_delay=0.5)
    audit = audit_logger or DEFAULT_AUDIT_LOGGER

    selection = tm.select_tool_with_fallback("nmap", low_resource=low_resource)
    selected_tool = selection.get("selected")
    findings: List[PortFinding] = []
    errors: List[str] = []
    scanner_used = "builtin_tcp_port_scan"

    if selected_tool == "nmap":
        cmd = ["nmap", "-sT", "-sV", "--version-light", "-Pn", "-oG", "-"]
        if ports:
            cmd.extend(["-p", port_csv])
        else:
            cmd.extend(["--top-ports", "20"])
        cmd.append(host)
        if not is_safe(" ".join(cmd)):
            return PortScanResult(target=host, scanner_used="blocked", errors=["Command blocked by safety blocklist."])
        limiter.wait()
        try:
            res = runner(cmd, capture_output=True, text=True, timeout=timeout)
            out = getattr(res, "stdout", "") or ""
            findings = parse_nmap_grepable(out)
            scanner_used = "nmap"
            audit.record(
                event_type="recon_port_scan",
                mission=mission,
                target=host,
                command=" ".join(cmd),
                safety_status="SAFE",
                approved=True,
                exit_code=getattr(res, "returncode", 0),
                output_preview=out[:300],
            )
        except Exception as e:
            errors.append(f"nmap failed ({e}); switching to lightweight fallback.")

    if not findings and (selected_tool == "rustscan" or errors):
        if tm.is_installed("rustscan"):
            rs_cmd = ["rustscan", "-a", host, "--greppable", "-g"]
            if ports:
                rs_cmd.extend(["-p", port_csv])
            if is_safe(" ".join(rs_cmd)):
                limiter.wait()
                try:
                    res = runner(rs_cmd, capture_output=True, text=True, timeout=timeout)
                    open_ports = parse_rustscan_ports(getattr(res, "stdout", "") or "")
                    for p in open_ports:
                        findings.append(PortFinding(port=p, state="open", service=WELL_KNOWN_SERVICES.get(p, "unknown")))
                    scanner_used = "rustscan"
                except Exception as e:
                    errors.append(f"rustscan fallback failed: {e}")

    if scanner_used == "builtin_tcp_port_scan" or (not findings and not errors):
        if not findings:
            findings = _builtin_tcp_probe(host, valid_ports, rate_limiter=limiter, connect_fn=connect_fn)
            if selected_tool is None:
                scanner_used = "builtin_tcp_port_scan (fallback)"
            audit.record(
                event_type="recon_port_scan_fallback",
                mission=mission,
                target=host,
                command=f"builtin_tcp_port_scan {host}",
                safety_status="SAFE",
                approved=True,
                exit_code=0,
                output_preview=f"Found {len(findings)} open port(s)",
            )

    return PortScanResult(
        target=host,
        scanner_used=scanner_used,
        ports=sorted(findings, key=lambda x: x.port),
        errors=errors,
        authorized_scope=scope_msg,
    )
