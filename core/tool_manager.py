"""
Sayanox Framework - Dynamic Tool Management
Provides:
  1. Auto-Dependency Installer (apt / Termux pkg / pip / git+go)
  2. Tool Version Validator (version parsing & mission compatibility matrix)
  3. Lightweight Fallbacks (switches to lighter alternatives or built-in Python scanners)
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.platform_compat import build_pkg_install_cmd, detect_platform, resolve_tool_path


@dataclass(frozen=True)
class ToolSpec:
    """Metadata for a supported security tool."""
    name: str
    min_version: str
    version_flags: Tuple[str, ...]
    pkg_name: str
    pip_name: Optional[str]
    git_repo: Optional[str]
    missions: Tuple[str, ...]
    fallbacks: Tuple[str, ...]
    builtin_fallback: Optional[str] = None


TOOL_SPECS: Dict[str, ToolSpec] = {
    "subfinder": ToolSpec(
        name="subfinder",
        min_version="2.5.0",
        version_flags=("-version", "--version"),
        pkg_name="subfinder",
        pip_name=None,
        git_repo="https://github.com/projectdiscovery/subfinder.git",
        missions=("recon",),
        fallbacks=("amass", "dnsx"),
        builtin_fallback="builtin_dns_enum",
    ),
    "amass": ToolSpec(
        name="amass",
        min_version="3.19.0",
        version_flags=("-version", "--version"),
        pkg_name="amass",
        pip_name=None,
        git_repo="https://github.com/owasp-amass/amass.git",
        missions=("recon",),
        fallbacks=("subfinder", "dnsx"),
        builtin_fallback="builtin_dns_enum",
    ),
    "dnsx": ToolSpec(
        name="dnsx",
        min_version="1.1.0",
        version_flags=("-version", "--version"),
        pkg_name="dnsx",
        pip_name=None,
        git_repo="https://github.com/projectdiscovery/dnsx.git",
        missions=("recon",),
        fallbacks=("dig", "nslookup"),
        builtin_fallback="builtin_dns_lookup",
    ),
    "whois": ToolSpec(
        name="whois",
        min_version="5.0.0",
        version_flags=("--version", "-v"),
        pkg_name="whois",
        pip_name=None,
        git_repo=None,
        missions=("recon",),
        fallbacks=("dig", "nslookup"),
        builtin_fallback="builtin_socket_dns",
    ),
    "nmap": ToolSpec(
        name="nmap",
        min_version="7.80",
        version_flags=("--version", "-V"),
        pkg_name="nmap",
        pip_name=None,
        git_repo=None,
        missions=("recon", "exploit"),
        fallbacks=("rustscan", "masscan"),
        builtin_fallback="builtin_tcp_port_scan",
    ),
    "rustscan": ToolSpec(
        name="rustscan",
        min_version="2.1.0",
        version_flags=("--version", "-V"),
        pkg_name="rustscan",
        pip_name=None,
        git_repo="https://github.com/RustScan/RustScan.git",
        missions=("recon", "exploit"),
        fallbacks=("masscan", "nmap"),
        builtin_fallback="builtin_tcp_port_scan",
    ),
    "masscan": ToolSpec(
        name="masscan",
        min_version="1.3.0",
        version_flags=("--version", "-V"),
        pkg_name="masscan",
        pip_name=None,
        git_repo=None,
        missions=("recon",),
        fallbacks=("nmap",),
        builtin_fallback="builtin_tcp_port_scan",
    ),
    "whatweb": ToolSpec(
        name="whatweb",
        min_version="0.5.5",
        version_flags=("--version", "-V"),
        pkg_name="whatweb",
        pip_name=None,
        git_repo=None,
        missions=("recon", "exploit"),
        fallbacks=("curl",),
        builtin_fallback="builtin_wappalyzer_probe",
    ),
    "gobuster": ToolSpec(
        name="gobuster",
        min_version="3.5.0",
        version_flags=("version", "--version"),
        pkg_name="gobuster",
        pip_name=None,
        git_repo=None,
        missions=("exploit",),
        fallbacks=("ffuf",),
        builtin_fallback="builtin_dir_prober",
    ),
    "ffuf": ToolSpec(
        name="ffuf",
        min_version="2.0.0",
        version_flags=("-V", "--version"),
        pkg_name="ffuf",
        pip_name=None,
        git_repo="https://github.com/ffuf/ffuf.git",
        missions=("exploit",),
        fallbacks=("gobuster",),
        builtin_fallback="builtin_dir_prober",
    ),
    "sqlmap": ToolSpec(
        name="sqlmap",
        min_version="1.6.0",
        version_flags=("--version",),
        pkg_name="sqlmap",
        pip_name="sqlmap",
        git_repo="https://github.com/sqlmapproject/sqlmap.git",
        missions=("exploit",),
        fallbacks=(),
        builtin_fallback="builtin_safe_sqli_poc",
    ),
    "nikto": ToolSpec(
        name="nikto",
        min_version="2.5.0",
        version_flags=("-Version", "-version"),
        pkg_name="nikto",
        pip_name=None,
        git_repo="https://github.com/sullo/nikto.git",
        missions=("exploit",),
        fallbacks=("whatweb",),
        builtin_fallback="builtin_header_audit",
    ),
    "dig": ToolSpec(
        name="dig",
        min_version="9.16.0",
        version_flags=("-v", "-V"),
        pkg_name="dnsutils",
        pip_name=None,
        git_repo=None,
        missions=("recon",),
        fallbacks=("nslookup", "host"),
        builtin_fallback="builtin_socket_dns",
    ),
    "nslookup": ToolSpec(
        name="nslookup",
        min_version="9.16.0",
        version_flags=("-version",),
        pkg_name="dnsutils",
        pip_name=None,
        git_repo=None,
        missions=("recon",),
        fallbacks=("dig", "host"),
        builtin_fallback="builtin_socket_dns",
    ),
}


@dataclass
class ToolVersionStatus:
    """Result of checking and validating a single tool's installation & version."""
    tool: str
    installed: bool
    path: Optional[str]
    current_version: Optional[str]
    min_version: Optional[str]
    up_to_date: bool
    compatible: bool
    missions: List[str] = field(default_factory=list)
    fallbacks: List[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class ToolHealthReport:
    """Mission-wide tool health and compatibility report."""
    mission_category: str
    platform: str
    tools: Dict[str, ToolVersionStatus]
    ready_tools: List[str]
    missing_tools: List[str]
    outdated_tools: List[str]
    mission_compatible: bool


def parse_version_tuple(text: str) -> Optional[Tuple[int, ...]]:
    """Extract the first dotted numeric version (e.g. 'Nmap version 7.94' -> (7, 94))."""
    if not text:
        return None
    m = re.search(r"(\d+(?:\.\d+){0,3})", text)
    if not m:
        return None
    return tuple(int(part) for part in m.group(1).split("."))


def version_gte(current: str, minimum: str) -> bool:
    """Compare dotted numeric version strings (current >= minimum)."""
    cur_t = parse_version_tuple(current)
    min_t = parse_version_tuple(minimum)
    if cur_t is None or min_t is None:
        return False
    max_len = max(len(cur_t), len(min_t))
    cur_padded = cur_t + (0,) * (max_len - len(cur_t))
    min_padded = min_t + (0,) * (max_len - len(min_t))
    return cur_padded >= min_padded


class ToolManager:
    """
    Manages dynamic installation, version validation, and lightweight fallback selection
    across Termux, Kali NetHunter, and standard Linux.
    """

    def __init__(
        self,
        run_fn: Optional[Callable[..., object]] = None,
        which_fn: Optional[Callable[[str], Optional[str]]] = None,
        auto_install_enabled: bool = False,
    ) -> None:
        self._run_fn = run_fn or subprocess.run
        self._which_fn = which_fn or resolve_tool_path
        self.auto_install_enabled = auto_install_enabled

    def is_installed(self, tool_name: str) -> Optional[str]:
        """Return executable path if installed, else None."""
        return self._which_fn(tool_name.strip().split()[0])

    def ensure_installed(self, tool_name: str, dry_run: bool = False, timeout: int = 120) -> bool:
        """
        Ensure a required tool is installed via platform package manager (Termux pkg / apt),
        pip3, or git clone + go install fallback.
        """
        if not tool_name or not tool_name.strip():
            return False
        binary = tool_name.strip().split()[0]
        if not re.match(r"^[a-zA-Z0-9._-]+$", binary):
            return False

        if self.is_installed(binary):
            return True

        if dry_run:
            return False

        spec = TOOL_SPECS.get(binary)
        pkg_target = spec.pkg_name if spec else binary
        plat = detect_platform()

        # 1. Platform package manager (pkg on Termux, apt/apt-get on Kali/Debian Linux)
        pkg_cmd = build_pkg_install_cmd(pkg_target, plat)
        if pkg_cmd:
            try:
                res = self._run_fn(pkg_cmd, capture_output=True, text=True, timeout=timeout)
                if getattr(res, "returncode", 1) == 0 and self.is_installed(binary):
                    return True
            except Exception:
                pass

        # 2. pip3 fallback (if mapped or small Python utility)
        pip_target = spec.pip_name if spec else binary
        pip_exe = "pip" if plat.is_termux and not self.is_installed("pip3") else "pip3"
        if pip_target and self.is_installed(pip_exe):
            try:
                res = self._run_fn([pip_exe, "install", pip_target], capture_output=True, text=True, timeout=timeout)
                if getattr(res, "returncode", 1) == 0 and self.is_installed(binary):
                    return True
            except Exception:
                pass

        # 3. Git clone + go install fallback for Go-based ProjectDiscovery / recon tools
        if spec and spec.git_repo:
            try:
                target_dir = os.path.join("/tmp", f"sayanox_tool_{binary}")
                if not os.path.exists(target_dir):
                    self._run_fn(["git", "clone", "--depth", "1", spec.git_repo, target_dir], capture_output=True, timeout=180)
                if self.is_installed("go"):
                    self._run_fn(["go", "install", "./..."], cwd=target_dir, capture_output=True, timeout=180)
                if self.is_installed(binary):
                    return True
            except Exception:
                pass

        return False

    def install_missing_for_mission(self, mission_category: str, dry_run: bool = False) -> Dict[str, bool]:
        """Check and optionally install all tools needed for a given mission category."""
        tools = self.tools_for_mission(mission_category)
        return {t: self.ensure_installed(t, dry_run=dry_run) for t in tools}

    def tools_for_mission(self, mission_category: str) -> List[str]:
        cat = mission_category.strip().lower()
        if cat == "report":
            return []
        return [name for name, spec in TOOL_SPECS.items() if cat in spec.missions]

    def detect_version(self, tool_name: str) -> Optional[str]:
        """Run the tool's safe version flag and extract a dotted version number."""
        path = self.is_installed(tool_name)
        if not path:
            return None
        spec = TOOL_SPECS.get(tool_name)
        flags = spec.version_flags if spec else ("--version", "-V")
        for flag in flags:
            try:
                res = self._run_fn([path, flag], capture_output=True, text=True, timeout=5)
                combined = f"{getattr(res, 'stdout', '') or ''} {getattr(res, 'stderr', '') or ''}"
                ver_tuple = parse_version_tuple(combined)
                if ver_tuple:
                    return ".".join(str(x) for x in ver_tuple)
            except Exception:
                continue
        return None

    def validate_tool_version(self, tool_name: str) -> ToolVersionStatus:
        """Validate installation state and version compatibility of a single tool."""
        binary = tool_name.strip().split()[0]
        spec = TOOL_SPECS.get(binary)
        min_ver = spec.min_version if spec else None
        missions = list(spec.missions) if spec else []
        fallbacks = list(spec.fallbacks) if spec else []

        path = self.is_installed(binary)
        if not path:
            return ToolVersionStatus(
                tool=binary,
                installed=False,
                path=None,
                current_version=None,
                min_version=min_ver,
                up_to_date=False,
                compatible=bool(spec and spec.builtin_fallback),
                missions=missions,
                fallbacks=fallbacks,
                notes=f"Not installed; fallback: {', '.join(fallbacks) or (spec.builtin_fallback if spec else 'none')}",
            )

        cur_ver = self.detect_version(binary)
        if cur_ver and min_ver:
            ok = version_gte(cur_ver, min_ver)
            notes = f"Version {cur_ver} meets minimum >= {min_ver}." if ok else f"Outdated: {cur_ver} < {min_ver}."
            return ToolVersionStatus(
                tool=binary,
                installed=True,
                path=path,
                current_version=cur_ver,
                min_version=min_ver,
                up_to_date=ok,
                compatible=ok,
                missions=missions,
                fallbacks=fallbacks,
                notes=notes,
            )

        return ToolVersionStatus(
            tool=binary,
            installed=True,
            path=path,
            current_version=cur_ver or "unknown",
            min_version=min_ver,
            up_to_date=True,
            compatible=True,
            missions=missions,
            fallbacks=fallbacks,
            notes="Installed (version string not parsed; proceeding cautiously).",
        )

    def check_mission_compatibility(self, mission_category: str) -> ToolHealthReport:
        """
        Validate all tools relevant to a mission category (`recon`, `exploit`, `report`).
        Reports installed, missing, outdated, and overall compatibility (including lightweight fallbacks).
        """
        plat = detect_platform()
        relevant = self.tools_for_mission(mission_category)
        statuses: Dict[str, ToolVersionStatus] = {}
        ready: List[str] = []
        missing: List[str] = []
        outdated: List[str] = []

        for tool in relevant:
            st = self.validate_tool_version(tool)
            statuses[tool] = st
            if not st.installed:
                missing.append(tool)
            else:
                ready.append(tool)
                if not st.up_to_date:
                    outdated.append(tool)

        # Mission is compatible if report mode, OR at least one relevant tool or built-in fallback exists
        has_builtin = any(
            bool(TOOL_SPECS[t].builtin_fallback) for t in relevant if t in TOOL_SPECS
        )
        compatible = (len(relevant) == 0) or (len(ready) > 0) or has_builtin

        return ToolHealthReport(
            mission_category=mission_category.lower(),
            platform=plat.distro,
            tools=statuses,
            ready_tools=ready,
            missing_tools=missing,
            outdated_tools=outdated,
            mission_compatible=compatible,
        )

    def select_tool_with_fallback(
        self,
        primary_tool: str,
        low_resource: bool = False,
        failed_tools: Optional[Sequence[str]] = None,
    ) -> Dict[str, Optional[str]]:
        """
        Choose the best available tool, switching to lightweight alternatives (e.g., rustscan / masscan
        instead of nmap) or built-in Python fallback if the primary tool is missing, failed, or too heavy.
        """
        failed = {t.lower() for t in (failed_tools or [])}
        spec = TOOL_SPECS.get(primary_tool.lower())
        candidates: List[str] = []
        if spec:
            if low_resource and spec.fallbacks:
                # Prefer lighter fallback first when device resources are constrained (e.g. Termux battery/RAM)
                candidates.extend(spec.fallbacks)
                candidates.append(spec.name)
            else:
                candidates.append(spec.name)
                candidates.extend(spec.fallbacks)
        else:
            candidates.append(primary_tool)

        for candidate in candidates:
            if candidate.lower() in failed:
                continue
            path = self.is_installed(candidate)
            if path:
                return {
                    "selected": candidate,
                    "path": path,
                    "is_fallback": "true" if candidate != primary_tool else "false",
                    "builtin_fallback": spec.builtin_fallback if spec else None,
                }

        return {
            "selected": None,
            "path": None,
            "is_fallback": "true",
            "builtin_fallback": spec.builtin_fallback if spec else None,
        }


DEFAULT_TOOL_MANAGER = ToolManager()
