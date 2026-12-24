"""
Sayanox Framework - Cross-Platform Compatibility Layer
Designed for Termux, Kali NetHunter, and standard Linux (with graceful fallback elsewhere).
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class PlatformInfo:
    """Detected runtime environment characteristics."""
    os_name: str
    distro: str
    is_termux: bool
    is_nethunter: bool
    is_linux: bool
    is_root: bool
    pkg_manager: Optional[str]
    bin_dir: str
    data_dir: str
    supports_nohup: bool
    supports_color: bool


def _detect_linux_distro() -> str:
    try:
        if os.path.exists("/etc/os-release"):
            info = {}
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                for line in f:
                    if "=" in line:
                        k, v = line.strip().split("=", 1)
                        info[k] = v.strip('"').lower()
            distro_id = info.get("ID", "")
            distro_like = info.get("ID_LIKE", "")
            if "kali" in distro_id or "kali" in distro_like:
                return "kali"
            if distro_id:
                return distro_id
    except Exception:
        pass
    return platform.system().lower() or "unknown"


def detect_platform(data_dir: Optional[str] = None) -> PlatformInfo:
    """
    Detect Termux, Kali NetHunter, standard Linux, or other OS environments.
    """
    os_name = platform.system().lower()
    prefix = os.environ.get("PREFIX", "")
    is_termux = (
        "com.termux" in prefix
        or os.path.isdir("/data/data/com.termux/files/usr")
        or "TERMUX_VERSION" in os.environ
    )

    distro = "termux" if is_termux else _detect_linux_distro()
    is_nethunter = (
        not is_termux
        and (
            "nethunter" in platform.release().lower()
            or os.path.exists("/etc/nethunter")
            or os.environ.get("SAYANOX_PLATFORM", "").lower() == "nethunter"
        )
    )
    is_linux = os_name == "linux" or is_termux

    try:
        is_root = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    except Exception:
        is_root = False

    pkg_manager: Optional[str] = None
    if is_termux:
        if shutil.which("pkg"):
            pkg_manager = "pkg"
        elif shutil.which("apt"):
            pkg_manager = "apt"
    elif shutil.which("apt-get"):
        pkg_manager = "apt-get"
    elif shutil.which("apt"):
        pkg_manager = "apt"
    elif shutil.which("pacman"):
        pkg_manager = "pacman"
    elif shutil.which("apk"):
        pkg_manager = "apk"
    elif shutil.which("dnf"):
        pkg_manager = "dnf"

    bin_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "bin"))
    resolved_data_dir = os.path.abspath(data_dir or os.environ.get("SAYANOX_HOME") or os.getcwd())

    supports_nohup = bool(shutil.which("nohup")) and os.name != "windows"
    supports_color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    return PlatformInfo(
        os_name=os_name,
        distro=distro,
        is_termux=is_termux,
        is_nethunter=is_nethunter,
        is_linux=is_linux,
        is_root=is_root,
        pkg_manager=pkg_manager,
        bin_dir=bin_dir,
        data_dir=resolved_data_dir,
        supports_nohup=supports_nohup,
        supports_color=supports_color,
    )


def build_pkg_install_cmd(package_name: str, plat: Optional[PlatformInfo] = None) -> Optional[List[str]]:
    """
    Build a safe argv list to install a package on Termux, Kali NetHunter, or standard Linux.
    Avoids `sudo` inside Termux where it does not exist.
    """
    if not package_name or not package_name.replace("-", "").replace("_", "").replace("+", "").isalnum():
        return None

    info = plat or detect_platform()
    if info.is_termux:
        mgr = info.pkg_manager or "pkg"
        if mgr == "pkg":
            return ["pkg", "install", "-y", package_name]
        return [mgr, "install", "-y", package_name]

    if info.pkg_manager in ("apt", "apt-get"):
        prefix = [] if info.is_root else (["sudo"] if shutil.which("sudo") else [])
        return prefix + [info.pkg_manager, "install", "-y", package_name]
    if info.pkg_manager == "pacman":
        prefix = [] if info.is_root else (["sudo"] if shutil.which("sudo") else [])
        return prefix + ["pacman", "-S", "--noconfirm", package_name]
    if info.pkg_manager == "apk":
        prefix = [] if info.is_root else (["sudo"] if shutil.which("sudo") else [])
        return prefix + ["apk", "add", package_name]
    if info.pkg_manager == "dnf":
        prefix = [] if info.is_root else (["sudo"] if shutil.which("sudo") else [])
        return prefix + ["dnf", "install", "-y", package_name]
    return None


def resolve_tool_path(tool_name: str) -> Optional[str]:
    """
    Locate a binary on PATH or in Sayanox's local bin directory.
    """
    found = shutil.which(tool_name)
    if found:
        return found
    plat = detect_platform()
    candidate = os.path.join(plat.bin_dir, tool_name)
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return candidate
    return None
