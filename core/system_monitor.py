"""
Sayanox Framework - Battery & Resource Monitor
Monitors CPU usage, RAM usage, and battery level across Termux, Kali NetHunter,
and standard Linux (using psutil when installed, with clean /proc & /sys fallbacks),
and pauses/throttles missions if thresholds are exceeded.
"""

from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional

try:
    import psutil  # type: ignore
    _HAS_PSUTIL = True
except ImportError:
    psutil = None  # type: ignore
    _HAS_PSUTIL = False


@dataclass
class ResourceSnapshot:
    cpu_percent: float
    ram_percent: float
    ram_used_mb: float
    ram_total_mb: float
    battery_percent: Optional[float]  # None when no battery present (e.g. desktop/container)
    on_battery: Optional[bool]
    backend: str  # "psutil" or "linux_procfs"


@dataclass
class ResourceThresholds:
    max_cpu_percent: float = 90.0
    max_ram_percent: float = 88.0
    min_battery_percent: float = 15.0


@dataclass
class ResourceGuardDecision:
    should_pause: bool
    reasons: list[str]
    low_resource_mode: bool
    snapshot: ResourceSnapshot


def _read_proc_meminfo() -> tuple[float, float, float]:
    """Fallback RAM reader using /proc/meminfo (works on Termux, Kali, and standard Linux)."""
    total_kb = 0.0
    avail_kb = 0.0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total_kb = float(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = float(line.split()[1])
        if total_kb > 0:
            used_kb = max(0.0, total_kb - avail_kb)
            pct = round((used_kb / total_kb) * 100.0, 1)
            return pct, round(used_kb / 1024.0, 1), round(total_kb / 1024.0, 1)
    except Exception:
        pass
    return 0.0, 0.0, 0.0


def _read_loadavg_cpu() -> float:
    """Fallback CPU load estimate via os.getloadavg() normalized to CPU count."""
    try:
        one_min_load = os.getloadavg()[0]
        cpus = os.cpu_count() or 1
        return round(min(100.0, (one_min_load / cpus) * 100.0), 1)
    except Exception:
        return 0.0


def _read_sysfs_battery() -> tuple[Optional[float], Optional[bool]]:
    """Fallback battery reader via Linux /sys/class/power_supply (NetHunter / Android / Laptops)."""
    base = "/sys/class/power_supply"
    if not os.path.isdir(base):
        return None, None
    try:
        for entry in sorted(os.listdir(base)):
            p = os.path.join(base, entry)
            cap_file = os.path.join(p, "capacity")
            status_file = os.path.join(p, "status")
            if os.path.isfile(cap_file):
                with open(cap_file, "r", encoding="utf-8") as f:
                    pct = float(f.read().strip())
                on_batt = None
                if os.path.isfile(status_file):
                    with open(status_file, "r", encoding="utf-8") as f:
                        st = f.read().strip().lower()
                    on_batt = st == "discharging"
                return pct, on_batt
    except Exception:
        pass
    return None, None


def get_resource_snapshot() -> ResourceSnapshot:
    """Collect current CPU, RAM, and battery metrics using psutil or Linux procfs/sysfs."""
    if _HAS_PSUTIL and psutil is not None:
        try:
            cpu_pct = float(psutil.cpu_percent(interval=0.05))
            vm = psutil.virtual_memory()
            ram_pct = float(vm.percent)
            ram_used_mb = round(vm.used / (1024 * 1024), 1)
            ram_total_mb = round(vm.total / (1024 * 1024), 1)
            batt_pct: Optional[float] = None
            on_batt: Optional[bool] = None
            batt = psutil.sensors_battery()
            if batt is not None:
                batt_pct = float(batt.percent)
                on_batt = not bool(batt.power_plugged)
            return ResourceSnapshot(
                cpu_percent=cpu_pct,
                ram_percent=ram_pct,
                ram_used_mb=ram_used_mb,
                ram_total_mb=ram_total_mb,
                battery_percent=batt_pct,
                on_battery=on_batt,
                backend="psutil",
            )
        except Exception:
            pass

    ram_pct, used_mb, total_mb = _read_proc_meminfo()
    cpu_pct = _read_loadavg_cpu()
    batt_pct, on_batt = _read_sysfs_battery()
    return ResourceSnapshot(
        cpu_percent=cpu_pct,
        ram_percent=ram_pct,
        ram_used_mb=used_mb,
        ram_total_mb=total_mb,
        battery_percent=batt_pct,
        on_battery=on_batt,
        backend="linux_procfs",
    )


def evaluate_resources(
    thresholds: Optional[ResourceThresholds] = None,
    snapshot: Optional[ResourceSnapshot] = None,
) -> ResourceGuardDecision:
    """
    Evaluate whether mission execution should pause or switch to low-resource mode
    based on current CPU, RAM, and battery metrics.
    Accepts either `evaluate_resources(thresholds, snapshot)` or `evaluate_resources(snapshot)`.
    """
    if isinstance(thresholds, ResourceSnapshot) and snapshot is None:
        snapshot = thresholds
        thresholds = None
    th = thresholds or ResourceThresholds()
    snap = snapshot or get_resource_snapshot()
    reasons = []

    if snap.ram_percent >= th.max_ram_percent:
        reasons.append(f"RAM usage critical: {snap.ram_percent:.1f}% >= {th.max_ram_percent:.1f}%")
    if snap.cpu_percent >= th.max_cpu_percent:
        reasons.append(f"CPU usage critical: {snap.cpu_percent:.1f}% >= {th.max_cpu_percent:.1f}%")
    if snap.battery_percent is not None and snap.on_battery and snap.battery_percent <= th.min_battery_percent:
        reasons.append(f"Battery critically low: {snap.battery_percent:.1f}% <= {th.min_battery_percent:.1f}%")

    low_resource = (
        snap.ram_percent >= 70.0
        or snap.cpu_percent >= 75.0
        or (snap.battery_percent is not None and snap.on_battery and snap.battery_percent <= 35.0)
    )

    return ResourceGuardDecision(
        should_pause=bool(reasons),
        reasons=reasons,
        low_resource_mode=low_resource,
        snapshot=snap,
    )


def wait_for_healthy_resources(
    thresholds: Optional[ResourceThresholds] = None,
    max_wait_seconds: float = 30.0,
    poll_interval: float = 2.0,
    snapshot_fn: Callable[[], ResourceSnapshot] = get_resource_snapshot,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[bool, ResourceGuardDecision]:
    """
    Pause mission briefly if resource thresholds are exceeded; returns (can_proceed, last_decision).
    """
    deadline = max_wait_seconds
    waited = 0.0
    while True:
        decision = evaluate_resources(thresholds=thresholds, snapshot=snapshot_fn())
        if not decision.should_pause:
            return True, decision
        if waited >= deadline:
            return False, decision
        sleep_fn(poll_interval)
        waited += poll_interval
