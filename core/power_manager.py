"""
Sayanox Framework - Phone-First Power & Resource Governor
Protects mobile devices (Termux / Android / Kali NetHunter) from CPU spikes,
RAM exhaustion, thermal throttling, and rapid battery drain.

Provides:
  - Resource profiles: `ultra_light`, `balanced`, `workstation` (loaded from config/power_profiles.yaml)
  - Pre-execution agent/scan cost estimation (`can_run_lightweight`)
  - Dynamic CPU/RAM/Battery guard + cooperative yield so phone UI stays smooth
  - Automatic downgrade to `ultra_light` when RAM is high or battery is low
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import yaml

from core.platform_compat import detect_platform
from core.system_monitor import ResourceSnapshot, get_resource_snapshot


DEFAULT_PROFILES_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "power_profiles.yaml")


@dataclass
class PowerProfile:
    name: str
    description: str
    max_threads: int = 2
    min_active_delay_seconds: float = 0.5
    max_requests_per_minute: int = 30
    max_cpu_percent: float = 80.0
    max_ram_percent: float = 72.0
    min_battery_percent: float = 15.0
    yield_between_steps_seconds: float = 0.1
    prefer_builtin_fallbacks: bool = True
    max_llm_tokens: int = 256
    max_kb_docs: int = 50
    max_file_scan_kb: int = 256
    allow_heavy_parallel_tools: bool = False


BUILTIN_PROFILES: Dict[str, PowerProfile] = {
    "ultra_light": PowerProfile(
        name="ultra_light",
        description="Minimal CPU/RAM/battery footprint for budget phones running Termux",
        max_threads=1,
        min_active_delay_seconds=1.0,
        max_requests_per_minute=15,
        max_cpu_percent=70.0,
        max_ram_percent=60.0,
        min_battery_percent=20.0,
        yield_between_steps_seconds=0.25,
        prefer_builtin_fallbacks=True,
        max_llm_tokens=160,
        max_kb_docs=25,
        max_file_scan_kb=128,
        allow_heavy_parallel_tools=False,
    ),
    "balanced": PowerProfile(
        name="balanced",
        description="Phone-friendly default balancing speed and low thermal/RAM load",
        max_threads=2,
        min_active_delay_seconds=0.5,
        max_requests_per_minute=30,
        max_cpu_percent=80.0,
        max_ram_percent=72.0,
        min_battery_percent=15.0,
        yield_between_steps_seconds=0.1,
        prefer_builtin_fallbacks=True,
        max_llm_tokens=256,
        max_kb_docs=50,
        max_file_scan_kb=256,
        allow_heavy_parallel_tools=False,
    ),
    "workstation": PowerProfile(
        name="workstation",
        description="Full capability mode for plugged-in Linux / Kali NetHunter devices",
        max_threads=4,
        min_active_delay_seconds=0.25,
        max_requests_per_minute=60,
        max_cpu_percent=90.0,
        max_ram_percent=88.0,
        min_battery_percent=10.0,
        yield_between_steps_seconds=0.0,
        prefer_builtin_fallbacks=False,
        max_llm_tokens=1024,
        max_kb_docs=200,
        max_file_scan_kb=512,
        allow_heavy_parallel_tools=True,
    ),
}


@dataclass
class GovernorAssessment:
    active_profile: PowerProfile
    effective_profile: PowerProfile
    downgraded: bool
    can_proceed: bool
    reasons: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    snapshot: Optional[ResourceSnapshot] = None


def load_power_profile(profile_name: Optional[str] = None, yaml_path: Optional[str] = None) -> PowerProfile:
    """Load a named power profile (`ultra_light`, `balanced`, `workstation`) from YAML with safe fallback."""
    path = os.path.abspath(yaml_path or DEFAULT_PROFILES_PATH)
    loaded_profiles: Dict[str, PowerProfile] = dict(BUILTIN_PROFILES)
    default_name = "balanced"

    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = yaml.safe_load(f) or {}
            if isinstance(raw, dict):
                default_name = str(raw.get("default_profile", "balanced")).lower()
                profs = raw.get("profiles") or {}
                if isinstance(profs, dict):
                    for name, cfg in profs.items():
                        if isinstance(cfg, dict):
                            base = BUILTIN_PROFILES.get(str(name).lower(), BUILTIN_PROFILES["balanced"])
                            loaded_profiles[str(name).lower()] = PowerProfile(
                                name=str(name).lower(),
                                description=str(cfg.get("description", base.description)),
                                max_threads=max(1, min(int(cfg.get("max_threads", base.max_threads)), 8)),
                                min_active_delay_seconds=max(0.1, float(cfg.get("min_active_delay_seconds", base.min_active_delay_seconds))),
                                max_requests_per_minute=max(1, min(int(cfg.get("max_requests_per_minute", base.max_requests_per_minute)), 120)),
                                max_cpu_percent=max(30.0, min(float(cfg.get("max_cpu_percent", base.max_cpu_percent)), 98.0)),
                                max_ram_percent=max(30.0, min(float(cfg.get("max_ram_percent", base.max_ram_percent)), 98.0)),
                                min_battery_percent=max(0.0, min(float(cfg.get("min_battery_percent", base.min_battery_percent)), 50.0)),
                                yield_between_steps_seconds=max(0.0, min(float(cfg.get("yield_between_steps_seconds", base.yield_between_steps_seconds)), 2.0)),
                                prefer_builtin_fallbacks=bool(cfg.get("prefer_builtin_fallbacks", base.prefer_builtin_fallbacks)),
                                max_llm_tokens=max(64, min(int(cfg.get("max_llm_tokens", base.max_llm_tokens)), 2048)),
                                max_kb_docs=max(5, min(int(cfg.get("max_kb_docs", base.max_kb_docs)), 500)),
                                max_file_scan_kb=max(32, min(int(cfg.get("max_file_scan_kb", base.max_file_scan_kb)), 2048)),
                                allow_heavy_parallel_tools=bool(cfg.get("allow_heavy_parallel_tools", base.allow_heavy_parallel_tools)),
                            )
        except Exception:
            pass

    # Auto-select ultra_light if running inside Termux and no explicit profile requested
    plat = detect_platform()
    chosen = (profile_name or os.environ.get("SAYANOX_POWER_PROFILE") or ("ultra_light" if plat.is_termux else default_name)).strip().lower()
    return loaded_profiles.get(chosen, loaded_profiles.get(default_name, BUILTIN_PROFILES["balanced"]))


class PowerGovernor:
    """
    Enforces phone-safe resource limits before and between agent/tool executions.
    Ensures Sayanox stays lightweight, cool, and responsive on Android/Termux and mobile devices.
    """

    def __init__(
        self,
        profile_name: Optional[str] = None,
        yaml_path: Optional[str] = None,
        snapshot_fn: Callable[[], ResourceSnapshot] = get_resource_snapshot,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.profile = load_power_profile(profile_name, yaml_path=yaml_path)
        self._snapshot_fn = snapshot_fn
        self._sleep_fn = sleep_fn

    def assess(self, estimated_ram_mb: float = 10.0, cpu_heavy: bool = False) -> GovernorAssessment:
        """Inspect live CPU/RAM/Battery and decide whether to proceed, downgrade, or pause."""
        snap = self._snapshot_fn()
        effective = PowerProfile(**self.profile.__dict__)
        reasons: List[str] = []
        recommendations: List[str] = []
        downgraded = False

        # Downgrade to ultra_light automatically if phone RAM or battery is stressed
        low_ram = snap.ram_percent >= effective.max_ram_percent - 15.0 and snap.ram_percent > 0
        low_batt = (
            snap.battery_percent is not None
            and snap.on_battery is True
            and snap.battery_percent <= effective.min_battery_percent + 15.0
        )
        high_cpu = snap.cpu_percent >= effective.max_cpu_percent - 10.0 and snap.cpu_percent > 0

        if (low_ram or low_batt or high_cpu) and effective.name != "ultra_light":
            effective = PowerProfile(**BUILTIN_PROFILES["ultra_light"].__dict__)
            downgraded = True
            if low_ram:
                reasons.append(f"RAM elevated ({snap.ram_percent:.1f}%): auto-switched to ultra_light (1 thread).")
            if low_batt:
                reasons.append(f"Battery low ({snap.battery_percent:.1f}% on battery): auto-switched to ultra_light.")
            if high_cpu:
                reasons.append(f"CPU elevated ({snap.cpu_percent:.1f}%): auto-switched to ultra_light.")

        # Check hard stop conditions against the configured profile ceiling (plus emergency caps on ultra_light)
        stop_ram = self.profile.max_ram_percent if downgraded else effective.max_ram_percent
        stop_cpu = self.profile.max_cpu_percent if downgraded else effective.max_cpu_percent
        stop_batt = self.profile.min_battery_percent if downgraded else effective.min_battery_percent
        hard_stop = False
        if snap.ram_percent >= stop_ram and snap.ram_percent > 0:
            hard_stop = True
            reasons.append(f"RAM usage too high ({snap.ram_percent:.1f}% >= {stop_ram:.1f}%): pausing to keep phone responsive.")
            recommendations.append("Close unused apps or switch to `--profile ultra_light`.")
        if snap.cpu_percent >= stop_cpu and snap.cpu_percent > 0:
            hard_stop = True
            reasons.append(f"CPU usage too high ({snap.cpu_percent:.1f}% >= {stop_cpu:.1f}%): pausing to prevent thermal throttling.")
            recommendations.append("Wait a few seconds for CPU load to settle or use passive-only agents.")
        if snap.battery_percent is not None and snap.on_battery is True and snap.battery_percent <= stop_batt:
            hard_stop = True
            reasons.append(f"Battery critically low ({snap.battery_percent:.1f}% <= {stop_batt:.1f}%): mission paused.")
            recommendations.append("Plug in charger or reduce threshold in power profile.")

        # Guard heavy jobs on ultra_light profile
        if cpu_heavy and not effective.allow_heavy_parallel_tools:
            recommendations.append("Heavy parallel scan suppressed in phone-friendly mode; using lightweight single-threaded fallback.")

        if estimated_ram_mb > 100.0 and effective.name == "ultra_light":
            recommendations.append(f"Operation estimated at ~{estimated_ram_mb:.0f} MB RAM; keeping bounded buffers in ultra_light mode.")

        return GovernorAssessment(
            active_profile=self.profile,
            effective_profile=effective,
            downgraded=downgraded,
            can_proceed=not hard_stop,
            reasons=reasons,
            recommendations=recommendations,
            snapshot=snap,
        )

    def cooperative_yield(self) -> float:
        """Yield CPU briefly between steps so Android/Termux UI remains buttery smooth."""
        delay = self.profile.yield_between_steps_seconds
        if delay > 0:
            self._sleep_fn(delay)
            return delay
        return 0.0

    def status_summary(self) -> Dict[str, Any]:
        assessment = self.assess()
        snap = assessment.snapshot
        return {
            "configured_profile": self.profile.name,
            "effective_profile": assessment.effective_profile.name,
            "auto_downgraded": assessment.downgraded,
            "can_proceed": assessment.can_proceed,
            "limits": {
                "max_threads": assessment.effective_profile.max_threads,
                "min_active_delay_seconds": assessment.effective_profile.min_active_delay_seconds,
                "max_llm_tokens": assessment.effective_profile.max_llm_tokens,
                "prefer_builtin_fallbacks": assessment.effective_profile.prefer_builtin_fallbacks,
            },
            "live_metrics": {
                "cpu_percent": snap.cpu_percent if snap else 0.0,
                "ram_percent": snap.ram_percent if snap else 0.0,
                "ram_used_mb": snap.ram_used_mb if snap else 0.0,
                "battery_percent": snap.battery_percent if snap else None,
                "on_battery": snap.on_battery if snap else None,
            },
            "reasons": assessment.reasons,
            "recommendations": assessment.recommendations,
        }
