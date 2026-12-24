"""
Sayanox Framework - Modular Plugin System
Allows adding custom agents or tools dynamically from a `plugins/` directory
without modifying core framework code. Strictly validates plugin interface and safety rules.
"""

from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.safety import is_safe


DEFAULT_PLUGINS_DIR = os.path.join(os.path.dirname(__file__), "..", "plugins")


@dataclass
class PluginInfo:
    name: str
    kind: str  # "agent" or "tool"
    description: str
    version: str
    source_file: str
    loaded: bool
    error: Optional[str] = None


class PluginManager:
    """
    Discovers, validates, and loads modular Sayanox plugins (agents & tools) from disk.
    Each plugin file may define either:
      - AGENT_SPEC + generate_command(mission: str) -> str
      - TOOL_SPEC + run_tool(target: str, **kwargs) -> dict
    """

    def __init__(self, plugins_dir: Optional[str] = None) -> None:
        self.plugins_dir = os.path.abspath(plugins_dir or DEFAULT_PLUGINS_DIR)
        self._agents: Dict[str, Callable[[str], str]] = {}
        self._tools: Dict[str, Callable[..., Any]] = {}
        self._info: Dict[str, PluginInfo] = {}

    def discover_and_load(self) -> List[PluginInfo]:
        """Scan plugins_dir for *.py plugin modules and register valid agents/tools."""
        self._agents.clear()
        self._tools.clear()
        self._info.clear()

        if not os.path.isdir(self.plugins_dir):
            return []

        for fname in sorted(os.listdir(self.plugins_dir)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            fpath = os.path.join(self.plugins_dir, fname)
            mod_name = f"sayanox_plugin_{fname[:-3]}"
            try:
                spec = importlib.util.spec_from_file_location(mod_name, fpath)
                if spec is None or spec.loader is None:
                    continue
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)

                loaded_any = False
                if hasattr(module, "AGENT_SPEC") and hasattr(module, "generate_command"):
                    meta = getattr(module, "AGENT_SPEC") or {}
                    name = str(meta.get("name", fname[:-3])).strip().lower()
                    desc = str(meta.get("description", "Custom Sayanox agent plugin"))
                    ver = str(meta.get("version", "1.0.0"))
                    self._agents[name] = getattr(module, "generate_command")
                    self._info[f"agent:{name}"] = PluginInfo(
                        name=name, kind="agent", description=desc, version=ver, source_file=fpath, loaded=True
                    )
                    loaded_any = True

                if hasattr(module, "TOOL_SPEC") and hasattr(module, "run_tool"):
                    meta = getattr(module, "TOOL_SPEC") or {}
                    name = str(meta.get("name", fname[:-3])).strip().lower()
                    desc = str(meta.get("description", "Custom Sayanox tool plugin"))
                    ver = str(meta.get("version", "1.0.0"))
                    self._tools[name] = getattr(module, "run_tool")
                    self._info[f"tool:{name}"] = PluginInfo(
                        name=name, kind="tool", description=desc, version=ver, source_file=fpath, loaded=True
                    )
                    loaded_any = True

                if not loaded_any:
                    self._info[f"invalid:{fname}"] = PluginInfo(
                        name=fname,
                        kind="unknown",
                        description="Missing AGENT_SPEC/generate_command or TOOL_SPEC/run_tool",
                        version="0.0.0",
                        source_file=fpath,
                        loaded=False,
                        error="Plugin missing required interface symbols.",
                    )
            except Exception as e:
                self._info[f"error:{fname}"] = PluginInfo(
                    name=fname,
                    kind="unknown",
                    description="Failed to import plugin",
                    version="0.0.0",
                    source_file=fpath,
                    loaded=False,
                    error=str(e),
                )
        return list(self._info.values())

    def register_agent(self, name: str, handler: Callable[[str], str], description: str = "", version: str = "1.0.0") -> None:
        key = name.strip().lower()
        if not key:
            raise ValueError("Plugin agent name cannot be empty.")
        self._agents[key] = handler
        self._info[f"agent:{key}"] = PluginInfo(
            name=key, kind="agent", description=description or "Registered agent", version=version, source_file="<runtime>", loaded=True
        )

    def register_tool(self, name: str, handler: Callable[..., Any], description: str = "", version: str = "1.0.0") -> None:
        key = name.strip().lower()
        if not key:
            raise ValueError("Plugin tool name cannot be empty.")
        self._tools[key] = handler
        self._info[f"tool:{key}"] = PluginInfo(
            name=key, kind="tool", description=description or "Registered tool", version=version, source_file="<runtime>", loaded=True
        )

    def list_plugins(self) -> List[PluginInfo]:
        return list(self._info.values())

    def get_agent(self, name: str) -> Optional[Callable[[str], str]]:
        return self._agents.get(name.strip().lower())

    def run_plugin_agent(self, name: str, mission: str) -> str:
        handler = self.get_agent(name)
        if not handler:
            raise KeyError(f"Plugin agent '{name}' not found.")
        cmd = str(handler(mission) or "").strip()
        if cmd and not is_safe(cmd):
            return ""
        return cmd

    def get_tool(self, name: str) -> Optional[Callable[..., Any]]:
        return self._tools.get(name.strip().lower())

    def run_plugin_tool(self, name: str, *args: Any, **kwargs: Any) -> Any:
        handler = self.get_tool(name)
        if not handler:
            raise KeyError(f"Plugin tool '{name}' not found.")
        return handler(*args, **kwargs)

    def attach_agents_to_orchestrator(self, orchestrator: Any) -> List[str]:
        """Wire all loaded plugin agents into a MultiAgentOrchestrator instance."""
        attached: List[str] = []
        for name, handler in self._agents.items():
            orchestrator.register_agent(name, handler)
            attached.append(name)
        return attached
