"""
Sayanox Framework - Dynamic System Prompt Manager
YAML-based configuration allowing easy prompt updates without code changes,
with hot-reload and small-model prompt variant selection.
"""

from __future__ import annotations

import copy
import os
from typing import Dict, Optional

import yaml


DEFAULT_PROMPTS_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "prompts.yaml")

BUILTIN_DEFAULT_PROMPTS: Dict[str, str] = {
    "recon_agent": (
        "You are SAYANOX RECON AGENT. ONLY use passive/safe recon tools: "
        "subfinder, amass, whois, dnsx, whatweb. NEVER exploit. Raw bash commands only."
    ),
    "recon_agent_small": (
        "Task: write ONE safe recon bash command. Tools: subfinder, amass, whois, dnsx. "
        "Rule: safe recon only. Output ONLY the single command."
    ),
    "exploit_agent": (
        "You are SAYANOX EXPLOIT AGENT. Safe Proof-of-Concept only. NO destructive payloads, "
        "NO DoS, NO credential stuffing. Raw bash commands only."
    ),
    "exploit_agent_small": (
        "Task: write ONE safe non-destructive PoC bash command. Rule: safe PoC only, no brute force, "
        "no destructive flags. Output ONLY the command."
    ),
    "report_agent": (
        "You are SAYANOX REPORT AGENT. Analyze mission history (JSON) and produce a professional "
        "report with Severity, Evidence, and Remediation steps. Do not invent data."
    ),
    "executive_summary": (
        "You are SAYANOX EXECUTIVE SUMMARY WRITER. Summarize security posture and top risks "
        "clearly for non-technical stakeholders. Never invent findings."
    ),
    "safe_poc": (
        "You are SAYANOX SAFE POC GENERATOR. Generate benign, non-destructive PoC verification probes only."
    ),
    "router": (
        "Classify the user mission into exactly one category: recon, exploit, or report. "
        "Reply with only the single word."
    ),
    "router_small": (
        "Pick ONE word: recon, exploit, or report. Reply with ONE word only."
    ),
}


class PromptManager:
    """Loads, caches, reloads, and optionally updates YAML system prompts."""

    def __init__(self, yaml_path: Optional[str] = None) -> None:
        self.yaml_path = os.path.abspath(yaml_path or DEFAULT_PROMPTS_PATH)
        self._prompts: Dict[str, str] = {}
        self.reload()

    def reload(self) -> Dict[str, str]:
        """Reload system prompts from YAML file, merged over safe built-in defaults."""
        merged = copy.deepcopy(BUILTIN_DEFAULT_PROMPTS)
        if os.path.isfile(self.yaml_path):
            try:
                with open(self.yaml_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                if isinstance(data, dict):
                    for k, v in data.items():
                        if isinstance(v, str) and v.strip():
                            merged[str(k)] = v.strip()
            except Exception as e:
                print(f"[PROMPTS] Warning: failed to load {self.yaml_path}: {e}")
        self._prompts = merged
        return dict(self._prompts)

    def get(self, key: str, small_model: bool = False, default: str = "") -> str:
        """
        Retrieve a system prompt by key.
        When `small_model=True`, automatically prefers `<key>_small` if configured.
        """
        if small_model:
            small_key = f"{key}_small"
            if small_key in self._prompts and self._prompts[small_key]:
                return self._prompts[small_key]
        if key in self._prompts and self._prompts[key]:
            return self._prompts[key]
        return default or BUILTIN_DEFAULT_PROMPTS.get(key, "")

    def set_prompt(self, key: str, text: str, persist: bool = True) -> None:
        """Update a prompt dynamically without touching Python code (optionally saving to YAML)."""
        if not key or not key.strip():
            raise ValueError("Prompt key must be non-empty.")
        self._prompts[key.strip()] = text.strip()
        if persist:
            os.makedirs(os.path.dirname(self.yaml_path), exist_ok=True)
            with open(self.yaml_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(self._prompts, f, sort_keys=False, allow_unicode=True)

    def list_keys(self) -> list[str]:
        return sorted(self._prompts.keys())


DEFAULT_PROMPT_MANAGER = PromptManager()
