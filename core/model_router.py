"""
Sayanox Framework - Local LLM Model Router & Offline Heuristic Engine
Automatically discovers available models from llama.cpp, Ollama, and LM Studio,
classifies model capability tier (tiny/small/medium/large) to select optimal
small-model prompting & token budgets, and provides a safe offline command engine
when llama-server is not running.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import requests

from core.llm_client import get_llm_config
from core.llm_optimizer import heuristic_route_mission
from core.safety import extract_target_hint, is_safe, validate_target


@dataclass
class ModelProfile:
    model_id: str
    parameter_billions: Optional[float]
    tier: str  # "tiny" (<=2B), "small" (2.1-4B), "medium" (5-9B), "large" (>=10B), "unknown"
    small_model_mode: bool
    recommended_max_tokens: int
    recommended_temp: float


@dataclass
class DiscoveredModels:
    endpoint: str
    provider: str
    available_models: List[ModelProfile] = field(default_factory=list)
    recommended: Optional[ModelProfile] = None


def classify_model_profile(model_id: str) -> ModelProfile:
    """
    Inspect a model identifier (e.g. 'qwen2.5-1.5b-instruct', 'llama3.2-3b', 'qwen2.5:7b')
    and compute optimal prompt settings & token budgets.
    """
    lower = (model_id or "local-model").lower()
    param_b: Optional[float] = None
    m = re.search(r"(\d+(?:\.\d+)?)\s*b\b", lower)
    if m:
        try:
            param_b = float(m.group(1))
        except ValueError:
            param_b = None

    if param_b is not None:
        if param_b <= 2.0:
            tier, small_mode, max_tok, temp = "tiny", True, 192, 0.1
        elif param_b <= 4.5:
            tier, small_mode, max_tok, temp = "small", True, 384, 0.15
        elif param_b < 10.0:
            tier, small_mode, max_tok, temp = "medium", False, 768, 0.2
        else:
            tier, small_mode, max_tok, temp = "large", False, 1024, 0.2
    else:
        if any(k in lower for k in ("tiny", "mini", "nano", "1.5b", "small")):
            tier, small_mode, max_tok, temp = "tiny", True, 192, 0.1
        elif "local-model" in lower:
            # Conservative default for local llama.cpp servers
            tier, small_mode, max_tok, temp = "small", True, 256, 0.1
        else:
            tier, small_mode, max_tok, temp = "unknown", True, 384, 0.15

    return ModelProfile(
        model_id=model_id or "local-model",
        parameter_billions=param_b,
        tier=tier,
        small_model_mode=small_mode,
        recommended_max_tokens=max_tok,
        recommended_temp=temp,
    )


def discover_local_models(http_get: Optional[Callable[..., object]] = None) -> DiscoveredModels:
    """
    Query local OpenAI-compatible /v1/models and Ollama /api/tags endpoints
    to discover loaded models and pick the best profile.
    """
    cfg = get_llm_config()
    getter = http_get or requests.get
    profiles: Dict[str, ModelProfile] = {}
    provider = "offline"

    try:
        r = getter(cfg["models_url"], timeout=3)
        if getattr(r, "status_code", 0) == 200:
            provider = "openai-compatible"
            data = r.json() or {}
            for item in data.get("data", []):
                mid = item.get("id") if isinstance(item, dict) else None
                if mid:
                    profiles[mid] = classify_model_profile(mid)
    except Exception:
        pass

    try:
        r = getter(cfg["ollama_tags_url"], timeout=3)
        if getattr(r, "status_code", 0) == 200:
            if provider == "offline":
                provider = "ollama"
            data = r.json() or {}
            for item in data.get("models", []):
                mid = item.get("name") if isinstance(item, dict) else None
                if mid:
                    profiles[mid] = classify_model_profile(mid)
    except Exception:
        pass

    available = list(profiles.values())
    recommended: Optional[ModelProfile] = None
    if available:
        # Prefer the largest available model for quality while respecting small-model flag
        recommended = sorted(
            available,
            key=lambda p: (p.parameter_billions or 0.0),
            reverse=True,
        )[0]
    else:
        recommended = classify_model_profile(cfg["model"])

    return DiscoveredModels(
        endpoint=cfg["base_url"],
        provider=provider,
        available_models=available,
        recommended=recommended,
    )


def offline_generate_command(mission: str, category: Optional[str] = None) -> str:
    """
    Deterministic offline command generator used when local LLM server is offline.
    Always produces a safe, validated recon/report command (never active exploit commands
    without explicit operator tooling) and passes `is_safe()`.
    """
    text = (mission or "").strip()
    lower = text.lower()
    cat = (category or heuristic_route_mission(text)).strip().lower()
    target = extract_target_hint(text)

    if cat == "report":
        return ""

    if not target or not validate_target(target)[0]:
        # Fallback to safe informational command on localhost if no valid target supplied
        target = "127.0.0.1"

    if "whois" in lower:
        cmd = f"whois {target}"
    elif "dns" in lower or "nslookup" in lower:
        cmd = f"nslookup {target}"
    elif "subdomain" in lower or "subfinder" in lower:
        cmd = f"subfinder -silent -d {target}"
    elif "port" in lower or "nmap" in lower or "service" in lower:
        cmd = f"nmap -sT -sV --version-light --top-ports 20 {target}"
    elif "tech" in lower or "whatweb" in lower or "header" in lower:
        cmd = f"whatweb --color=never http://{target}"
    else:
        cmd = f"whois {target}"

    return cmd if is_safe(cmd) else ""
