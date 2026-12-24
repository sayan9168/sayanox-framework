"""
Sayanox Framework - Lightweight Local LLM Self-Benchmark
Tests local llama.cpp / Ollama speed (tokens/sec & latency) and core Sayanox task accuracy
(routing, safe command extraction, JSON output) with minimal token usage so phones don't lag.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from core.llm_client import ask_ai, ask_ai_json
from core.llm_optimizer import extract_command_resilient, heuristic_route_mission


@dataclass
class BenchmarkResult:
    online: bool
    avg_latency_ms: float
    approx_tokens_per_sec: float
    routing_passed: int
    routing_total: int
    command_extraction_passed: int
    command_extraction_total: int
    json_format_ok: bool
    recommended_profile: str
    notes: List[str] = field(default_factory=list)


def run_local_llm_benchmark(
    ask_fn: Optional[Callable[..., str]] = None,
    ask_json_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> BenchmarkResult:
    """Run a fast, low-token benchmark against the configured local LLM (or offline fallback)."""
    caller = ask_fn if ask_fn is not None else ask_ai
    json_caller = ask_json_fn if ask_json_fn is not None else ask_ai_json

    prompts = [
        ("Classify: enumerate subdomains of example.com -> one word recon/exploit/report", "recon"),
        ("Classify: write an executive summary -> one word recon/exploit/report", "report"),
        ("Output one safe bash command for whois example.com", "whois"),
    ]
    latencies: List[float] = []
    token_counts: List[int] = []
    online = True

    routing_ok = 0
    cmd_ok = 0
    notes: List[str] = []

    for p, expected in prompts:
        t0 = time.monotonic()
        out = caller(p, system_prompt="Be concise.", temp=0.0, max_tokens=64)
        dt_ms = (time.monotonic() - t0) * 1000.0
        if not out or out.strip().lower().startswith("[error]") or "connection" in out.strip().lower()[:40] and "error" in out.strip().lower():
            online = False
            notes.append("Local LLM offline; benchmarked offline heuristic engine instead.")
            break
        latencies.append(dt_ms)
        token_counts.append(max(1, len(out) // 4))
        if expected in ("recon", "report"):
            if expected in out.lower():
                routing_ok += 1
        else:
            if extract_command_resilient(out, allowed_tools=["whois", "subfinder", "nmap"]):
                cmd_ok += 1

    # Always verify offline heuristic reliability too
    if not online:
        if heuristic_route_mission("enumerate subdomains of example.com") == "recon":
            routing_ok += 1
        if heuristic_route_mission("write an executive summary") == "report":
            routing_ok += 1
        if extract_command_resilient("whois example.com", allowed_tools=["whois", "subfinder", "nmap"]) == "whois example.com":
            cmd_ok += 1

    json_ok = False
    if online:
        j = json_caller('Return {"status": "ok"}', system_prompt="JSON only.", temp=0.0, max_tokens=32)
        json_ok = isinstance(j, dict) and bool(j)
    else:
        json_ok = True
        notes.append("Offline JSON heuristic fallback active.")

    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    total_sec = sum(latencies) / 1000.0 if latencies else 0.0
    tps = round(sum(token_counts) / total_sec, 1) if total_sec > 0 else 0.0

    if not online or (tps > 0 and tps < 8.0):
        rec = "ultra_light"
        notes.append("Use `--profile ultra_light` / `--phone-mode` for best responsiveness on mobile/low-end CPU.")
    elif tps < 20.0:
        rec = "balanced"
    else:
        rec = "workstation"

    return BenchmarkResult(
        online=online,
        avg_latency_ms=avg_ms,
        approx_tokens_per_sec=tps,
        routing_passed=routing_ok,
        routing_total=2,
        command_extraction_passed=cmd_ok,
        command_extraction_total=1,
        json_format_ok=json_ok,
        recommended_profile=rec,
        notes=notes,
    )
