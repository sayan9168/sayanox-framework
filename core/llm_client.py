"""
Sayanox Framework - Local LLM Client
Connects seamlessly to local llama.cpp / Ollama / LM Studio OpenAI-compatible API
(default: http://127.0.0.1:8080). Supports retries, exponential backoff, timeouts,
and structured JSON extraction.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional

import requests


DEFAULT_BASE_URL = "http://127.0.0.1:8080"
API_URL = os.environ.get("SAYANOX_LLM_API_URL", f"{DEFAULT_BASE_URL}/v1/chat/completions")
MODELS_URL = os.environ.get("SAYANOX_LLM_MODELS_URL", f"{DEFAULT_BASE_URL}/v1/models")
DEFAULT_TIMEOUT = int(os.environ.get("SAYANOX_LLM_TIMEOUT", "300"))
MAX_RETRIES = 3


def get_llm_config() -> Dict[str, Any]:
    """Return active local LLM endpoint configuration (overridable via environment)."""
    base = os.environ.get("SAYANOX_LLM_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    api_url = os.environ.get("SAYANOX_LLM_API_URL", f"{base}/v1/chat/completions")
    models_url = os.environ.get("SAYANOX_LLM_MODELS_URL", f"{base}/v1/models")
    ollama_tags_url = f"{base}/api/tags"
    return {
        "base_url": base,
        "api_url": api_url,
        "models_url": models_url,
        "ollama_tags_url": ollama_tags_url,
        "model": os.environ.get("SAYANOX_LLM_MODEL", "local-model"),
        "timeout": int(os.environ.get("SAYANOX_LLM_TIMEOUT", str(DEFAULT_TIMEOUT))),
    }


def ask_ai(
    prompt: str,
    system_prompt: str = "",
    temp: float = 0.1,
    max_tokens: int = 1024,
    retries: int = MAX_RETRIES,
    timeout: Optional[int] = None,
    api_url: Optional[str] = None,
    session: Optional[Any] = None,
) -> str:
    """
    Send a chat completion request to the local OpenAI-compatible LLM.
    Returns the raw assistant text content.
    Handles retries, exponential backoff, timeouts, and connection errors gracefully.
    """
    cfg = get_llm_config()
    url = api_url or cfg["api_url"]
    req_timeout = timeout if timeout is not None else cfg["timeout"]
    http = session if session is not None else requests

    messages: List[Dict[str, str]] = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})

    payload: Dict[str, Any] = {
        "messages": messages,
        "temperature": temp,
        "max_tokens": max_tokens,
        "stream": False,
    }
    if cfg["model"] and cfg["model"] != "local-model":
        payload["model"] = cfg["model"]

    last_error: Optional[str] = None
    for attempt in range(1, max(1, retries) + 1):
        try:
            response = http.post(
                url,
                json=payload,
                timeout=req_timeout,
                headers={"Content-Type": "application/json"},
            )
            response.raise_for_status()
            data = response.json()

            # OpenAI-compatible response shape (llama.cpp / Ollama / LM Studio)
            if isinstance(data, dict) and "choices" in data and len(data["choices"]) > 0:
                msg = data["choices"][0].get("message", {})
                content = msg.get("content", "")
                return content.strip() if content else ""

            # Fallback if response is plain text
            return str(data).strip()

        except requests.exceptions.Timeout:
            last_error = f"Timeout after {req_timeout}s (attempt {attempt}/{retries})"
            print(f"[LLM] {last_error}")
            if attempt < retries:
                time.sleep(min(2 ** attempt, 10))

        except requests.exceptions.ConnectionError as e:
            last_error = f"ConnectionError: {e} (attempt {attempt}/{retries})"
            print(f"[LLM] {last_error}")
            if attempt < retries:
                time.sleep(min(2 ** attempt, 10))

        except requests.exceptions.RequestException as e:
            last_error = f"Request error: {e} (attempt {attempt}/{retries})"
            print(f"[LLM] {last_error}")
            if attempt < retries:
                time.sleep(min(2 ** attempt, 10))

        except Exception as e:
            last_error = f"Unexpected error: {e}"
            print(f"[LLM] {last_error}")
            break

    return f"[ERROR] Failed after {max(1, retries)} attempts. Last error: {last_error}"


def ask_ai_json(
    prompt: str,
    system_prompt: str = "",
    temp: float = 0.0,
    max_tokens: int = 512,
    fallback: Optional[Dict[str, Any]] = None,
    ask_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Ask the local LLM and parse a JSON object from its response.
    Gracefully falls back to `fallback` if the model returns invalid JSON or errors.
    """
    caller = ask_fn if ask_fn is not None else ask_ai
    raw = caller(prompt, system_prompt=system_prompt, temp=temp, max_tokens=max_tokens)
    if not raw or raw.startswith("[ERROR]"):
        return dict(fallback or {})
    cleaned = re.sub(r"```(?:json)?\s*", "", raw, flags=re.IGNORECASE).replace("```", "").strip()
    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    candidate = match.group(0) if match else cleaned
    try:
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    return dict(fallback or {})


def health_check(detailed: bool = False, session: Optional[Any] = None) -> Any:
    """
    Ping local LLM server (`/v1/models`, falling back to Ollama `/api/tags`)
    to verify the local LLM server is alive.
    Returns bool when detailed=False (backward compatible), or dict when detailed=True.
    """
    cfg = get_llm_config()
    http = session if session is not None else requests
    result: Dict[str, Any] = {
        "online": False,
        "endpoint": cfg["base_url"],
        "provider": "unknown",
        "models": [],
        "error": None,
    }

    try:
        r = http.get(cfg["models_url"], timeout=5)
        if r.status_code == 200:
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            models = []
            if isinstance(data, dict) and isinstance(data.get("data"), list):
                models = [m.get("id", "") for m in data["data"] if isinstance(m, dict) and m.get("id")]
            result.update({"online": True, "provider": "openai-compatible (llama.cpp/LM Studio/Ollama)", "models": models})
            return result if detailed else True
    except Exception as e:
        result["error"] = str(e)

    # Fallback check for Ollama /api/tags
    try:
        r = http.get(cfg["ollama_tags_url"], timeout=5)
        if r.status_code == 200:
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            models = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
            result.update({"online": True, "provider": "ollama", "models": models, "error": None})
            return result if detailed else True
    except Exception:
        pass

    return result if detailed else False
