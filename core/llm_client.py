"""
Sayanox Framework - LLM Client
Connects to local llama.cpp / OpenAI-compatible API at http://127.0.0.1:8080
"""

import requests
import time
from typing import Optional


API_URL = "http://127.0.0.1:8080/v1/chat/completions"
MODELS_URL = "http://127.0.0.1:8080/v1/models"
DEFAULT_TIMEOUT = 300
MAX_RETRIES = 3


def ask_ai(prompt: str, system_prompt: str = "", temp: float = 0.1) -> str:
    """
    Send a chat completion request to the local LLM.
    Returns the raw assistant text content.
    Handles retries, timeouts and connection errors gracefully.
    """
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})

    payload = {
        "messages": messages,
        "temperature": temp,
        "max_tokens": 1024,
        "stream": False,
    }

    last_error = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = requests.post(
                API_URL,
                json=payload,
                timeout=DEFAULT_TIMEOUT,
                headers={"Content-Type": "application/json"},
            )
            response.raise_for_status()
            data = response.json()

            # OpenAI-compatible response shape
            if "choices" in data and len(data["choices"]) > 0:
                content = data["choices"][0].get("message", {}).get("content", "")
                return content.strip() if content else ""

            # Fallback if response is plain text
            return str(data).strip()

        except requests.exceptions.Timeout:
            last_error = f"Timeout after {DEFAULT_TIMEOUT}s (attempt {attempt}/{MAX_RETRIES})"
            print(f"[LLM] {last_error}")
            if attempt < MAX_RETRIES:
                time.sleep(2 * attempt)

        except requests.exceptions.ConnectionError as e:
            last_error = f"ConnectionError: {e} (attempt {attempt}/{MAX_RETRIES})"
            print(f"[LLM] {last_error}")
            if attempt < MAX_RETRIES:
                time.sleep(2 * attempt)

        except requests.exceptions.RequestException as e:
            last_error = f"Request error: {e} (attempt {attempt}/{MAX_RETRIES})"
            print(f"[LLM] {last_error}")
            if attempt < MAX_RETRIES:
                time.sleep(2 * attempt)

        except Exception as e:
            last_error = f"Unexpected error: {e}"
            print(f"[LLM] {last_error}")
            break

    return f"[ERROR] Failed after {MAX_RETRIES} attempts. Last error: {last_error}"


def health_check() -> bool:
    """Ping /v1/models to verify the local LLM server is alive."""
    try:
        r = requests.get(MODELS_URL, timeout=10)
        return r.status_code == 200
    except Exception:
        return False
