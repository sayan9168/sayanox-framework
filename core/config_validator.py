"""
Sayanox Framework - Pure-Python Config File Syntax & Secret Validator (`--validate-file`)
Validates local `.json`, `.yaml`/`.yml`, `.toml`, and `.env` configuration files strictly
read-only before deployment or commit:
  - Checks parse syntax validity and duplicate top-level keys (YAML/JSON)
  - Runs redacted secret-leak check (`scan_text_for_secrets`)
  - Bounded file size (256 KB) for zero RAM spikes on Termux phones
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

import yaml

from vuln.secret_exposure_audit import scan_text_for_secrets


MAX_VALIDATE_BYTES = 262_144


@dataclass
class ConfigValidationResult:
    file_path: str
    format: str
    valid_syntax: bool
    line_count: int = 0
    top_level_keys: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    secrets_found: List[Dict[str, Any]] = field(default_factory=list)
    error: str = ""


def _detect_format(file_path: str) -> str:
    base = os.path.basename(file_path).lower()
    ext = os.path.splitext(base)[1].lower()
    if ext == ".json":
        return "json"
    if ext in (".yaml", ".yml"):
        return "yaml"
    if ext == ".toml":
        return "toml"
    if base == ".env" or base.startswith(".env.") or ext == ".env":
        return "dotenv"
    return "unknown"


def _parse_toml_safe(text: str) -> Dict[str, Any]:
    try:
        import tomllib  # Python 3.11+
        return tomllib.loads(text)
    except Exception:
        try:
            import tomli  # Optional fallback
            return tomli.loads(text)
        except Exception:
            raise RuntimeError("TOML parser unavailable on Python <3.11 without tomli.")


def _check_duplicate_yaml_keys(text: str) -> List[str]:
    dups: List[str] = []
    seen: Dict[int, set] = {}
    for ln_no, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#") or ":" not in raw:
            continue
        if raw.lstrip().startswith("-"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        key = raw.strip().split(":", 1)[0].strip().strip('"').strip("'")
        if not key or " " in key and not key.startswith('"'):
            continue
        bucket = seen.setdefault(indent, set())
        if key in bucket:
            dups.append(f"Duplicate YAML key '{key}' on line {ln_no}.")
        bucket.add(key)
    return dups


def validate_config_file(file_path: str) -> ConfigValidationResult:
    """Safely parse and validate a local JSON/YAML/TOML/.env config file."""
    if not file_path or not os.path.isfile(file_path):
        return ConfigValidationResult(file_path=file_path or "", format="unknown", valid_syntax=False, error=f"File not found: {file_path}")

    fmt = _detect_format(file_path)
    try:
        size = os.path.getsize(file_path)
        if size > MAX_VALIDATE_BYTES:
            return ConfigValidationResult(file_path=file_path, format=fmt, valid_syntax=False, error=f"File exceeds {MAX_VALIDATE_BYTES // 1024} KB phone-safe cap.")
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read(MAX_VALIDATE_BYTES)
    except Exception as e:
        return ConfigValidationResult(file_path=file_path, format=fmt, valid_syntax=False, error=str(e))

    res = ConfigValidationResult(file_path=file_path, format=fmt, valid_syntax=True, line_count=len(text.splitlines()))
    res.secrets_found = [
        {"rule": s.rule_name, "line": s.line_number, "severity": s.severity, "redacted": s.redacted_match}
        for s in scan_text_for_secrets(text, source_name=os.path.basename(file_path))
    ]

    try:
        if fmt == "json":
            obj = json.loads(text)
            if isinstance(obj, dict):
                res.top_level_keys = sorted(str(k) for k in obj.keys())[:40]
        elif fmt == "yaml":
            obj = yaml.safe_load(text)
            res.warnings.extend(_check_duplicate_yaml_keys(text))
            if isinstance(obj, dict):
                res.top_level_keys = sorted(str(k) for k in obj.keys())[:40]
        elif fmt == "toml":
            obj = _parse_toml_safe(text)
            if isinstance(obj, dict):
                res.top_level_keys = sorted(str(k) for k in obj.keys())[:40]
        elif fmt == "dotenv":
            seen_keys = set()
            for ln_no, raw in enumerate(text.splitlines(), 1):
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                if "=" not in s:
                    res.warnings.append(f"Malformed .env line {ln_no} (missing '=').")
                else:
                    k = s.split("=", 1)[0].strip()
                    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
                        res.warnings.append(f"Unusual .env variable name '{k}' on line {ln_no}.")
                    elif k in seen_keys:
                        res.warnings.append(f"Duplicate .env key '{k}' on line {ln_no}.")
                    seen_keys.add(k)
            res.top_level_keys = sorted(seen_keys)[:40]
        else:
            res.warnings.append(f"Unsupported config format for '{file_path}' (supported: .json, .yaml/.yml, .toml, .env).")
    except Exception as e:
        res.valid_syntax = False
        res.error = f"Syntax error in {fmt.upper()}: {e}"

    return res
