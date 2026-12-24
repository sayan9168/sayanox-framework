"""
Sayanox Framework - Offline File Hash Verifier & Safe URL/IP Defanger/Refanger
Provides three lightweight, zero-dependency forensic & safe-reporting utilities:
  1. `compute_file_hash`: Streaming SHA-256 / SHA-512 / MD5 hash calculation (bounded chunks for phones!)
     with optional expected-checksum comparison.
  2. `defang_indicator`: Neutralizes URLs/domains/IPs for safe sharing in reports (`hxxps://sub[.]example[.]com`).
  3. `refang_indicator`: Safely restores defanged indicators (`hxxp://` -> `http://`, `[.]` -> `.`).
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, Optional


SUPPORTED_ALGOS = ("sha256", "sha512", "md5")
CHUNK_SIZE = 65536  # 64 KB streaming chunk -> minimal RAM on Termux


def compute_file_hash(file_path: str, algo: str = "sha256", expected_hash: Optional[str] = None) -> Dict[str, Any]:
    """Compute cryptographic hash of a local file in 64 KB streaming chunks and optionally verify match."""
    alg = (algo or "sha256").strip().lower()
    if alg not in SUPPORTED_ALGOS:
        return {"ok": False, "error": f"Unsupported algorithm '{algo}'. Choose from: {', '.join(SUPPORTED_ALGOS)}"}
    if not file_path or not os.path.isfile(file_path):
        return {"ok": False, "error": f"File not found: {file_path}"}

    h = hashlib.new(alg)
    total_bytes = 0
    try:
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
                total_bytes += len(chunk)
        digest = h.hexdigest()
        res: Dict[str, Any] = {
            "ok": True,
            "file_path": os.path.abspath(file_path),
            "algorithm": alg,
            "size_bytes": total_bytes,
            "digest": digest,
        }
        if expected_hash:
            norm_exp = expected_hash.strip().lower()
            res["expected"] = norm_exp
            res["matches"] = (digest == norm_exp)
        return res
    except Exception as e:
        return {"ok": False, "error": str(e)}


def defang_indicator(value: str) -> str:
    """Safely defang URLs, domains, and IPv4 addresses for safe inclusion in reports and chats."""
    s = (value or "").strip()
    s = re.sub(r"^https://", "hxxps://", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.IGNORECASE)
    # Defang dots in hostname / IP portion while preserving URL path slashes cleanly
    def _defang_host(m: re.Match) -> str:
        return m.group(1).replace(".", "[.]")
    s = re.sub(r"^(hxxps?://[^/]+)", _defang_host, s)
    if "://" not in s:
        s = s.replace(".", "[.]")
    return s.replace("@", "[@]")


def refang_indicator(value: str) -> str:
    """Restore a defanged URL, domain, email, or IP indicator back to normal notation."""
    s = (value or "").strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[@]", "@")
    return s
