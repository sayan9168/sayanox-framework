"""
Sayanox Framework - Secure Credential Vault
Manages API keys (Shodan, Censys, VirusTotal) and sensitive settings using:
  1. Environment variables
  2. .env files
  3. Encrypted local vault file (.sayanox_vault.enc) using Fernet (if installed)
     or pure-Python PBKDF2-HMAC-SHA256 authenticated encryption (Termux/stdlib friendly).
Never logs secrets in plaintext.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from typing import Dict, List, Optional

try:
    from cryptography.fernet import Fernet  # type: ignore
    from cryptography.hazmat.primitives import hashes  # type: ignore
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # type: ignore
    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False


DEFAULT_VAULT_PATH = ".sayanox_vault.enc"


def parse_env_file(path: str = ".env") -> Dict[str, str]:
    """
    Parse simple KEY=VALUE lines from a .env file without mutating os.environ.
    Supports quotes and ignores blank lines and comments.
    """
    env_data: Dict[str, str] = {}
    if not os.path.isfile(path):
        return env_data
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                if key:
                    env_data[key] = val
    except Exception:
        pass
    return env_data


def redact_secret(value: Optional[str]) -> str:
    """Safely mask a secret for display/logs."""
    if not value:
        return "(not set)"
    if len(value) <= 4:
        return "****"
    return value[:2] + ("*" * (len(value) - 4)) + value[-2:]


# Pure-Python authenticated encryption fallback (HMAC-SHA256 keystream + Encrypt-then-MAC)
def _derive_keys(password: str, salt: bytes, iterations: int = 120_000) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=64)
    return material[:32], material[32:]


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        chunk = data[offset:offset + len(block)]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ block[i]
        offset += len(chunk)
        counter += 1
    return bytes(out)


def _stdlib_encrypt(plaintext: str, password: str) -> str:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(password, salt)
    ciphertext = _xor_keystream(plaintext.encode("utf-8"), enc_key, nonce)
    mac = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    payload = b"SXV1" + salt + nonce + mac + ciphertext
    return base64.urlsafe_b64encode(payload).decode("ascii")


def _stdlib_decrypt(token: str, password: str) -> str:
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    if not raw.startswith(b"SXV1") or len(raw) < 4 + 16 + 16 + 32:
        raise ValueError("Invalid encrypted vault format.")
    salt = raw[4:20]
    nonce = raw[20:36]
    mac = raw[36:68]
    ciphertext = raw[68:]
    enc_key, mac_key = _derive_keys(password, salt)
    expected_mac = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Decryption failed: wrong passphrase or tampered vault.")
    plaintext = _xor_keystream(ciphertext, enc_key, nonce)
    return plaintext.decode("utf-8")


class SecureVault:
    """
    Manages credentials securely across:
      - Environment variables (highest priority)
      - .env file
      - Passphrase-encrypted local vault file (.sayanox_vault.enc)
    """

    def __init__(
        self,
        vault_path: str = DEFAULT_VAULT_PATH,
        env_file: str = ".env",
        environ: Optional[Dict[str, str]] = None,
    ) -> None:
        self.vault_path = vault_path
        self.env_file = env_file
        self._environ = environ if environ is not None else os.environ
        self._memory_secrets: Dict[str, str] = {}

    def get_secret(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Resolve secret from environment -> .env file -> in-memory loaded vault."""
        if key in self._environ and self._environ[key]:
            return self._environ[key]
        env_file_vals = parse_env_file(self.env_file)
        if key in env_file_vals and env_file_vals[key]:
            return env_file_vals[key]
        if key in self._memory_secrets and self._memory_secrets[key]:
            return self._memory_secrets[key]
        return default

    def set_secret(self, key: str, value: str) -> None:
        """Store a secret in memory (call save_encrypted to persist)."""
        if not key or not key.strip():
            raise ValueError("Secret key must be non-empty.")
        self._memory_secrets[key.strip()] = str(value)

    def list_available_keys(self) -> Dict[str, str]:
        """Return all known secret key names with redacted values (never plaintext)."""
        combined: Dict[str, str] = {}
        combined.update(parse_env_file(self.env_file))
        for k, v in self._environ.items():
            if any(tag in k.upper() for tag in ("SHODAN", "CENSYS", "VIRUSTOTAL", "VT_", "API_KEY", "TOKEN")):
                combined[k] = v
        combined.update(self._memory_secrets)
        return {k: redact_secret(v) for k, v in sorted(combined.items())}

    def save_encrypted(self, passphrase: str, extra: Optional[Dict[str, str]] = None) -> str:
        """Encrypt and persist vault secrets to disk."""
        if not passphrase or len(passphrase) < 4:
            raise ValueError("Vault passphrase must be at least 4 characters.")
        payload_dict = dict(self._memory_secrets)
        if extra:
            payload_dict.update(extra)

        plaintext = json.dumps(payload_dict, ensure_ascii=False)
        if _HAS_CRYPTOGRAPHY:
            salt = secrets.token_bytes(16)
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=120_000)
            key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
            token = Fernet(key).encrypt(plaintext.encode("utf-8")).decode("ascii")
            envelope = {"backend": "fernet", "salt": base64.b64encode(salt).decode("ascii"), "token": token}
        else:
            token = _stdlib_encrypt(plaintext, passphrase)
            envelope = {"backend": "sxv1", "token": token}

        with open(self.vault_path, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2)
        try:
            os.chmod(self.vault_path, 0o600)
        except Exception:
            pass
        return self.vault_path

    def load_encrypted(self, passphrase: str) -> Dict[str, str]:
        """Decrypt vault from disk and load secrets into memory."""
        if not os.path.isfile(self.vault_path):
            return {}
        with open(self.vault_path, "r", encoding="utf-8") as f:
            envelope = json.load(f)

        backend = envelope.get("backend", "sxv1")
        token = envelope.get("token", "")
        if backend == "fernet":
            if not _HAS_CRYPTOGRAPHY:
                raise RuntimeError("Vault was encrypted with Fernet; install `cryptography` to decrypt.")
            try:
                salt = base64.b64decode(envelope["salt"])
                kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=120_000)
                key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
                plaintext = Fernet(key).decrypt(token.encode("ascii")).decode("utf-8")
            except Exception as e:
                raise ValueError("Decryption failed: wrong passphrase or tampered vault.") from e
        else:
            plaintext = _stdlib_decrypt(token, passphrase)

        loaded = json.loads(plaintext)
        if isinstance(loaded, dict):
            self._memory_secrets = {str(k): str(v) for k, v in loaded.items()}
            return dict(self._memory_secrets)
        return {}
