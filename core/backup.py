"""
Sayanox Framework - Encrypted Backup & Restore Manager
Packages Sayanox local state (`.sayanox_memory.json`, `.sayanox_sessions/`, `.sayanox_schedule.json`,
`logs/audit.jsonl`) into a single passphrase-encrypted backup archive (`.sayanox.bak`) so users can
safely migrate between Termux and Kali NetHunter without exposing secrets in plaintext.
"""

from __future__ import annotations

import json
import os
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.vault import _HAS_CRYPTOGRAPHY, _stdlib_decrypt, _stdlib_encrypt


BACKUP_TARGET_FILES = (".sayanox_memory.json", ".sayanox_schedule.json")
BACKUP_TARGET_DIRS = (".sayanox_sessions",)


def create_encrypted_backup(
    output_file: str,
    passphrase: str,
    workspace_dir: Optional[str] = None,
    include_audit_log: bool = True,
) -> Dict[str, Any]:
    """
    Bundle local Sayanox state into a zip-in-memory and encrypt with passphrase (Fernet or pure-Python PBKDF2-HMAC).
    Never includes `.sayanox_vault.enc` or plaintext `.env` secrets unless explicitly in backup targets.
    """
    if not passphrase or len(passphrase) < 4:
        raise ValueError("Backup passphrase must be at least 4 characters.")

    root = os.path.abspath(workspace_dir or os.getcwd())
    import io

    buf = io.BytesIO()
    included: List[str] = []
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in BACKUP_TARGET_FILES:
            fp = os.path.join(root, rel)
            if os.path.isfile(fp):
                zf.write(fp, arcname=rel)
                included.append(rel)
        for rel_dir in BACKUP_TARGET_DIRS:
            dp = os.path.join(root, rel_dir)
            if os.path.isdir(dp):
                for fn in sorted(os.listdir(dp)):
                    fp = os.path.join(dp, fn)
                    if os.path.isfile(fp) and fn.endswith(".json"):
                        arc = os.path.join(rel_dir, fn)
                        zf.write(fp, arcname=arc)
                        included.append(arc)
        if include_audit_log:
            audit_fp = os.path.join(root, "logs", "audit.jsonl")
            if os.path.isfile(audit_fp):
                zf.write(audit_fp, arcname="logs/audit.jsonl")
                included.append("logs/audit.jsonl")

    import base64

    encoded_zip = base64.b64encode(buf.getvalue()).decode("ascii")
    if _HAS_CRYPTOGRAPHY:
        import base64 as b64
        import secrets
        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        salt = secrets.token_bytes(16)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=120_000)
        key = b64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
        token = Fernet(key).encrypt(encoded_zip.encode("utf-8")).decode("ascii")
        envelope = {"format": "sayanox-backup-v1", "backend": "fernet", "salt": b64.b64encode(salt).decode("ascii"), "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "token": token}
    else:
        token = _stdlib_encrypt(encoded_zip, passphrase)
        envelope = {"format": "sayanox-backup-v1", "backend": "sxv1", "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "token": token}

    parent = os.path.dirname(os.path.abspath(output_file))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)
    try:
        os.chmod(output_file, 0o600)
    except Exception:
        pass

    return {"output_file": output_file, "files_backed_up": included, "size_bytes": os.path.getsize(output_file)}


def restore_encrypted_backup(
    backup_file: str,
    passphrase: str,
    workspace_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Decrypt and safely extract a `.sayanox.bak` backup strictly inside workspace_dir (blocks zip-slip)."""
    if not os.path.isfile(backup_file):
        raise FileNotFoundError(f"Backup file not found: {backup_file}")

    with open(backup_file, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    backend = envelope.get("backend", "sxv1")
    token = envelope.get("token", "")
    if backend == "fernet":
        if not _HAS_CRYPTOGRAPHY:
            raise RuntimeError("Backup encrypted with Fernet; install `cryptography` to restore.")
        import base64 as b64
        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        try:
            salt = b64.b64decode(envelope["salt"])
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=120_000)
            key = b64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
            encoded_zip = Fernet(key).decrypt(token.encode("ascii")).decode("utf-8")
        except Exception as e:
            raise ValueError("Restore failed: wrong passphrase or corrupted backup.") from e
    else:
        encoded_zip = _stdlib_decrypt(token, passphrase)

    import base64
    import io

    raw_zip = base64.b64decode(encoded_zip.encode("ascii"))
    root = os.path.realpath(os.path.abspath(workspace_dir or os.getcwd()))
    restored: List[str] = []

    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        for member in zf.namelist():
            # Strict zip-slip path traversal guard!
            dest = os.path.realpath(os.path.join(root, member))
            if os.path.commonpath([root, dest]) != root:
                raise ValueError(f"STRICT RULE: Blocked unsafe archive path '{member}'")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as out_f:
                out_f.write(zf.read(member))
            restored.append(member)

    return {"backup_file": backup_file, "restored_files": restored}
