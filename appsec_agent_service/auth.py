"""API key authentication for the HTTP service.

Keys are issued with `python -m appsec_agent_service keys issue`. The key file
stores only the SHA-256 of each key, never the key itself, and should live
outside the repository. A caller presents its key as
`Authorization: Bearer <key>`. The key id, not a client supplied header,
identifies the caller for quotas and the ledger.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

KEY_PREFIX = "aas_"
KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
ROLES = ("caller", "admin")


@dataclass(frozen=True)
class Principal:
    key_id: str
    role: str


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class KeyStore:
    """Hashed API keys, reloaded when the file changes."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._stamp: tuple[int, int] | None = None
        self._by_hash: dict[str, Principal] = {}
        self.reload()

    def reload(self) -> None:
        stat = self.path.stat()
        stamp = (stat.st_mtime_ns, stat.st_size)
        data = json.loads(self.path.read_text(encoding="utf-8"))
        entries = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise ValueError(f"{self.path}: expected an object with a 'keys' list")
        by_hash: dict[str, Principal] = {}
        for entry in entries:
            key_id = entry.get("id")
            role = entry.get("role", "caller")
            digest = str(entry.get("sha256", "")).lower()
            if not isinstance(key_id, str) or not KEY_ID_RE.match(key_id):
                raise ValueError(f"{self.path}: invalid key id")
            if role not in ROLES:
                raise ValueError(f"{self.path}: role must be one of {ROLES}")
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError(f"{self.path}: sha256 must be 64 hex characters")
            if entry.get("revoked"):
                continue
            by_hash[digest] = Principal(key_id, role)
        with self._lock:
            self._by_hash = by_hash
            self._stamp = stamp

    def _maybe_reload(self) -> None:
        try:
            stat = self.path.stat()
        except OSError:
            return
        if (stat.st_mtime_ns, stat.st_size) != self._stamp:
            try:
                self.reload()
            except (OSError, ValueError, json.JSONDecodeError):
                pass  # keep the last good key set

    def authenticate(self, presented: str | None) -> Principal | None:
        if not presented or not presented.startswith(KEY_PREFIX) or len(presented) > 200:
            return None
        self._maybe_reload()
        digest = hash_key(presented)
        with self._lock:
            found = None
            for known, principal in self._by_hash.items():
                if hmac.compare_digest(known, digest):
                    found = principal
            return found

    def active_keys(self) -> int:
        self._maybe_reload()
        with self._lock:
            return len(self._by_hash)


def bearer_token(header: str | None) -> str | None:
    if not header:
        return None
    scheme, _, token = header.strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def issue_key(path: Path, key_id: str, role: str = "caller") -> str:
    """Add a key to the key file and return the plaintext key once."""
    if not KEY_ID_RE.match(key_id):
        raise ValueError("key id must match [a-z0-9][a-z0-9._-]{0,63}")
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    path = Path(path)
    data: dict[str, Any] = {"keys": []}
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    if any(k.get("id") == key_id for k in data.get("keys", [])):
        raise ValueError(f"key id {key_id!r} already exists; revoke it first")
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    data.setdefault("keys", []).append({"id": key_id, "role": role, "sha256": hash_key(key)})
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return key


def revoke_key(path: Path, key_id: str) -> bool:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    changed = False
    for entry in data.get("keys", []):
        if entry.get("id") == key_id and not entry.get("revoked"):
            entry["revoked"] = True
            changed = True
    if changed:
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
    return changed
