"""Persistent storage for Add-on options (/data/options.json) and paired credentials."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .const import DEFAULT_CREDENTIALS_PATH, DEFAULT_OPTIONS_PATH, DEFAULT_WS_PATH


def hash_pairing_code(pairing_code: str) -> str:
    normalized = pairing_code.strip().upper()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@dataclass
class PairedCredentials:
    server_url: str
    ws_path: str
    instance_id: str
    instance_name: str
    key_prefix: str
    instance_secret: str
    last_pairing_code_sha256: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PairedCredentials | None":
        secret = str(data.get("instance_secret") or "").strip()
        server_url = str(data.get("server_url") or "").strip().rstrip("/")
        instance_id = str(data.get("instance_id") or "").strip()
        if not secret or not server_url or not instance_id:
            return None
        return cls(
            server_url=server_url,
            ws_path=str(data.get("ws_path") or DEFAULT_WS_PATH),
            instance_id=instance_id,
            instance_name=str(data.get("instance_name") or instance_id),
            key_prefix=str(data.get("key_prefix") or ""),
            instance_secret=secret,
            last_pairing_code_sha256=str(data.get("last_pairing_code_sha256") or ""),
        )


def load_addon_options(options_path: str | Path = DEFAULT_OPTIONS_PATH) -> dict[str, Any]:
    path = Path(options_path)
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


class CredentialsStore:
    """Stores paired HA Panel instance secret safely in /data/credentials.json (chmod 0600)."""

    def __init__(self, path: str | Path = DEFAULT_CREDENTIALS_PATH) -> None:
        self.path = Path(path)

    def load(self) -> PairedCredentials | None:
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        return PairedCredentials.from_dict(data)

    def save(self, creds: PairedCredentials) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(asdict(creds), indent=2), encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        tmp_path.replace(self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def should_pair(self, *, server_url: str, pairing_code: str) -> bool:
        """Determine whether we must call `/api/v1/agent/pair` before opening WSS."""
        existing = self.load()
        clean_url = server_url.strip().rstrip("/")
        clean_code = pairing_code.strip()

        if existing is None:
            return bool(clean_code)
        if clean_code and hash_pairing_code(clean_code) != existing.last_pairing_code_sha256:
            return True
        if clean_url and clean_url != existing.server_url and clean_code:
            return True
        return False
