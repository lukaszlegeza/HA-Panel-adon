"""Persistent storage for Add-on options (/data/options.json) and paired credentials."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .const import (
    ACCESS_GLOBAL,
    ACCESS_OFF,
    ACCESS_READ,
    ACCESS_READ_ACTION,
    ACCESS_READ_ACTION_EDIT,
    DEFAULT_CREDENTIALS_PATH,
    DEFAULT_OPTIONS_PATH,
    DEFAULT_WS_PATH,
    LEGACY_POLICY_OPTION_KEYS,
    OPT_ACCESS_AI_MODELS,
    OPT_ACCESS_BACKUPS,
    OPT_ACCESS_CUSTOM_SENTENCES,
    OPT_ACCESS_ENTITIES,
    OPT_ACCESS_HA_USERS,
    OPT_ACCESS_LEVEL_GLOBAL,
    OPT_ACCESS_LOGS,
    OPT_ACCESS_METRICS,
    OPT_ACCESS_UPDATES,
    OPT_ALLOW_CLOUD_BACKUPS,
    OPT_ALLOW_CUSTOM_SENTENCES,
    OPT_ALLOW_REMOTE_UPDATES,
    OPT_ALLOW_SERVICE_CALLS,
    OPT_ALLOW_VIEW_LOGS,
    OPT_COLLECT_HOST_METRICS,
    OPT_READ_ONLY_MODE,
)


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


def has_legacy_policy_options(options: dict[str, Any] | None) -> bool:
    """Return True if any pre-0.3.10 boolean policy key is still present in options."""
    if not isinstance(options, dict):
        return False
    return bool(LEGACY_POLICY_OPTION_KEYS.intersection(options.keys()))


def migrate_legacy_options(raw_options: dict[str, Any] | None) -> tuple[dict[str, Any], bool]:
    """Translate legacy v<=0.3.9 boolean switches into v0.3.10 access levels without ever escalating privileges.

    Returns `(normalized_options, migrated)` where `migrated` is True iff legacy keys were found and translated.
    """
    src = dict(raw_options or {})
    if not has_legacy_policy_options(src):
        return src, False

    migrated = {k: v for k, v in src.items() if k not in LEGACY_POLICY_OPTION_KEYS}

    read_only = bool(src.get(OPT_READ_ONLY_MODE, True))
    view_logs = bool(src.get(OPT_ALLOW_VIEW_LOGS, True))
    host_metrics = bool(src.get(OPT_COLLECT_HOST_METRICS, True))

    if read_only:
        derived: dict[str, str] = {
            OPT_ACCESS_LEVEL_GLOBAL: ACCESS_READ,
            OPT_ACCESS_ENTITIES: ACCESS_GLOBAL,
            OPT_ACCESS_CUSTOM_SENTENCES: ACCESS_GLOBAL,
            OPT_ACCESS_UPDATES: ACCESS_GLOBAL,
            OPT_ACCESS_BACKUPS: ACCESS_GLOBAL,
            OPT_ACCESS_AI_MODELS: ACCESS_GLOBAL,
            OPT_ACCESS_HA_USERS: ACCESS_GLOBAL,
            OPT_ACCESS_LOGS: ACCESS_GLOBAL if view_logs else ACCESS_OFF,
            OPT_ACCESS_METRICS: ACCESS_GLOBAL if host_metrics else ACCESS_OFF,
        }
    else:
        allow_svc = bool(src.get(OPT_ALLOW_SERVICE_CALLS, False))
        allow_upd = bool(src.get(OPT_ALLOW_REMOTE_UPDATES, False))
        allow_bak = bool(src.get(OPT_ALLOW_CLOUD_BACKUPS, False))
        allow_cs = bool(src.get(OPT_ALLOW_CUSTOM_SENTENCES, False))
        derived = {
            OPT_ACCESS_LEVEL_GLOBAL: ACCESS_READ,
            OPT_ACCESS_ENTITIES: ACCESS_READ_ACTION_EDIT if allow_svc else ACCESS_READ,
            OPT_ACCESS_CUSTOM_SENTENCES: ACCESS_READ_ACTION_EDIT if allow_cs else ACCESS_READ,
            OPT_ACCESS_UPDATES: ACCESS_READ_ACTION if allow_upd else ACCESS_READ,
            OPT_ACCESS_BACKUPS: ACCESS_READ_ACTION if allow_bak else ACCESS_READ,
            OPT_ACCESS_AI_MODELS: ACCESS_READ_ACTION_EDIT if allow_svc else ACCESS_READ,
            OPT_ACCESS_HA_USERS: ACCESS_READ_ACTION_EDIT if allow_svc else ACCESS_READ,
            OPT_ACCESS_LOGS: ACCESS_READ if view_logs else ACCESS_OFF,
            OPT_ACCESS_METRICS: ACCESS_READ if host_metrics else ACCESS_OFF,
        }

    # On Supervisor upgrade, new schema defaults (`read` / `global`) may already be merged alongside legacy keys.
    # Preserve an access_* value only if the user explicitly set a non-default value; otherwise apply migrated value.
    for key, val in derived.items():
        existing = migrated.get(key)
        default_sentinel = ACCESS_READ if key == OPT_ACCESS_LEVEL_GLOBAL else ACCESS_GLOBAL
        if existing is None or existing == default_sentinel:
            migrated[key] = val

    return migrated, True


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
