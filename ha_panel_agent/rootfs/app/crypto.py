"""Cryptographic, Anti-Replay, Local Policy, and Client-Side Backup Encryption utilities."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .const import (
    ANTI_REPLAY_WINDOW_SECONDS,
    ERR_PERMISSION_DENIED_LOCAL,
    OPT_ALLOW_CLOUD_BACKUPS,
    OPT_ALLOW_REMOTE_UPDATES,
    OPT_ALLOW_SERVICE_CALLS,
    OPT_ALLOW_VIEW_LOGS,
    OPT_READ_ONLY_MODE,
    REQUEST_ID_CACHE_TTL_SECONDS,
)

BACKUP_MAGIC_HEADER = b"HAPBENC1"
BACKUP_SALT_LEN = 16
BACKUP_NONCE_LEN = 12
BACKUP_PBKDF2_ITERATIONS = 200_000


class ReplayProtectionError(Exception):
    """Raised when an incoming WebSocket RPC frame fails HMAC or anti-replay validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class LocalPolicyError(Exception):
    """Raised when a command is blocked by local Add-on configuration switches."""

    def __init__(self, message: str, *, code: str = ERR_PERMISSION_DENIED_LOCAL) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class BackupCryptoError(Exception):
    """Raised when backup encryption or decryption fails (invalid key, corrupted/tampered blob)."""


def derive_session_secret(raw_instance_secret: str, session_nonce: str) -> str:
    """Derive ephemeral session HMAC secret matching backend `app.core.security.derive_session_secret`."""
    return hmac.new(
        raw_instance_secret.encode("utf-8"),
        f"ha-panel-ws-session:{session_nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def canonical_json(payload: dict[str, Any] | None) -> str:
    return json.dumps(payload or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_rpc_command(
    session_secret: str,
    *,
    request_id: str,
    timestamp: int | float,
    action: str,
    payload: dict[str, Any] | None,
) -> str:
    message = f"{request_id}|{int(timestamp)}|{action}|{canonical_json(payload)}".encode("utf-8")
    return hmac.new(session_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_rpc_signature(
    session_secret: str,
    *,
    request_id: str,
    timestamp: int | float,
    action: str,
    payload: dict[str, Any] | None,
    signature: str,
) -> bool:
    if not session_secret or not signature:
        return False
    expected = sign_rpc_command(
        session_secret,
        request_id=request_id,
        timestamp=timestamp,
        action=action,
        payload=payload,
    )
    return hmac.compare_digest(expected, signature)


class AntiReplayValidator:
    """Validates HMAC-SHA256 signatures, ±30s UTC timestamp freshness, and 60s request_id uniqueness."""

    def __init__(
        self,
        *,
        max_skew_seconds: int = ANTI_REPLAY_WINDOW_SECONDS,
        cache_ttl_seconds: int = REQUEST_ID_CACHE_TTL_SECONDS,
        time_fn: Callable[[], float] = time.time,
    ) -> None:
        self._max_skew = max_skew_seconds
        self._cache_ttl = cache_ttl_seconds
        self._time_fn = time_fn
        self._seen: dict[str, float] = {}

    def _prune(self, now: float) -> None:
        cutoff = now - self._cache_ttl
        expired = [req_id for req_id, seen_at in self._seen.items() if seen_at <= cutoff]
        for req_id in expired:
            self._seen.pop(req_id, None)

    def validate(
        self,
        *,
        session_secret: str,
        request_id: str | None,
        timestamp: int | float | None,
        action: str,
        payload: dict[str, Any] | None,
        signature: str | None,
    ) -> None:
        if not request_id or not isinstance(request_id, str):
            raise ReplayProtectionError("invalid_request", "Brak poprawnego request_id w ramce RPC.")
        if timestamp is None:
            raise ReplayProtectionError("replay_timestamp_missing", "Brak znacznika czasu UTC (timestamp).")
        try:
            ts_val = float(timestamp)
        except (TypeError, ValueError) as exc:
            raise ReplayProtectionError("replay_timestamp_invalid", "Nieprawidłowy format timestamp.") from exc

        now = float(self._time_fn())
        self._prune(now)

        if abs(now - ts_val) > self._max_skew:
            raise ReplayProtectionError(
                "replay_timestamp_expired",
                f"Odrzucono komendę: różnica czasu przekracza {self._max_skew}s (ochrona anti-replay).",
            )

        if request_id in self._seen:
            raise ReplayProtectionError(
                "replay_duplicate_request",
                f"Odrzucono duplikat request_id '{request_id}' (ochrona anti-replay).",
            )

        if not signature or not verify_rpc_signature(
            session_secret,
            request_id=request_id,
            timestamp=ts_val,
            action=action,
            payload=payload,
            signature=signature,
        ):
            raise ReplayProtectionError(
                "invalid_signature",
                "Nieprawidłowy podpis HMAC-SHA256 komendy RPC.",
            )

        self._seen[request_id] = now


class LocalPolicyEvaluator:
    """Enforces local Add-on policy switches before any Home Assistant API call is invoked."""

    def __init__(self, options: dict[str, Any] | None) -> None:
        self._opts = dict(options or {})

    @property
    def read_only_mode(self) -> bool:
        return bool(self._opts.get(OPT_READ_ONLY_MODE, True))

    @property
    def allow_remote_updates(self) -> bool:
        return bool(self._opts.get(OPT_ALLOW_REMOTE_UPDATES, False))

    @property
    def allow_service_calls(self) -> bool:
        return bool(self._opts.get(OPT_ALLOW_SERVICE_CALLS, False))

    @property
    def allow_cloud_backups(self) -> bool:
        return bool(self._opts.get(OPT_ALLOW_CLOUD_BACKUPS, False))

    @property
    def allow_view_logs(self) -> bool:
        return bool(self._opts.get(OPT_ALLOW_VIEW_LOGS, True))

    def assert_allowed(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        allowed_actions: list[str] | None = None,
    ) -> None:
        p = params or {}
        if method == "call_service":
            domain = str(p.get("domain") or "")
            service = str(p.get("service") or "")
            service_data = p.get("service_data") or {}

            if self.read_only_mode:
                raise LocalPolicyError(
                    "Instancja działa w lokalnym trybie tylko do odczytu (read_only_mode=True)."
                )

            if domain == "update":
                if not self.allow_remote_updates:
                    raise LocalPolicyError(
                        "Zdalne aktualizacje są zablokowane lokalnie (allow_remote_updates=False)."
                    )
                if allowed_actions is not None and "install_updates" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'install_updates'.", code="permission_denied")
            elif domain == "automation":
                if not self.allow_service_calls:
                    raise LocalPolicyError(
                        "Wywoływanie usług i automatyzacji jest zablokowane lokalnie (allow_service_calls=False)."
                    )
                if allowed_actions is not None and "manage_automations" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'manage_automations'.", code="permission_denied")
            else:
                if not self.allow_service_calls:
                    raise LocalPolicyError(
                        "Wywoływanie usług HA jest zablokowane lokalnie (allow_service_calls=False)."
                    )
                if allowed_actions is not None and "control_entities" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")

        elif method == "ignore_repair_issue":
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Modyfikacja zgłoszeń Repairs jest zablokowana lokalnie w ustawieniach dodatku HA Panel Agent."
                )
            if allowed_actions is not None and "control_entities" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")

        elif method == "create_encrypted_backup":
            if self.read_only_mode or not self.allow_cloud_backups:
                raise LocalPolicyError(
                    "Wysyłanie kopii zapasowych w chmurze jest zablokowane lokalnie (allow_cloud_backups=False)."
                )
            if allowed_actions is not None and "create_backup" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'create_backup'.", code="permission_denied")

        elif method == "get_error_log":
            if not self.allow_view_logs:
                raise LocalPolicyError("Podgląd logów został zablokowany lokalnie.")
            if allowed_actions is not None and "view_logs" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'view_logs'.", code="permission_denied")

        elif method == "ws_command":
            cmd_type = str(p.get("command_type") or "")
            read_only_cmds = {
                "search/related",
                "config/auth/list",
                "backup/config/info",
                "backup/agents/info",
                "config/area_registry/list",
                "config/entity_registry/list",
                "zone/list",
                "config/label_registry/list",
                "assist_pipeline/pipeline/list",
                "stt/engine/list",
                "tts/engine/list",
                "conversation/agent/list",
                "wake_word/info",
                "trace/list",
                "trace/get",
                "lovelace/dashboards/list",
                "lovelace/config",
            }
            write_cmds = {
                "config/area_registry/create",
                "config/area_registry/update",
                "config/area_registry/delete",
                "config/entity_registry/update",
                "config/auth/create",
                "config/auth/update",
                "config/auth/delete",
                "config/auth_provider/homeassistant/create",
                "config/auth_provider/homeassistant/admin_change_password",
                "backup/config/update",
                "assist_pipeline/pipeline/create",
                "assist_pipeline/pipeline/update",
                "assist_pipeline/pipeline/delete",
                "assist_pipeline/pipeline/set_preferred",
                "config_entries/update",
                "config_entries/disable",
                "lovelace/config/save",
            }
            if cmd_type in read_only_cmds:
                return
            if cmd_type not in write_cmds:
                raise LocalPolicyError(f"Komenda WebSocket '{cmd_type}' nie jest dozwolona przez agenta.")
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Operacja zarządzania HA wymaga wyłączenia read_only_mode oraz włączenia allow_service_calls."
                )
            if allowed_actions is not None and "control_entities" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")

        elif method == "ha_rest":
            http_method = str(p.get("method") or "GET").upper()
            path = str(p.get("path") or "").lstrip("/")
            yaml_prefixes = (
                "config/automation/config/",
                "config/script/config/",
                "config/scene/config/",
            )
            config_entry_prefixes = (
                "config/config_entries/options/flow",
                "config/config_entries/entry/",
            )
            is_yaml_path = any(path.startswith(pref) for pref in yaml_prefixes)
            is_config_entry_path = any(path.startswith(pref) for pref in config_entry_prefixes)
            if not is_yaml_path and not is_config_entry_path:
                raise LocalPolicyError(f"Ścieżka REST HA '{path}' nie jest dozwolona przez agenta.")
            if http_method == "GET":
                return
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Operacja konfiguracji HA wymaga wyłączenia read_only_mode oraz włączenia allow_service_calls."
                )
            if is_yaml_path:
                if allowed_actions is not None and "manage_automations" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'manage_automations'.", code="permission_denied")
            elif is_config_entry_path:
                if allowed_actions is not None and "control_entities" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")

        elif method == "supervisor_action":
            http_method = str(p.get("method") or "GET").upper()
            subpath = str(p.get("subpath") or "").lstrip("/")
            if http_method == "GET":
                if (
                    subpath not in ("addons", "store", "supervisor/info", "core/info", "os/info", "host/info")
                    and not _SUPERVISOR_READ_RE.fullmatch(subpath)
                ):
                    raise LocalPolicyError(f"Ścieżka Supervisor '{subpath}' nie jest dozwolona przez agenta.")
                return
            if http_method != "POST" or not _SUPERVISOR_WRITE_RE.fullmatch(subpath):
                raise LocalPolicyError(f"Akcja Supervisor '{http_method} {subpath}' nie jest dozwolona przez agenta.")
            if self.read_only_mode:
                raise LocalPolicyError(
                    "Instancja działa w lokalnym trybie tylko do odczytu (read_only_mode=True)."
                )
            is_update_or_install = subpath.endswith("/update") or subpath.endswith("/install")
            if is_update_or_install:
                if not self.allow_remote_updates:
                    raise LocalPolicyError(
                        "Instalacja i aktualizacja dodatków wymaga allow_remote_updates=True."
                    )
                if allowed_actions is not None and "install_updates" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'install_updates'.", code="permission_denied")
            else:
                if not self.allow_service_calls:
                    raise LocalPolicyError(
                        "Zarządzanie dodatkami Supervisor wymaga allow_service_calls=True."
                    )
                if allowed_actions is not None and "control_entities" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")


_SUPERVISOR_READ_RE = re.compile(r"(store/)?addons/[a-zA-Z0-9._\-]{1,128}/info")
_SUPERVISOR_WRITE_RE = re.compile(
    r"addons/[a-zA-Z0-9._\-]{1,128}/(start|stop|restart|update|install|uninstall)"
    r"|store/addons/[a-zA-Z0-9._\-]{1,128}/install"
)


def _derive_aes256_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase or len(passphrase) < 8:
        raise BackupCryptoError("Klucz szyfrowania backupów musi mieć co najmniej 8 znaków.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=BACKUP_PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_backup_bytes(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt raw backup bytes using AES-256-GCM with random salt & nonce (client-side)."""
    salt = os.urandom(BACKUP_SALT_LEN)
    nonce = os.urandom(BACKUP_NONCE_LEN)
    key = _derive_aes256_key(passphrase, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=BACKUP_MAGIC_HEADER)
    return BACKUP_MAGIC_HEADER + salt + nonce + ciphertext


def decrypt_backup_bytes(encrypted_blob: bytes, passphrase: str) -> bytes:
    """Decrypt a client-side AES-256-GCM `.enc` backup blob and verify integrity tag."""
    min_len = len(BACKUP_MAGIC_HEADER) + BACKUP_SALT_LEN + BACKUP_NONCE_LEN + 16
    if len(encrypted_blob) < min_len:
        raise BackupCryptoError("Plik backupu .enc jest uszkodzony lub niekompletny.")
    header = encrypted_blob[: len(BACKUP_MAGIC_HEADER)]
    if header != BACKUP_MAGIC_HEADER:
        raise BackupCryptoError("Nieznany nagłówek formatu pliku .enc.")

    offset = len(BACKUP_MAGIC_HEADER)
    salt = encrypted_blob[offset : offset + BACKUP_SALT_LEN]
    offset += BACKUP_SALT_LEN
    nonce = encrypted_blob[offset : offset + BACKUP_NONCE_LEN]
    ciphertext = encrypted_blob[offset + BACKUP_NONCE_LEN :]

    key = _derive_aes256_key(passphrase, salt)
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data=BACKUP_MAGIC_HEADER)
    except InvalidTag as exc:
        raise BackupCryptoError(
            "Nie można odszyfrować backupu — błędny klucz lub naruszona integralność danych."
        ) from exc


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
