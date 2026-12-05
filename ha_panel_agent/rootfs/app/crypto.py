"""Cryptographic, Anti-Replay, Local Policy, and Client-Side Backup Encryption utilities."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable, Collection
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .const import (
    ANTI_REPLAY_WINDOW_SECONDS,
    ERR_PERMISSION_DENIED_LOCAL,
    OPT_ALLOW_CLOUD_BACKUPS,
    OPT_ALLOW_CUSTOM_SENTENCES,
    OPT_ALLOW_REMOTE_UPDATES,
    OPT_ALLOW_SERVICE_CALLS,
    OPT_ALLOW_VIEW_LOGS,
    OPT_READ_ONLY_MODE,
    REQUEST_ID_CACHE_TTL_SECONDS,
)
from .custom_sentences import CustomSentencesValidationError, validate_custom_sentences_yaml

BACKUP_MAGIC_HEADER = b"HAPBENC1"
BACKUP_SALT_LEN = 16
BACKUP_NONCE_LEN = 12
BACKUP_PBKDF2_ITERATIONS = 200_000

MAX_HA_IMAGE_BYTES = 2 * 1024 * 1024
MAX_HA_IMAGE_B64_CHARS = 2_800_000
ALLOWED_FETCH_IMAGE_CONTENT_TYPES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "image/avif",
        "image/bmp",
        "image/x-icon",
        "image/vnd.microsoft.icon",
    }
)
ALLOWED_UPLOAD_IMAGE_CONTENT_TYPES = frozenset({"image/png", "image/jpeg", "image/webp"})
ALLOWED_CONFIG_FLOW_DOMAINS = frozenset({"systemmonitor"})
ALLOWED_EXPOSE_ASSISTANTS = frozenset({"conversation", "cloud.alexa", "cloud.google_assistant"})
MAX_EXPOSE_ENTITY_IDS = 100

_HA_ENTITY_ID_RE = re.compile(r"^[a-z0-9_]{1,64}\.[a-z0-9_]{1,128}$")
_PIPELINE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PIPELINE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

_HA_IMAGE_SERVE_RE = re.compile(
    r"^/api/image/serve/[A-Za-z0-9_-]{1,128}/(?:original|[0-9]{1,4}x[0-9]{1,4})$"
)
_HA_LOCAL_IMAGE_RE = re.compile(
    r"^/local/(?:[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}/){0,8}"
    r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}\.(?:png|jpe?g|webp|gif|avif|bmp|ico)$",
    re.IGNORECASE,
)
_UPLOAD_FILENAME_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,119}$")
_HA_REST_YAML_RE = re.compile(
    r"^config/(?:automation|script|scene)/config/[A-Za-z0-9._-]{1,128}$"
)
_HA_REST_CONFIG_FLOW_START_RE = re.compile(r"^config/config_entries/flow$")
_HA_REST_CONFIG_FLOW_STEP_RE = re.compile(r"^config/config_entries/flow/([A-Za-z0-9_-]{1,128})$")
_HA_REST_OPTIONS_FLOW_RE = re.compile(
    r"^config/config_entries/options/flow(?:/[A-Za-z0-9_-]{1,128})?$"
)
_HA_REST_CONFIG_ENTRY_RE = re.compile(r"^config/config_entries/entry/[A-Za-z0-9_-]{1,128}$")
_FLOW_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _assert_safe_url_path_tokens(value: str, label: str) -> None:
    if not value or len(value) > 512:
        raise ValueError(f"Nieprawidłowa długość ścieżki {label}.")
    if _has_control_chars(value):
        raise ValueError(f"Ścieżka {label} zawiera niedozwolone znaki sterujące.")
    if "://" in value:
        raise ValueError(f"Pełny adres URL nie jest dozwolony dla ścieżki {label}.")
    for forbidden in ("\\", "%", "?", "#", "//", ".."):
        if forbidden in value:
            raise ValueError(f"Ścieżka {label} zawiera niedozwolony element '{forbidden}'.")
    for seg in value.split("/"):
        if seg in (".", ".."):
            raise ValueError(f"Ścieżka {label} zawiera niedozwolony segment '{seg}'.")


def validate_ha_image_path(raw_path: Any) -> str:
    """Strictly validate HA image paths (`/api/image/serve/...` or `/local/...`)."""
    if not isinstance(raw_path, str):
        raise ValueError("Ścieżka obrazu HA musi być tekstem.")
    _assert_safe_url_path_tokens(raw_path, "obrazu HA")
    if not raw_path.startswith("/"):
        raise ValueError("Ścieżka obrazu HA musi być ścieżką bezwzględną rozpoczynającą się od '/'.")
    if _HA_IMAGE_SERVE_RE.fullmatch(raw_path) or _HA_LOCAL_IMAGE_RE.fullmatch(raw_path):
        return raw_path
    raise ValueError("Dozwolony jest odczyt wyłącznie obrazów /api/image/serve/<id>/<rozmiar> lub /local/<plik>.")


def is_valid_image_signature(content_type: str, data: bytes) -> bool:
    """Verify that image bytes match the declared raster image MIME type."""
    if not data:
        return False
    ctype = content_type.lower()
    if ctype == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ctype == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if ctype == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ctype == "image/gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if ctype == "image/bmp":
        return data.startswith(b"BM")
    if ctype in ("image/x-icon", "image/vnd.microsoft.icon"):
        return data.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"))
    if ctype == "image/avif":
        return len(data) >= 12 and data[4:8] == b"ftyp"
    return False


def validate_upload_image_params(
    *,
    filename: Any,
    content_type: Any,
    content_b64: Any,
) -> tuple[str, str, bytes]:
    """Strictly validate image upload parameters (filename, MIME type, base64 size & signature)."""
    if filename is None or filename == "":
        clean_filename = "avatar.png"
    elif not isinstance(filename, str):
        raise ValueError("Nazwa pliku obrazu musi być tekstem.")
    else:
        if _has_control_chars(filename) or ".." in filename or not _UPLOAD_FILENAME_RE.fullmatch(filename):
            raise ValueError("Nieprawidłowa nazwa pliku obrazu.")
        clean_filename = filename

    if not isinstance(content_type, str) or _has_control_chars(content_type) or ";" in content_type:
        raise ValueError("Nieprawidłowy typ MIME zdjęcia.")
    clean_ctype = content_type.strip().lower()
    if clean_ctype not in ALLOWED_UPLOAD_IMAGE_CONTENT_TYPES:
        raise ValueError("Dozwolone formaty zdjęcia to wyłącznie PNG, JPEG lub WEBP.")

    if not isinstance(content_b64, str) or not content_b64 or _has_control_chars(content_b64):
        raise ValueError("Brak poprawnych danych obrazu (base64).")
    if len(content_b64) > MAX_HA_IMAGE_B64_CHARS:
        raise ValueError("Maksymalny rozmiar zdjęcia to 2 MB.")
    try:
        raw = base64.b64decode(content_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Nieprawidłowe kodowanie base64 zdjęcia.") from exc
    if not raw:
        raise ValueError("Przesłany obraz jest pusty.")
    if len(raw) > MAX_HA_IMAGE_BYTES:
        raise ValueError("Maksymalny rozmiar zdjęcia to 2 MB.")
    if not is_valid_image_signature(clean_ctype, raw):
        raise ValueError("Zawartość pliku nie odpowiada deklarowanemu formatowi obrazu.")

    return clean_filename, clean_ctype, raw


def validate_flow_id(flow_id: Any) -> str:
    if not isinstance(flow_id, str) or _has_control_chars(flow_id) or not _FLOW_ID_RE.fullmatch(flow_id):
        raise ValueError("Nieprawidłowy identyfikator flow_id.")
    return flow_id


def validate_ws_command_params(command_type: str, params: Any) -> dict[str, Any]:
    """Strictly validate parameters for voice-assistant / entity-registry WebSocket commands.

    Enforces exact allowed keys, types, regex patterns, and list size bounds.
    """
    if params is None:
        ws_params: dict[str, Any] = {}
    elif isinstance(params, dict):
        ws_params = params
    else:
        raise ValueError(f"Parametry komendy WebSocket '{command_type}' muszą być słownikiem.")

    if command_type == "homeassistant/expose_entity/list":
        if ws_params:
            raise ValueError("Komenda 'homeassistant/expose_entity/list' nie przyjmuje dodatkowych parametrów.")
        return {}

    if command_type == "config/entity_registry/get":
        extra = set(ws_params.keys()) - {"entity_id"}
        if extra:
            raise ValueError(
                f"Komenda 'config/entity_registry/get' otrzymała niedozwolone parametry: {', '.join(sorted(extra))}."
            )
        entity_id = ws_params.get("entity_id")
        if (
            not isinstance(entity_id, str)
            or _has_control_chars(entity_id)
            or not _HA_ENTITY_ID_RE.fullmatch(entity_id)
        ):
            raise ValueError("Parametr 'entity_id' dla 'config/entity_registry/get' jest nieprawidłowy.")
        return {"entity_id": entity_id}

    if command_type == "assist_pipeline/pipeline_debug/list":
        extra = set(ws_params.keys()) - {"pipeline_id"}
        if extra:
            raise ValueError(
                "Komenda 'assist_pipeline/pipeline_debug/list' otrzymała niedozwolone parametry: "
                + ", ".join(sorted(extra))
            )
        pipeline_id = ws_params.get("pipeline_id")
        if (
            not isinstance(pipeline_id, str)
            or _has_control_chars(pipeline_id)
            or ".." in pipeline_id
            or not _PIPELINE_ID_RE.fullmatch(pipeline_id)
        ):
            raise ValueError("Parametr 'pipeline_id' dla 'assist_pipeline/pipeline_debug/list' jest nieprawidłowy.")
        return {"pipeline_id": pipeline_id}

    if command_type == "assist_pipeline/pipeline_debug/get":
        extra = set(ws_params.keys()) - {"pipeline_id", "pipeline_run_id"}
        if extra:
            raise ValueError(
                "Komenda 'assist_pipeline/pipeline_debug/get' otrzymała niedozwolone parametry: "
                + ", ".join(sorted(extra))
            )
        pipeline_id = ws_params.get("pipeline_id")
        pipeline_run_id = ws_params.get("pipeline_run_id")
        if (
            not isinstance(pipeline_id, str)
            or _has_control_chars(pipeline_id)
            or ".." in pipeline_id
            or not _PIPELINE_ID_RE.fullmatch(pipeline_id)
        ):
            raise ValueError("Parametr 'pipeline_id' dla 'assist_pipeline/pipeline_debug/get' jest nieprawidłowy.")
        if (
            not isinstance(pipeline_run_id, str)
            or _has_control_chars(pipeline_run_id)
            or not _PIPELINE_RUN_ID_RE.fullmatch(pipeline_run_id)
        ):
            raise ValueError(
                "Parametr 'pipeline_run_id' dla 'assist_pipeline/pipeline_debug/get' jest nieprawidłowy."
            )
        return {"pipeline_id": pipeline_id, "pipeline_run_id": pipeline_run_id}

    if command_type == "homeassistant/expose_entity":
        expected_keys = {"assistants", "entity_ids", "should_expose"}
        keys = set(ws_params.keys())
        extra = keys - expected_keys
        missing = expected_keys - keys
        if extra:
            raise ValueError(
                f"Komenda 'homeassistant/expose_entity' otrzymała niedozwolone parametry: {', '.join(sorted(extra))}."
            )
        if missing:
            raise ValueError(
                f"Komenda 'homeassistant/expose_entity' wymaga parametrów: {', '.join(sorted(missing))}."
            )

        raw_assistants = ws_params.get("assistants")
        if not isinstance(raw_assistants, list) or not raw_assistants or len(raw_assistants) > len(ALLOWED_EXPOSE_ASSISTANTS):
            raise ValueError("Parametr 'assistants' musi być niepustą listą dozwolonych asystentów HA.")
        clean_assistants: list[str] = []
        for item in raw_assistants:
            if not isinstance(item, str) or item not in ALLOWED_EXPOSE_ASSISTANTS:
                raise ValueError(f"Niedozwolony asystent w 'homeassistant/expose_entity': {item!r}.")
            if item not in clean_assistants:
                clean_assistants.append(item)

        raw_entity_ids = ws_params.get("entity_ids")
        if (
            not isinstance(raw_entity_ids, list)
            or not raw_entity_ids
            or len(raw_entity_ids) > MAX_EXPOSE_ENTITY_IDS
        ):
            raise ValueError(
                f"Parametr 'entity_ids' musi być niepustą listą od 1 do {MAX_EXPOSE_ENTITY_IDS} encji."
            )
        clean_entity_ids: list[str] = []
        seen_eids: set[str] = set()
        for eid in raw_entity_ids:
            if (
                not isinstance(eid, str)
                or _has_control_chars(eid)
                or not _HA_ENTITY_ID_RE.fullmatch(eid)
            ):
                raise ValueError("Lista 'entity_ids' zawiera nieprawidłowy identyfikator encji HA.")
            if eid not in seen_eids:
                seen_eids.add(eid)
                clean_entity_ids.append(eid)

        should_expose = ws_params.get("should_expose")
        if type(should_expose) is not bool:
            raise ValueError("Parametr 'should_expose' musi być wartością logiczną (bool).")

        return {
            "assistants": clean_assistants,
            "entity_ids": clean_entity_ids,
            "should_expose": should_expose,
        }

    return dict(ws_params)


def validate_ha_rest_request(
    method: Any,
    path: Any,
    json_body: Any = None,
    *,
    allowed_config_flow_ids: Collection[str] | None = None,
) -> tuple[str, str, str]:
    """Validate HA Core REST method, path, and domain restrictions for config flows.

    Returns `(http_method, clean_path, category)` where category is one of:
    `yaml`, `config_flow_start`, `config_flow_step`, `options_flow`, `config_entry`.
    """
    if not isinstance(method, str) or _has_control_chars(method):
        raise ValueError("Nieprawidłowa metoda HTTP dla ha_rest.")
    http_method = method.strip().upper()
    if http_method not in ("GET", "POST", "DELETE"):
        raise ValueError(f"Metoda HTTP '{http_method}' nie jest dozwolona dla ha_rest.")

    if not isinstance(path, str):
        raise ValueError("Ścieżka REST HA musi być tekstem.")
    _assert_safe_url_path_tokens(path, "REST HA")
    clean_path = path[1:] if path.startswith("/") else path
    if not clean_path or clean_path.startswith("/") or clean_path.endswith("/"):
        raise ValueError(f"Ścieżka REST HA '{path}' jest nieprawidłowa.")

    if _HA_REST_YAML_RE.fullmatch(clean_path):
        return http_method, clean_path, "yaml"

    if _HA_REST_CONFIG_FLOW_START_RE.fullmatch(clean_path):
        if http_method != "POST":
            raise ValueError("Kreator integracji config/config_entries/flow obsługuje wyłącznie metodę POST.")
        if not isinstance(json_body, dict):
            raise ValueError("Start kreatora integracji wymaga obiektu JSON z polem 'handler'.")
        handler = json_body.get("handler")
        if not isinstance(handler, str) or handler not in ALLOWED_CONFIG_FLOW_DOMAINS:
            raise ValueError("Kreator integracji jest dozwolony wyłącznie dla domeny 'systemmonitor'.")
        return http_method, clean_path, "config_flow_start"

    m_flow = _HA_REST_CONFIG_FLOW_STEP_RE.fullmatch(clean_path)
    if m_flow:
        if http_method not in ("POST", "DELETE"):
            raise ValueError("Kolejny krok kreatora integracji obsługuje wyłącznie metody POST lub DELETE.")
        flow_id = m_flow.group(1)
        if not allowed_config_flow_ids or flow_id not in allowed_config_flow_ids:
            raise ValueError(
                "Kontynuacja kreatora integracji jest dozwolona wyłącznie dla aktywnego flow domeny 'systemmonitor'."
            )
        if isinstance(json_body, dict) and "handler" in json_body:
            if not isinstance(json_body["handler"], str) or json_body["handler"] not in ALLOWED_CONFIG_FLOW_DOMAINS:
                raise ValueError("Kreator integracji jest dozwolony wyłącznie dla domeny 'systemmonitor'.")
        return http_method, clean_path, "config_flow_step"

    if _HA_REST_OPTIONS_FLOW_RE.fullmatch(clean_path):
        return http_method, clean_path, "options_flow"

    if _HA_REST_CONFIG_ENTRY_RE.fullmatch(clean_path):
        return http_method, clean_path, "config_entry"

    raise ValueError(f"Ścieżka REST HA '{clean_path}' nie jest dozwolona przez agenta.")


_MODEL_RE = re.compile(r"[A-Za-z0-9._:/\-]{1,128}")
_API_KEY_RE = re.compile(r"hpo_[A-Za-z0-9]{4,32}\.[A-Za-z0-9_\-]{16,200}")


def validate_apply_params(params: dict[str, Any]) -> tuple[str, str]:
    """Return `(model, api_key)` or raise ValueError; any other key (e.g. a URL) is rejected."""
    if set(params) != {"llm"} or not isinstance(params["llm"], dict):
        raise ValueError("Komenda 'ai_models_apply' przyjmuje wyłącznie obiekt 'llm'.")
    llm = params["llm"]
    if set(llm) != {"model", "api_key"}:
        raise ValueError("Obiekt 'llm' musi zawierać dokładnie 'model' i 'api_key'.")
    model, api_key = llm["model"], llm["api_key"]
    if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
        raise ValueError("Nieprawidłowa nazwa modelu.")
    if not isinstance(api_key, str) or not _API_KEY_RE.fullmatch(api_key):
        raise ValueError("Nieprawidłowy format klucza API.")
    return model, api_key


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

    def __init__(
        self,
        options: dict[str, Any] | None,
        *,
        allowed_config_flow_ids: Collection[str] | None = None,
    ) -> None:
        self._opts = dict(options or {})
        self._allowed_config_flow_ids = frozenset(allowed_config_flow_ids or ())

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
    def allow_custom_sentences(self) -> bool:
        return bool(self._opts.get(OPT_ALLOW_CUSTOM_SENTENCES, False))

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
            ws_params = p.get("params")
            read_only_cmds = {
                "search/related",
                "config/auth/list",
                "person/list",
                "backup/config/info",
                "backup/agents/info",
                "config/area_registry/list",
                "config/entity_registry/list",
                "config/entity_registry/get",
                "zone/list",
                "config/label_registry/list",
                "homeassistant/expose_entity/list",
                "assist_pipeline/pipeline/list",
                "assist_pipeline/pipeline_debug/list",
                "assist_pipeline/pipeline_debug/get",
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
                "homeassistant/expose_entity",
                "config/auth/create",
                "config/auth/update",
                "config/auth/delete",
                "config/auth_provider/homeassistant/create",
                "config/auth_provider/homeassistant/admin_change_password",
                "person/create",
                "person/update",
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
                try:
                    validate_ws_command_params(cmd_type, ws_params)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
                return
            if cmd_type not in write_cmds:
                raise LocalPolicyError(f"Komenda WebSocket '{cmd_type}' nie jest dozwolona przez agenta.")
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Operacja zarządzania HA wymaga wyłączenia read_only_mode oraz włączenia allow_service_calls."
                )
            if allowed_actions is not None and "control_entities" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")
            try:
                validate_ws_command_params(cmd_type, ws_params)
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc

        elif method == "ha_rest":
            raw_method = p.get("method")
            try:
                http_method, _clean_path, category = validate_ha_rest_request(
                    "GET" if raw_method is None else raw_method,
                    p.get("path"),
                    p.get("json_body"),
                    allowed_config_flow_ids=self._allowed_config_flow_ids,
                )
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc

            if http_method == "GET":
                return
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Operacja konfiguracji HA wymaga wyłączenia read_only_mode oraz włączenia allow_service_calls."
                )
            if category == "yaml":
                if allowed_actions is not None and "manage_automations" not in allowed_actions:
                    raise LocalPolicyError("Brak uprawnienia 'manage_automations'.", code="permission_denied")
            else:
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

        elif method == "fetch_ha_image":
            try:
                validate_ha_image_path(p.get("path"))
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc
            return

        elif method == "upload_ha_image":
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Przesyłanie zdjęcia użytkownika HA wymaga wyłączenia read_only_mode oraz włączenia allow_service_calls."
                )
            if allowed_actions is not None and "control_entities" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")
            try:
                validate_upload_image_params(
                    filename=p.get("filename"),
                    content_type=p.get("content_type"),
                    content_b64=p.get("content_b64"),
                )
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc

        elif method == "get_host_metrics":
            # Strictly read-only container telemetry; allowed in read_only_mode
            return

        elif method == "ai_models_status":
            if p:
                raise LocalPolicyError("Komenda 'ai_models_status' nie przyjmuje parametrów.")
            return

        elif method in ("ai_models_apply", "ai_models_remove"):
            if self.read_only_mode or not self.allow_service_calls:
                raise LocalPolicyError(
                    "Podpinanie modeli AI wymaga wyłączenia read_only_mode oraz włączenia allow_service_calls."
                )
            if allowed_actions is not None and "control_entities" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'control_entities'.", code="permission_denied")
            if method == "ai_models_apply":
                try:
                    validate_apply_params(p)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
            elif p:
                raise LocalPolicyError("Komenda 'ai_models_remove' nie przyjmuje parametrów.")
            return

        elif method == "read_custom_sentences":
            if p:
                raise LocalPolicyError(
                    "Komenda 'read_custom_sentences' nie przyjmuje żadnych parametrów (ścieżka jest stała)."
                )
            return

        elif method == "write_custom_sentences":
            allowed_keys = {"content", "allow_sensitive", "expected_sha256", "remove_file"}
            extra_keys = set(p.keys()) - allowed_keys
            if extra_keys:
                raise LocalPolicyError(
                    "Komenda 'write_custom_sentences' nie przyjmuje parametru ścieżki ani nieznanych kluczy: "
                    + ", ".join(sorted(extra_keys))
                )
            if self.read_only_mode:
                raise LocalPolicyError(
                    "Instancja działa w lokalnym trybie tylko do odczytu (read_only_mode=True)."
                )
            if not self.allow_custom_sentences:
                raise LocalPolicyError(
                    "Zapis własnych zdań custom_sentences jest wyłączony lokalnie w konfiguracji dodatku (allow_custom_sentences=False)."
                )
            if allowed_actions is not None and "manage_automations" not in allowed_actions:
                raise LocalPolicyError("Brak uprawnienia 'manage_automations'.", code="permission_denied")
            raw_content = p.get("content")
            raw_allow_sens = p.get("allow_sensitive", False)
            raw_remove = p.get("remove_file", False)
            raw_exp_sha = p.get("expected_sha256")
            if not isinstance(raw_content, str):
                raise LocalPolicyError("Parametr 'content' dla write_custom_sentences musi być tekstem.")
            if type(raw_allow_sens) is not bool:
                raise LocalPolicyError("Parametr 'allow_sensitive' musi być wartością logiczną (bool).")
            if type(raw_remove) is not bool:
                raise LocalPolicyError("Parametr 'remove_file' musi być wartością logiczną (bool).")
            if raw_exp_sha is not None and not isinstance(raw_exp_sha, str):
                raise LocalPolicyError("Parametr 'expected_sha256' musi być tekstem lub null.")
            if raw_remove:
                if raw_content != "":
                    raise LocalPolicyError("Usunięcie pliku (remove_file=true) wymaga pustego parametru content.")
            else:
                try:
                    validate_custom_sentences_yaml(raw_content, allow_sensitive=raw_allow_sens)
                except CustomSentencesValidationError as exc:
                    raise LocalPolicyError(exc.message, code=exc.code) from exc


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
