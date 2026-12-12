"""Cryptographic, Anti-Replay, Local Policy, and Client-Side Backup Encryption utilities."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .emergency import validate_emergency_params
from .integrations_installer import IntegrationInstallError, parse_allowed_repos, validate_install_params
from .const import (
    ACCESS_GLOBAL,
    ACCESS_OFF,
    ACCESS_READ,
    ACCESS_READ_ACTION,
    ACCESS_READ_ACTION_EDIT,
    ADDON_VERSION,
    ANTI_REPLAY_WINDOW_SECONDS,
    ERR_PERMISSION_DENIED_LOCAL,
    OPT_ACCESS_AI_MODELS,
    OPT_ACCESS_BACKUPS,
    OPT_ACCESS_CUSTOM_SENTENCES,
    OPT_ACCESS_ENTITIES,
    OPT_ACCESS_HA_USERS,
    OPT_ACCESS_EMERGENCY,
    OPT_ACCESS_INTEGRATIONS,
    OPT_ACCESS_LEVEL_GLOBAL,
    OPT_ACCESS_LOGS,
    OPT_ACCESS_METRICS,
    OPT_ACCESS_SECURITY_DEVICES,
    OPT_ACCESS_UPDATES,
    OPT_ALLOW_HA_PASSWORD_CHANGE,
    OPT_INTEGRATIONS_ALLOWED_REPOS,
    REQUEST_ID_CACHE_TTL_SECONDS,
)
from .custom_sentences import (
    CustomSentencesError,
    CustomSentencesValidationError,
    validate_custom_sentences_yaml,
    validate_managed_file_name,
    validate_remove_items,
    validate_user_sentences_path,
)
from .custom_templates import (
    CustomTemplatesValidationError,
    validate_custom_template_content,
    validate_custom_template_name,
)
from .state_store import migrate_legacy_options

_LOGGER = logging.getLogger(__name__)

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
MAX_ASSIST_PIPELINE_INPUT_TEXT_CHARS = 200
FORBIDDEN_SERVICE_DOMAINS = frozenset(
    {"hassio", "supervisor", "shell_command", "python_script", "pyscript"}
)
FORBIDDEN_SERVICE_PAIRS = frozenset({("homeassistant", "stop")})
SECURITY_SERVICE_DOMAINS = frozenset({"lock", "alarm_control_panel", "valve"})
SENSITIVE_COVER_DEVICE_CLASSES = frozenset({"garage", "gate", "door"})
_HA_GENERIC_ENTITY_SERVICES = frozenset({"turn_on", "turn_off", "toggle"})
_BROAD_SERVICE_TARGET_KEYS = frozenset({"area_id", "device_id", "floor_id", "label_id"})
MAX_SECURITY_TARGET_ENTITIES = 20  # more targets: treat as sensitive without per-entity state lookups

_HA_SERVICE_SLUG_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_HA_ENTITY_ID_RE = re.compile(r"^[a-z0-9_]{1,64}\.[a-z0-9_]{1,128}$")
_PIPELINE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PIPELINE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_CONVERSATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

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


MAX_DEBUG_SENTENCES = 50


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

    if command_type == "conversation/agent/homeassistant/debug":
        # Tylko odczyt: HA zwraca, co rozpozna (intencja, źródło, encje), niczego nie wykonuje.
        extra = set(ws_params.keys()) - {"sentences", "language"}
        if extra:
            raise ValueError(
                f"Komenda 'conversation/agent/homeassistant/debug' otrzymała niedozwolone parametry: {', '.join(sorted(extra))}."
            )
        sentences = ws_params.get("sentences")
        if not isinstance(sentences, list) or not 1 <= len(sentences) <= MAX_DEBUG_SENTENCES:
            raise ValueError(f"Parametr 'sentences' musi być listą od 1 do {MAX_DEBUG_SENTENCES} zdań.")
        for s in sentences:
            if not isinstance(s, str) or not s.strip() or len(s) > 300 or _has_control_chars(s):
                raise ValueError("Parametr 'sentences' zawiera nieprawidłowe zdanie (1–300 znaków).")
        language = ws_params.get("language", "pl")
        if not isinstance(language, str) or not re.fullmatch(r"[a-z]{2}(-[A-Za-z]{2})?", language):
            raise ValueError("Parametr 'language' jest nieprawidłowy.")
        return {"sentences": list(sentences), "language": language}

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

    if command_type == "assist_pipeline/run":
        allowed_keys = {"start_stage", "end_stage", "input", "pipeline", "conversation_id"}
        extra = set(ws_params.keys()) - allowed_keys
        if extra:
            raise ValueError(
                "Komenda 'assist_pipeline/run' otrzymała niedozwolone parametry: "
                + ", ".join(sorted(extra))
            )

        start_stage = ws_params.get("start_stage")
        end_stage = ws_params.get("end_stage")
        if start_stage != "intent" or end_stage != "intent":
            raise ValueError(
                "Komenda 'assist_pipeline/run' dozwala wyłącznie etap tekstowy "
                "(start_stage='intent', end_stage='intent'; etapy audio stt/tts są zabronione)."
            )

        raw_input = ws_params.get("input")
        if not isinstance(raw_input, dict) or set(raw_input.keys()) != {"text"}:
            raise ValueError("Parametr 'input' dla 'assist_pipeline/run' musi mieć postać {'text': str}.")
        text = raw_input.get("text")
        if (
            not isinstance(text, str)
            or _has_control_chars(text)
            or not text.strip()
            or len(text) > MAX_ASSIST_PIPELINE_INPUT_TEXT_CHARS
        ):
            raise ValueError(
                f"Parametr 'input.text' dla 'assist_pipeline/run' musi mieć od 1 do "
                f"{MAX_ASSIST_PIPELINE_INPUT_TEXT_CHARS} znaków bez znaków sterujących."
            )

        cleaned: dict[str, Any] = {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": text},
        }

        if "pipeline" in ws_params and ws_params["pipeline"] is not None:
            pipeline = ws_params["pipeline"]
            if (
                not isinstance(pipeline, str)
                or _has_control_chars(pipeline)
                or ".." in pipeline
                or not _PIPELINE_ID_RE.fullmatch(pipeline)
            ):
                raise ValueError("Parametr 'pipeline' dla 'assist_pipeline/run' jest nieprawidłowy.")
            cleaned["pipeline"] = pipeline

        if "conversation_id" in ws_params and ws_params["conversation_id"] is not None:
            conversation_id = ws_params["conversation_id"]
            if (
                not isinstance(conversation_id, str)
                or _has_control_chars(conversation_id)
                or ".." in conversation_id
                or not _CONVERSATION_ID_RE.fullmatch(conversation_id)
            ):
                raise ValueError("Parametr 'conversation_id' dla 'assist_pipeline/run' jest nieprawidłowy.")
            cleaned["conversation_id"] = conversation_id

        return cleaned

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
_CONFIG_ENTRY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def validate_call_service_target(domain: Any, service: Any) -> tuple[str, str]:
    """Strictly validate HA service domain & name and block forbidden domains and services."""
    if (
        not isinstance(domain, str)
        or not isinstance(service, str)
        or _has_control_chars(domain)
        or _has_control_chars(service)
        or not _HA_SERVICE_SLUG_RE.fullmatch(domain)
        or not _HA_SERVICE_SLUG_RE.fullmatch(service)
    ):
        raise ValueError("Parametry 'domain' oraz 'service' w call_service są nieprawidłowe.")
    if domain in FORBIDDEN_SERVICE_DOMAINS:
        raise ValueError(
            f"Wywoływanie usług domeny '{domain}' przez call_service jest zablokowane przez politykę lokalną."
        )
    if (domain, service) in FORBIDDEN_SERVICE_PAIRS:
        raise ValueError(
            f"Wywoływanie usługi '{domain}.{service}' przez call_service jest zablokowane przez politykę lokalną."
        )
    return domain, service


def extract_entity_ids_from_service_data(service_data: Any) -> tuple[list[str], bool]:
    """Extract explicit entity_ids from HA `service_data`. Returns `(entity_ids, has_wildcard_or_invalid)`."""
    if not isinstance(service_data, dict):
        return [], False
    raw_eid = service_data.get("entity_id")
    if raw_eid is None:
        return [], False
    raw_items: list[Any]
    if isinstance(raw_eid, str):
        raw_items = [part.strip() for part in raw_eid.split(",")]
    elif isinstance(raw_eid, list):
        raw_items = raw_eid
    else:
        return [], True
    eids: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            return [], True
        clean = item.strip()
        if not clean or clean.lower() == "all" or not _HA_ENTITY_ID_RE.fullmatch(clean):
            return [], True
        if clean not in seen:
            seen.add(clean)
            eids.append(clean)
    return eids, False


def extract_cover_target_entity_ids(service_data: Any) -> list[str] | None:
    """Return explicit `cover.*` entity_ids if and only if targets are unambiguous; else None (treat as sensitive)."""
    if not isinstance(service_data, dict):
        return None
    if any(bool(service_data.get(key)) for key in _BROAD_SERVICE_TARGET_KEYS):
        return None
    eids, invalid = extract_entity_ids_from_service_data(service_data)
    if invalid or not eids or len(eids) > MAX_SECURITY_TARGET_ENTITIES:
        return None
    if not all(eid.startswith("cover.") for eid in eids):
        return None
    return eids


def validate_adopt_params(params: dict[str, Any]) -> str:
    """Validate `ai_models_adopt` payload (`{entry_id}`) and return `entry_id`."""
    if not isinstance(params, dict) or set(params.keys()) != {"entry_id"}:
        raise ValueError("Komenda 'ai_models_adopt' przyjmuje wyłącznie parametr 'entry_id'.")
    entry_id = params.get("entry_id")
    if (
        not isinstance(entry_id, str)
        or _has_control_chars(entry_id)
        or not _CONFIG_ENTRY_ID_RE.fullmatch(entry_id)
    ):
        raise ValueError("Parametr 'entry_id' dla 'ai_models_adopt' jest nieprawidłowy.")
    return entry_id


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


def validate_voice_params(params: dict[str, Any]) -> str:
    """Return `kind` from `{kind: "tts"|"stt"}`; host and port are never accepted from the panel."""
    if not isinstance(params, dict) or set(params) != {"kind"} or params["kind"] not in ("tts", "stt"):
        raise ValueError("Komenda głosowa przyjmuje wyłącznie 'kind' równe 'tts' lub 'stt'.")
    return params["kind"]


class ReplayProtectionError(Exception):
    """Raised when an incoming WebSocket RPC frame fails HMAC or anti-replay validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class LocalPolicyError(Exception):
    """Raised when a command is blocked by local Add-on access policy."""

    def __init__(
        self,
        message: str,
        *,
        code: str = ERR_PERMISSION_DENIED_LOCAL,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = dict(details) if details is not None else None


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


ACCESS_LEVEL_ORDER: dict[str, int] = {
    ACCESS_OFF: 0,
    ACCESS_READ: 1,
    ACCESS_READ_ACTION: 2,
    ACCESS_READ_ACTION_EDIT: 3,
}

GLOBAL_ALLOWED_LEVELS: tuple[str, ...] = (
    ACCESS_READ,
    ACCESS_READ_ACTION,
    ACCESS_READ_ACTION_EDIT,
)

ACCESS_LEVEL_LABELS_PL: dict[str, str] = {
    ACCESS_OFF: "Wyłączone",
    ACCESS_READ: "Tylko odczyt",
    ACCESS_READ_ACTION: "Odczyt i akcja",
    ACCESS_READ_ACTION_EDIT: "Odczyt, akcja i edycja",
}


@dataclass(frozen=True)
class FeaturePolicySpec:
    feature: str
    option: str
    label_pl: str
    allowed_levels: tuple[str, ...]
    follows_global: bool = True


FEATURE_SPECS: dict[str, FeaturePolicySpec] = {
    "entities": FeaturePolicySpec(
        feature="entities",
        option=OPT_ACCESS_ENTITIES,
        label_pl="Encje, usługi i automatyzacje",
        allowed_levels=(ACCESS_READ, ACCESS_READ_ACTION, ACCESS_READ_ACTION_EDIT),
    ),
    "emergency": FeaturePolicySpec(
        feature="emergency",
        option=OPT_ACCESS_EMERGENCY,
        label_pl="Dostęp awaryjny",
        allowed_levels=(ACCESS_OFF, ACCESS_READ_ACTION),
        follows_global=False,
    ),
    "security_devices": FeaturePolicySpec(
        feature="security_devices",
        option=OPT_ACCESS_SECURITY_DEVICES,
        label_pl="Urządzenia bezpieczeństwa (zamki, alarmy, bramy, zawory)",
        allowed_levels=(ACCESS_OFF, ACCESS_READ_ACTION),
        follows_global=False,
    ),
    "integrations": FeaturePolicySpec(
        feature="integrations",
        option=OPT_ACCESS_INTEGRATIONS,
        label_pl="Instalacja integracji z GitHuba",
        allowed_levels=(ACCESS_OFF, ACCESS_READ, ACCESS_READ_ACTION_EDIT),
        follows_global=False,
    ),
    "custom_sentences": FeaturePolicySpec(
        feature="custom_sentences",
        option=OPT_ACCESS_CUSTOM_SENTENCES,
        label_pl="Własne zdania",
        allowed_levels=(ACCESS_OFF, ACCESS_READ, ACCESS_READ_ACTION_EDIT),
    ),
    "updates": FeaturePolicySpec(
        feature="updates",
        option=OPT_ACCESS_UPDATES,
        label_pl="Aktualizacje i dodatki Supervisor",
        allowed_levels=(ACCESS_READ, ACCESS_READ_ACTION),
    ),
    "backups": FeaturePolicySpec(
        feature="backups",
        option=OPT_ACCESS_BACKUPS,
        label_pl="Kopie zapasowe",
        allowed_levels=(ACCESS_READ, ACCESS_READ_ACTION),
    ),
    "ai_models": FeaturePolicySpec(
        feature="ai_models",
        option=OPT_ACCESS_AI_MODELS,
        label_pl="Modele AI",
        allowed_levels=(ACCESS_READ, ACCESS_READ_ACTION_EDIT),
    ),
    "logs": FeaturePolicySpec(
        feature="logs",
        option=OPT_ACCESS_LOGS,
        label_pl="Logi systemowe",
        allowed_levels=(ACCESS_OFF, ACCESS_READ),
    ),
    "metrics": FeaturePolicySpec(
        feature="metrics",
        option=OPT_ACCESS_METRICS,
        label_pl="Metryki hosta",
        allowed_levels=(ACCESS_OFF, ACCESS_READ),
    ),
    "ha_users": FeaturePolicySpec(
        feature="ha_users",
        option=OPT_ACCESS_HA_USERS,
        label_pl="Użytkownicy Home Assistant",
        allowed_levels=(ACCESS_READ, ACCESS_READ_ACTION_EDIT),
    ),
}

_ENTITIES_READ_METHODS = frozenset(
    {
        "check_connection",
        "get_config",
        "get_states",
        "get_state",
        "get_repairs_issues",
        "get_registries",
        "fetch_diagnostics",
        "get_automation_details",
    }
)

_WS_READ_COMMANDS_FEATURE: dict[str, str] = {
    "search/related": "entities",
    "config/auth/list": "ha_users",
    "person/list": "ha_users",
    "backup/config/info": "backups",
    "backup/agents/info": "backups",
    "config/area_registry/list": "entities",
    "config/entity_registry/list": "entities",
    "config/entity_registry/get": "entities",
    "zone/list": "entities",
    "config/label_registry/list": "entities",
    "config/category_registry/list": "entities",
    "homeassistant/expose_entity/list": "entities",
    "conversation/agent/homeassistant/debug": "entities",
    "assist_pipeline/pipeline/list": "entities",
    "assist_pipeline/pipeline_debug/list": "entities",
    "assist_pipeline/pipeline_debug/get": "entities",
    "stt/engine/list": "entities",
    "tts/engine/list": "entities",
    "conversation/agent/list": "entities",
    "wake_word/info": "entities",
    "trace/list": "entities",
    "trace/get": "entities",
    "lovelace/dashboards/list": "entities",
    "lovelace/config": "entities",
}

_WS_ACTION_COMMANDS_POLICY: dict[str, tuple[str, str]] = {
    "assist_pipeline/run": ("entities", "manage_automations"),
    "backup/config/update": ("backups", "create_backup"),
}

_WS_WRITE_COMMANDS_FEATURE: dict[str, str] = {
    "config/area_registry/create": "entities",
    "config/area_registry/update": "entities",
    "config/area_registry/delete": "entities",
    "config/label_registry/create": "entities",
    "config/label_registry/update": "entities",
    "config/label_registry/delete": "entities",
    "config/category_registry/create": "entities",
    "config/entity_registry/update": "entities",
    "homeassistant/expose_entity": "entities",
    "config/auth/create": "ha_users",
    "config/auth/update": "ha_users",
    "config/auth/delete": "ha_users",
    "config/auth_provider/homeassistant/create": "ha_users",
    "config/auth_provider/homeassistant/admin_change_password": "ha_users",
    "person/create": "ha_users",
    "person/update": "ha_users",
    "assist_pipeline/pipeline/create": "entities",
    "assist_pipeline/pipeline/update": "entities",
    "assist_pipeline/pipeline/delete": "entities",
    "assist_pipeline/pipeline/set_preferred": "entities",
    "config_entries/update": "entities",
    "config_entries/disable": "entities",
    "lovelace/config/save": "entities",
}

_WS_WRITE_COMMANDS_PANEL_ACTION: dict[str, str] = {
    # Audyt O3: każda zmiana wpisu integracji wymaga manage_integrations od panelu.
    "config_entries/update": "manage_integrations",
    "config_entries/disable": "manage_integrations",
}


def _clamp_level(target_level: str, allowed_levels: tuple[str, ...]) -> str:
    """Clamp `target_level` down to the highest permitted level in `allowed_levels` without escalating."""
    if target_level in allowed_levels:
        return target_level
    target_rank = ACCESS_LEVEL_ORDER.get(target_level)
    if target_rank is None:
        return allowed_levels[0]
    lower_or_eq = [lvl for lvl in allowed_levels if ACCESS_LEVEL_ORDER[lvl] <= target_rank]
    if lower_or_eq:
        return max(lower_or_eq, key=lambda lvl: ACCESS_LEVEL_ORDER[lvl])
    return min(allowed_levels, key=lambda lvl: ACCESS_LEVEL_ORDER[lvl])


class LocalPolicyEvaluator:
    """Enforces unified, default-closed local Add-on access levels before any HA API call."""

    def __init__(
        self,
        options: dict[str, Any] | None,
        *,
        allowed_config_flow_ids: Collection[str] | None = None,
    ) -> None:
        normalized, migrated = migrate_legacy_options(options)
        self._opts = normalized
        self._migrated_in_memory = migrated
        self._allowed_config_flow_ids = frozenset(allowed_config_flow_ids or ())
        self._global_level = self._resolve_global_level()
        self._configured: dict[str, str] = {}
        self._effective: dict[str, str] = {}
        for feature_name, spec in FEATURE_SPECS.items():
            cfg, eff = self._resolve_feature(spec)
            self._configured[feature_name] = cfg
            self._effective[feature_name] = eff
        self._allow_ha_password_change = self._opts.get(OPT_ALLOW_HA_PASSWORD_CHANGE) is True
        self._integrations_allowed_repos = parse_allowed_repos(
            self._opts.get(OPT_INTEGRATIONS_ALLOWED_REPOS)
        )

    def _resolve_global_level(self) -> str:
        raw = self._opts.get(OPT_ACCESS_LEVEL_GLOBAL, ACCESS_READ)
        if not isinstance(raw, str) or raw not in GLOBAL_ALLOWED_LEVELS:
            _LOGGER.warning(
                "Nieprawidłowa wartość opcji '%s'=%r; użyto bezpiecznego poziomu '%s'.",
                OPT_ACCESS_LEVEL_GLOBAL,
                raw,
                ACCESS_READ,
            )
            return ACCESS_READ
        return raw

    def _resolve_feature(self, spec: FeaturePolicySpec) -> tuple[str, str]:
        raw = self._opts.get(spec.option, ACCESS_GLOBAL)
        if not spec.follows_global and (raw is None or raw == ACCESS_GLOBAL):
            return ACCESS_OFF, ACCESS_OFF  # emergency access is never inherited from the global level
        if raw is None or raw == ACCESS_GLOBAL:
            return ACCESS_GLOBAL, _clamp_level(self._global_level, spec.allowed_levels)
        if not isinstance(raw, str) or raw not in ACCESS_LEVEL_ORDER:
            fallback = spec.allowed_levels[0]
            _LOGGER.warning(
                "Nieprawidłowa wartość opcji '%s'=%r; użyto bezpiecznego poziomu '%s'.",
                spec.option,
                raw,
                fallback,
            )
            return fallback, fallback
        clamped = _clamp_level(raw, spec.allowed_levels)
        if clamped != raw:
            _LOGGER.warning(
                "Poziom '%s' w opcji '%s' nie jest obsługiwany dla funkcji '%s'; "
                "ograniczono do '%s' (dozwolone: %s).",
                raw,
                spec.option,
                spec.feature,
                clamped,
                ", ".join(spec.allowed_levels),
            )
        return raw, clamped

    @property
    def global_level(self) -> str:
        return self._global_level

    @property
    def read_only_mode(self) -> bool:
        """Derived read-only indicator: True iff every feature has effective level `off` or `read`."""
        return all(
            ACCESS_LEVEL_ORDER[lvl] <= ACCESS_LEVEL_ORDER[ACCESS_READ]
            for lvl in self._effective.values()
        )

    @property
    def migrated_in_memory(self) -> bool:
        return self._migrated_in_memory

    @property
    def allow_ha_password_change(self) -> bool:
        return self._allow_ha_password_change

    @property
    def integrations_allowed_repos(self) -> tuple[str, ...]:
        return self._integrations_allowed_repos

    def configured_level(self, feature: str) -> str:
        return self._configured[feature]

    def effective_level(self, feature: str) -> str:
        return self._effective[feature]

    def has_level(self, feature: str, required: str) -> bool:
        eff = self._effective[feature]
        return ACCESS_LEVEL_ORDER[eff] >= ACCESS_LEVEL_ORDER[required]

    def require_level(self, feature: str, required: str, *, action_label: str = "ta operacja") -> None:
        spec = FEATURE_SPECS[feature]
        eff = self._effective[feature]
        if ACCESS_LEVEL_ORDER[eff] >= ACCESS_LEVEL_ORDER[required]:
            return
        eff_pl = ACCESS_LEVEL_LABELS_PL.get(eff, eff)
        req_pl = ACCESS_LEVEL_LABELS_PL.get(required, required)
        raise LocalPolicyError(
            f"Funkcja „{spec.label_pl}” ma poziom „{eff_pl}” (opcja {spec.option}); "
            f"{action_label} wymaga poziomu „{req_pl}”.",
            code=ERR_PERMISSION_DENIED_LOCAL,
            details={
                "feature": spec.feature,
                "option": spec.option,
                "effective": eff,
                "required": required,
            },
        )

    @staticmethod
    def require_panel_action(allowed_actions: list[str] | None, action: str) -> None:
        if allowed_actions is not None and action not in allowed_actions:
            raise LocalPolicyError(f"Brak uprawnienia '{action}'.", code="permission_denied")

    def get_policy_snapshot(self) -> dict[str, Any]:
        """Return policy introspection payload for the `get_access_policy` RPC."""
        return {
            "addon_version": ADDON_VERSION,
            "global": self._global_level,
            "features": {
                name: {
                    "configured": self._configured[name],
                    "effective": self._effective[name],
                    "allowed_levels": list(spec.allowed_levels),
                }
                for name, spec in FEATURE_SPECS.items()
            },
            "allow_ha_password_change": self._allow_ha_password_change,
            "integrations_allowed_repos": list(self._integrations_allowed_repos),
        }

    @staticmethod
    def _is_cover_entity_sensitive(
        entity_id: str,
        cover_device_classes: Mapping[str, str | None] | None,
    ) -> bool:
        if cover_device_classes is None or entity_id not in cover_device_classes:
            return True
        dc = cover_device_classes[entity_id]
        if not isinstance(dc, str) or not dc.strip():
            return True
        return dc.strip().lower() in SENSITIVE_COVER_DEVICE_CLASSES

    @classmethod
    def _is_sensitive_cover_call(
        cls,
        service_data: Any,
        cover_device_classes: Mapping[str, str | None] | None,
    ) -> bool:
        target_eids = extract_cover_target_entity_ids(service_data)
        if not target_eids:
            return True
        return any(cls._is_cover_entity_sensitive(eid, cover_device_classes) for eid in target_eids)

    @classmethod
    def _is_sensitive_generic_ha_call(
        cls,
        service: str,
        service_data: Any,
        cover_device_classes: Mapping[str, str | None] | None,
    ) -> bool:
        if service not in _HA_GENERIC_ENTITY_SERVICES:
            return False
        if isinstance(service_data, dict) and any(bool(service_data.get(k)) for k in _BROAD_SERVICE_TARGET_KEYS):
            return True
        eids, invalid = extract_entity_ids_from_service_data(service_data)
        if invalid or len(eids) > MAX_SECURITY_TARGET_ENTITIES:
            return True
        for eid in eids:
            ent_domain = eid.split(".", 1)[0]
            if ent_domain in SECURITY_SERVICE_DOMAINS:
                return True
            if ent_domain == "cover" and cls._is_cover_entity_sensitive(eid, cover_device_classes):
                return True
        return False

    def assert_allowed(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        allowed_actions: list[str] | None = None,
        *,
        cover_device_classes: Mapping[str, str | None] | None = None,
    ) -> None:
        p = params or {}

        # Meta policy introspection RPC (read-only, no HA Core call)
        if method == "get_access_policy":
            return

        if method in _ENTITIES_READ_METHODS:
            self.require_level("entities", ACCESS_READ, action_label="odczyt stanu i konfiguracji")
            return

        if method == "call_service":
            try:
                domain, service = validate_call_service_target(p.get("domain"), p.get("service"))
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc
            if domain == "update":
                self.require_level("updates", ACCESS_READ_ACTION, action_label="instalacja aktualizacji")
                self.require_panel_action(allowed_actions, "install_updates")
            elif domain == "automation":
                self.require_level("entities", ACCESS_READ_ACTION, action_label="wywołanie usługi automatyzacji")
                self.require_panel_action(allowed_actions, "manage_automations")
            elif (
                domain in SECURITY_SERVICE_DOMAINS
                or (domain == "cover" and self._is_sensitive_cover_call(p.get("service_data"), cover_device_classes))
                or (
                    domain == "homeassistant"
                    and self._is_sensitive_generic_ha_call(service, p.get("service_data"), cover_device_classes)
                )
            ):
                self.require_level(
                    "security_devices",
                    ACCESS_READ_ACTION,
                    action_label="sterowanie urządzeniem bezpieczeństwa",
                )
                self.require_panel_action(allowed_actions, "control_security_devices")
            else:
                self.require_level("entities", ACCESS_READ_ACTION, action_label="wywołanie usługi Home Assistant")
                self.require_panel_action(allowed_actions, "control_entities")
            return

        if method == "ignore_repair_issue":
            self.require_level("entities", ACCESS_READ_ACTION, action_label="modyfikacja zgłoszenia Repairs")
            self.require_panel_action(allowed_actions, "control_entities")
            return

        if method == "get_supervisor_endpoint":
            self.require_level("updates", ACCESS_READ, action_label="odczyt danych Supervisor")
            return

        if method == "create_encrypted_backup":
            self.require_level("backups", ACCESS_READ_ACTION, action_label="utworzenie i wysyłka kopii zapasowej")
            self.require_panel_action(allowed_actions, "create_backup")
            return

        if method == "get_error_log":
            self.require_level("logs", ACCESS_READ, action_label="podgląd logów systemowych")
            self.require_panel_action(allowed_actions, "view_logs")
            return

        if method == "list_custom_integrations":
            self.require_level("integrations", ACCESS_READ, action_label="lista własnych integracji")
            return

        if method == "accept_marketplace_warning":
            self.require_level("updates", ACCESS_READ_ACTION, action_label="akceptacja ostrzeżenia Marketplace")
            self.require_panel_action(allowed_actions, "install_updates")
            if p.get("confirm") is not True:
                raise LocalPolicyError("Akceptacja ostrzeżenia Marketplace wymaga potwierdzenia użytkownika.")
            return

        if method == "find_entity_references":
            self.require_level("integrations", ACCESS_READ, action_label="skan plików konfiguracji")
            try:
                from .config_scan import ConfigScanError, validate_scan_params

                validate_scan_params(p)
            except ConfigScanError as exc:
                raise LocalPolicyError(str(exc)) from exc
            return

        if method == "install_custom_integration":
            try:
                parsed = validate_install_params(p)
            except IntegrationInstallError as exc:
                raise LocalPolicyError(str(exc)) from exc
            self.require_level("integrations", ACCESS_READ_ACTION_EDIT, action_label="instalacja integracji z GitHuba")
            repo_slug = f"{parsed['owner']}/{parsed['repo']}"
            if not self._integrations_allowed_repos:
                raise LocalPolicyError(
                    "Instalacja integracji z GitHuba jest wyłączona — lista dozwolonych repozytoriów "
                    f"(opcja {OPT_INTEGRATIONS_ALLOWED_REPOS}) jest pusta.",
                    code=ERR_PERMISSION_DENIED_LOCAL,
                    details={
                        "feature": "integrations",
                        "option": OPT_INTEGRATIONS_ALLOWED_REPOS,
                        "effective": [],
                        "required": "non_empty_allowlist",
                    },
                )
            allowed_lower = {r.lower() for r in self._integrations_allowed_repos}
            if repo_slug.lower() not in allowed_lower:
                raise LocalPolicyError(
                    f"Repozytorium '{repo_slug}' nie znajduje się na liście dozwolonych repozytoriów "
                    f"(opcja {OPT_INTEGRATIONS_ALLOWED_REPOS}).",
                    code=ERR_PERMISSION_DENIED_LOCAL,
                    details={
                        "feature": "integrations",
                        "option": OPT_INTEGRATIONS_ALLOWED_REPOS,
                        "repo": repo_slug,
                        "allowed_repos": list(self._integrations_allowed_repos),
                    },
                )
            if allowed_actions is not None:
                if "install_integrations" in allowed_actions:
                    pass
                elif "install_updates" in allowed_actions:
                    _LOGGER.warning(
                        "Przestarzała akcja panelu 'install_updates' użyta dla 'install_custom_integration'; "
                        "zaktualizuj panel do uprawnienia 'install_integrations' (zgodność tymczasowa w %s).",
                        ADDON_VERSION,
                    )
                else:
                    raise LocalPolicyError("Brak uprawnienia 'install_integrations'.", code="permission_denied")
            return

        if method == "emergency":
            try:
                validate_emergency_params(p)
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc
            self.require_level("emergency", ACCESS_READ_ACTION, action_label="akcje awaryjne")
            self.require_panel_action(allowed_actions, "emergency")
            return

        if method == "get_host_metrics":
            self.require_level("metrics", ACCESS_READ, action_label="odczyt metryk hosta")
            return

        if method == "ws_command":
            cmd_type = str(p.get("command_type") or "")
            ws_params = p.get("params")
            if cmd_type in _WS_READ_COMMANDS_FEATURE:
                feature = _WS_READ_COMMANDS_FEATURE[cmd_type]
                self.require_level(feature, ACCESS_READ, action_label=f"odczyt ({cmd_type})")
                try:
                    validate_ws_command_params(cmd_type, ws_params)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
                return
            if cmd_type in _WS_ACTION_COMMANDS_POLICY:
                feature, panel_action = _WS_ACTION_COMMANDS_POLICY[cmd_type]
                self.require_level(feature, ACCESS_READ_ACTION, action_label=f"wykonanie ({cmd_type})")
                self.require_panel_action(allowed_actions, panel_action)
                try:
                    validate_ws_command_params(cmd_type, ws_params)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
                return
            if cmd_type in _WS_WRITE_COMMANDS_FEATURE:
                feature = _WS_WRITE_COMMANDS_FEATURE[cmd_type]
                self.require_level(feature, ACCESS_READ_ACTION_EDIT, action_label=f"edycja ({cmd_type})")
                if cmd_type == "config/auth_provider/homeassistant/admin_change_password" and not self._allow_ha_password_change:
                    raise LocalPolicyError(
                        f"Zmiana hasła użytkownika Home Assistant ({cmd_type}) wymaga włączenia opcji {OPT_ALLOW_HA_PASSWORD_CHANGE}.",
                        code=ERR_PERMISSION_DENIED_LOCAL,
                        details={
                            "feature": "ha_users",
                            "option": OPT_ALLOW_HA_PASSWORD_CHANGE,
                            "effective": False,
                            "required": True,
                        },
                    )
                panel_action = _WS_WRITE_COMMANDS_PANEL_ACTION.get(cmd_type, "control_entities")
                self.require_panel_action(allowed_actions, panel_action)
                try:
                    validate_ws_command_params(cmd_type, ws_params)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
                return
            raise LocalPolicyError(f"Komenda WebSocket '{cmd_type}' nie jest dozwolona przez agenta.")

        if method == "ha_rest":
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
                self.require_level("entities", ACCESS_READ, action_label="odczyt konfiguracji HA")
                return
            self.require_level("entities", ACCESS_READ_ACTION_EDIT, action_label="edycja konfiguracji HA")
            if category == "yaml":
                self.require_panel_action(allowed_actions, "manage_automations")
            else:
                self.require_panel_action(allowed_actions, "control_entities")
            return

        if method == "supervisor_action":
            http_method = str(p.get("method") or "GET").upper()
            subpath = str(p.get("subpath") or "").lstrip("/")
            if http_method == "GET":
                if (
                    subpath not in ("addons", "store", "supervisor/info", "core/info", "os/info", "host/info")
                    and not _SUPERVISOR_READ_RE.fullmatch(subpath)
                ):
                    raise LocalPolicyError(f"Ścieżka Supervisor '{subpath}' nie jest dozwolona przez agenta.")
                self.require_level("updates", ACCESS_READ, action_label="odczyt informacji Supervisor")
                return
            if http_method != "POST" or not _SUPERVISOR_WRITE_RE.fullmatch(subpath):
                raise LocalPolicyError(f"Akcja Supervisor '{http_method} {subpath}' nie jest dozwolona przez agenta.")
            if subpath == "store/repositories":
                repo = (p.get("json_body") or {}).get("repository") if isinstance(p.get("json_body"), dict) else None
                if not isinstance(repo, str) or not re.fullmatch(r"https://[A-Za-z0-9.\-]{1,128}(/[A-Za-z0-9._~\-]{1,100}){1,4}(\.git)?/?", repo):
                    raise LocalPolicyError("Adres repozytorium dodatków musi być linkiem https://host/właściciel/repozytorium.")
                self.require_level("updates", ACCESS_READ_ACTION, action_label="dodanie repozytorium dodatków")
                self.require_panel_action(allowed_actions, "install_updates")
                return
            is_update_or_install = subpath.endswith("/update") or subpath.endswith("/install")
            is_uninstall = subpath.endswith("/uninstall")
            if is_update_or_install:
                self.require_level("updates", ACCESS_READ_ACTION, action_label="instalacja lub aktualizacja dodatku")
                self.require_panel_action(allowed_actions, "install_updates")
            elif is_uninstall:
                self.require_level("entities", ACCESS_READ_ACTION_EDIT, action_label="odinstalowanie dodatku")
                self.require_panel_action(allowed_actions, "control_entities")
            else:
                self.require_level("entities", ACCESS_READ_ACTION, action_label="sterowanie dodatkiem Supervisor")
                self.require_panel_action(allowed_actions, "control_entities")
            return

        if method == "fetch_ha_image":
            self.require_level("ha_users", ACCESS_READ, action_label="odczyt zdjęcia użytkownika HA")
            try:
                validate_ha_image_path(p.get("path"))
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc
            return

        if method == "upload_ha_image":
            self.require_level("ha_users", ACCESS_READ_ACTION_EDIT, action_label="przesłanie zdjęcia użytkownika HA")
            self.require_panel_action(allowed_actions, "control_entities")
            try:
                validate_upload_image_params(
                    filename=p.get("filename"),
                    content_type=p.get("content_type"),
                    content_b64=p.get("content_b64"),
                )
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc
            return

        if method == "ai_models_status":
            self.require_level("ai_models", ACCESS_READ, action_label="odczyt statusu modeli AI")
            if p:
                raise LocalPolicyError("Komenda 'ai_models_status' nie przyjmuje parametrów.")
            return

        if method in ("ai_models_apply", "ai_models_remove", "ai_models_adopt"):
            action_lbl_map = {
                "ai_models_apply": "podpięcie modelu AI",
                "ai_models_remove": "odpięcie modelu AI",
                "ai_models_adopt": "przejęcie integracji modelu AI",
            }
            self.require_level("ai_models", ACCESS_READ_ACTION_EDIT, action_label=action_lbl_map[method])
            self.require_panel_action(allowed_actions, "control_entities")
            if method == "ai_models_apply":
                try:
                    validate_apply_params(p)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
            elif method == "ai_models_adopt":
                try:
                    validate_adopt_params(p)
                except ValueError as exc:
                    raise LocalPolicyError(str(exc)) from exc
            elif p:
                raise LocalPolicyError("Komenda 'ai_models_remove' nie przyjmuje parametrów.")
            return

        if method == "ai_voice_status":
            self.require_level("ai_models", ACCESS_READ, action_label="odczyt statusu modeli AI")
            if p:
                raise LocalPolicyError("Komenda 'ai_voice_status' nie przyjmuje parametrów.")
            return

        if method in ("ai_voice_apply", "ai_voice_remove"):
            self.require_level("ai_models", ACCESS_READ_ACTION_EDIT, action_label="zmiana modelu głosu")
            self.require_panel_action(allowed_actions, "control_entities")
            try:
                validate_voice_params(p)
            except ValueError as exc:
                raise LocalPolicyError(str(exc)) from exc
            return

        if method == "read_custom_sentences":
            self.require_level("custom_sentences", ACCESS_READ, action_label="odczyt własnych zdań")
            if set(p.keys()) - {"file"}:
                raise LocalPolicyError(
                    "Komenda 'read_custom_sentences' przyjmuje tylko parametr 'file' (ha_panel.yaml, panel_<grupa>.yaml lub asystent_<grupa>.yaml)."
                )
            try:
                validate_managed_file_name(p.get("file"))
            except CustomSentencesValidationError as exc:
                raise LocalPolicyError(exc.message) from exc
            return

        if method == "list_custom_sentences":
            # Unknown payload fields are intentionally ignored per contract; language is fixed to `pl`.
            self.require_level("custom_sentences", ACCESS_READ, action_label="odczyt listy własnych zdań")
            return

        if method == "write_custom_sentences":
            allowed_keys = {"content", "allow_sensitive", "expected_sha256", "remove_file", "file"}
            try:
                validate_managed_file_name(p.get("file"))
            except CustomSentencesValidationError as exc:
                raise LocalPolicyError(exc.message) from exc
            extra_keys = set(p.keys()) - allowed_keys
            if extra_keys:
                raise LocalPolicyError(
                    "Komenda 'write_custom_sentences' nie przyjmuje parametru ścieżki ani nieznanych kluczy: "
                    + ", ".join(sorted(extra_keys))
                )
            self.require_level("custom_sentences", ACCESS_READ_ACTION_EDIT, action_label="zapis własnych zdań")
            self.require_panel_action(allowed_actions, "manage_automations")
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
            return

        if method == "read_intent_scripts":
            self.require_level("custom_sentences", ACCESS_READ, action_label="odczyt intencji panelu")
            if p:
                raise LocalPolicyError("Komenda 'read_intent_scripts' nie przyjmuje parametrów.")
            return

        if method in ("write_intent_scripts", "enable_packages", "disable_packages"):
            allowed_keys = {"content", "expected_sha256", "remove_file"} if method == "write_intent_scripts" else {"expected_sha256"}
            extra_keys = set(p.keys()) - allowed_keys
            if extra_keys:
                raise LocalPolicyError(f"Komenda '{method}' nie przyjmuje kluczy: " + ", ".join(sorted(extra_keys)))
            self.require_level("custom_sentences", ACCESS_READ_ACTION_EDIT, action_label="zmiana intencji panelu")
            self.require_panel_action(allowed_actions, "manage_automations")
            exp = p.get("expected_sha256")
            if method != "write_intent_scripts" and not isinstance(exp, str):
                raise LocalPolicyError("Parametr 'expected_sha256' musi być tekstem.", code="invalid_params")
            if method == "write_intent_scripts":
                if exp is not None and not isinstance(exp, str):
                    raise LocalPolicyError("Parametr 'expected_sha256' musi być tekstem lub null.")
                if type(p.get("remove_file", False)) is not bool or not isinstance(p.get("content"), str):
                    raise LocalPolicyError("Parametry 'content' (tekst) i 'remove_file' (bool) są wymagane.")
                if not p.get("remove_file"):
                    from .intent_scripts import validate_intent_scripts_yaml

                    try:
                        validate_intent_scripts_yaml(p["content"])
                    except CustomSentencesValidationError as exc:
                        raise LocalPolicyError(exc.message, code=exc.code) from exc
            return

        if method in ("remove_custom_sentences", "restore_custom_sentences"):
            allowed_keys = {"file_path", "expected_sha256"}
            if method == "remove_custom_sentences":
                allowed_keys.add("remove")
            extra_keys = set(p.keys()) - allowed_keys
            if extra_keys:
                raise LocalPolicyError(
                    f"Komenda '{method}' nie przyjmuje nieznanych kluczy: " + ", ".join(sorted(extra_keys))
                )
            self.require_level("custom_sentences", ACCESS_READ_ACTION_EDIT, action_label="zmiana własnych zdań")
            self.require_panel_action(allowed_actions, "manage_automations")
            try:
                validate_user_sentences_path(p.get("file_path"))
                if method == "remove_custom_sentences":
                    validate_remove_items(p.get("remove"))
            except CustomSentencesError as exc:
                raise LocalPolicyError(exc.message, code=exc.code) from exc
            if not isinstance(p.get("expected_sha256"), str):
                raise LocalPolicyError("Parametr 'expected_sha256' musi być tekstem.", code="invalid_params")
            return

        if method == "list_custom_templates":
            self.require_level("custom_sentences", ACCESS_READ, action_label="odczyt szablonów custom_templates")
            if p:
                raise LocalPolicyError("Komenda 'list_custom_templates' nie przyjmuje żadnych parametrów.")
            return

        if method == "write_custom_template":
            allowed_keys = {"name", "content", "expected_sha256", "remove_file", "force"}
            extra_keys = set(p.keys()) - allowed_keys
            if extra_keys:
                raise LocalPolicyError(
                    "Komenda 'write_custom_template' nie przyjmuje nieznanych kluczy: "
                    + ", ".join(sorted(extra_keys))
                )
            self.require_level(
                "custom_sentences", ACCESS_READ_ACTION_EDIT, action_label="zapis szablonów custom_templates"
            )
            self.require_panel_action(allowed_actions, "manage_automations")
            try:
                validate_custom_template_name(p.get("name"))
            except CustomTemplatesValidationError as exc:
                raise LocalPolicyError(exc.message, code=exc.code) from exc
            raw_content = p.get("content")
            raw_remove = p.get("remove_file", False)
            raw_force = p.get("force", False)
            raw_exp_sha = p.get("expected_sha256")
            if type(raw_remove) is not bool:
                raise LocalPolicyError("Parametr 'remove_file' musi być wartością logiczną (bool).")
            if type(raw_force) is not bool:
                raise LocalPolicyError("Parametr 'force' musi być wartością logiczną (bool).")
            if raw_exp_sha is not None and not isinstance(raw_exp_sha, str):
                raise LocalPolicyError("Parametr 'expected_sha256' musi być tekstem lub null.")
            if raw_remove:
                if raw_content is not None and raw_content != "":
                    raise LocalPolicyError("Usunięcie pliku (remove_file=true) wymaga pustego parametru content.")
            else:
                if not isinstance(raw_content, str):
                    raise LocalPolicyError("Parametr 'content' dla write_custom_template musi być tekstem.")
                try:
                    validate_custom_template_content(raw_content)
                except CustomTemplatesValidationError as exc:
                    raise LocalPolicyError(exc.message, code=exc.code) from exc
            return

        # Default closed: any unassigned or unknown RPC action is denied
        raise LocalPolicyError(
            f"Akcja RPC '{method}' nie ma przypisanej lokalnej polityki dostępu i została domyślnie zablokowana.",
            code=ERR_PERMISSION_DENIED_LOCAL,
            details={
                "feature": None,
                "option": None,
                "effective": None,
                "required": None,
            },
        )


_SUPERVISOR_READ_RE = re.compile(r"(store/)?addons/[a-zA-Z0-9._\-]{1,128}/info")
_SUPERVISOR_WRITE_RE = re.compile(
    r"addons/[a-zA-Z0-9._\-]{1,128}/(start|stop|restart|update|install|uninstall)"
    r"|store/addons/[a-zA-Z0-9._\-]{1,128}/install"
    r"|store/repositories"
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
