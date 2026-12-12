"""Strict, fixed-path reader/writer for `custom_sentences/pl/ha_panel.yaml` and read-only lister for `custom_sentences/pl/**/*.yaml`.

Security invariants:
- NO path parameter is ever accepted from callers: write operations touch ONLY the fixed file
  `<ha_config_dir>/custom_sentences/pl/ha_panel.yaml`, and read-only listing scans ONLY
  `<ha_config_dir>/custom_sentences/pl/**/*.yaml`.
- Never reads, lists, or touches `secrets.yaml` or anything outside `custom_sentences/pl/`.
- Refuses symlinks (and directory escapes) in EVERY path component, including the backup file.
- Enforces strict UTF-8 byte size limits (64 KiB on `ha_panel.yaml` read/write; 50 files / 256 KiB
  per file / 1 MiB total on `list_custom_sentences`).
- Safe YAML parsing (`SafeLoader` with duplicate-key rejection) + strict schema validation for writes:
  only allowed keys, verified HA built-in intent names (never unknown intents needing
  `intent_script`), no Jinja templates, and explicit `allow_sensitive=True` required for
  lock/alarm/door/gate/garage/cover-opening sentences.
- Creates a backup (`ha_panel.yaml.bak`) before overwriting/removing an existing file, and writes
  atomically via temporary file + `fsync` + `os.replace`.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .const import ADDON_VERSION, CUSTOM_SENTENCES_REL_PARTS, DEFAULT_HA_CONFIG_DIR

MAX_CUSTOM_SENTENCES_BYTES = 64 * 1024  # 64 KiB
LIST_MAX_FILES = 50
LIST_MAX_FILE_BYTES = 256 * 1024  # 256 KiB
LIST_MAX_TOTAL_BYTES = 1024 * 1024  # 1 MiB
CUSTOM_SENTENCES_BASE_DIR = "/".join(CUSTOM_SENTENCES_REL_PARTS[:-1])
MANAGED_CUSTOM_SENTENCES_PATH = "/".join(CUSTOM_SENTENCES_REL_PARTS)
MAX_INTENTS = 50
MAX_DATA_BLOCKS_PER_INTENT = 50
MAX_SENTENCES_PER_BLOCK = 50
MAX_SENTENCE_LEN = 160
MAX_SLOTS_PER_BLOCK = 10
MAX_LISTS = 20
MAX_LIST_VALUES = 50

# Verified Home Assistant built-in intents handled natively by HA Core without `intent_script`.
# Excludes lock/alarm/deprecated cover-open dedicated intents and rejects unknown custom intents.
SAFE_CUSTOM_SENTENCE_INTENTS: frozenset[str] = frozenset(
    {
        "HassTurnOn",
        "HassTurnOff",
        "HassLightSet",
        "HassSetPosition",
        "HassClimateSetTemperature",
        "HassClimateGetTemperature",
        "HassGetState",
        "HassMediaPause",
        "HassMediaUnpause",
        "HassMediaNext",
        "HassMediaPrevious",
        "HassSetVolume",
        "HassVacuumStart",
        "HassVacuumReturnToBase",
        "HassListAddItem",
        "HassStartTimer",
        "HassCancelTimer",
        "HassNevermind",
    }
)

ALLOWED_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"language", "intents", "lists"})
ALLOWED_DATA_ITEM_KEYS: frozenset[str] = frozenset({"sentences", "slots", "requires_context", "lists"})
ALLOWED_CONTEXT_KEYS: frozenset[str] = frozenset({"domain", "area", "floor", "device_class"})
ALLOWED_LIST_KEYS: frozenset[str] = frozenset({"values", "range"})

SENSITIVE_DOMAINS: frozenset[str] = frozenset({"lock", "alarm_control_panel"})
COVER_OPENING_INTENTS: frozenset[str] = frozenset({"HassTurnOn", "HassSetPosition"})
COVER_OPENING_DOMAINS: frozenset[str] = frozenset({"cover", "valve"})
SENSITIVE_DEVICE_CLASSES: frozenset[str] = frozenset(
    {"door", "garage", "garage_door", "gate", "lock", "opening", "safety", "tamper"}
)
COVER_DEVICE_CLASSES: frozenset[str] = frozenset(
    {"blind", "curtain", "damper", "door", "garage", "garage_door", "gate", "shade", "shutter", "window", "opening"}
)

_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
# Pliki zarządzane przez panel: ha_panel.yaml i pliki grup szablonu Assistant Lab (panel_<grupa>.yaml; dawniej asystent_<grupa>.yaml).
MANAGED_FILE_RE = re.compile(r"^(?:ha_panel|(?:asystent|panel)_[a-z][a-z0-9_]{0,30})\.yaml$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TEMPLATE_MARKERS = ("{{", "}}", "{%", "%}", "{#", "#}")

_SENSITIVE_KEYWORDS_RE = re.compile(
    r"(?:^|[\s._/()\[\]|-])("
    r"lock|locks|unlock|zamek|zamka|zamki|zamkiem|rygiel|elektrozaczep|"
    r"alarm|alarmu|alarmy|syrena|siren|"
    r"gate|gates|brama|bramy|bramę|brame|bramka|bramkę|bramke|furtka|furtkę|furtke|"
    r"garage|garaż|garaz|garażu|garazu|garażowa|garazowa|"
    r"door|doors|drzwi|wejście|wejscie|wejściowe|wejsciowe|domofon|wideodomofon"
    r")(?:$|[\s._/()\[\]|-])",
    re.IGNORECASE,
)

_COVER_KEYWORDS_RE = re.compile(
    r"(?:^|[\s._/()\[\]|-])("
    r"cover|covers|shutter|shutters|blind|blinds|curtain|curtains|window|windows|"
    r"roleta|rolety|roletę|rolete|rolet|żaluzja|żaluzje|żaluzję|zaluzja|zaluzje|zaluzje|"
    r"markiza|markizy|markizę|okno|okna|okien|zasłona|zasłony|zaslona|zaslony"
    r")(?:$|[\s._/()\[\]|-])",
    re.IGNORECASE,
)


class CustomSentencesError(Exception):
    """Base error for fixed-path `custom_sentences/pl/ha_panel.yaml` operations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CustomSentencesValidationError(CustomSentencesError):
    """Raised when YAML syntax, schema, size, or sensitive policy validation fails."""

    def __init__(self, message: str, *, code: str = "invalid_custom_sentences") -> None:
        super().__init__(code, message)


class CustomSentencesSecurityError(CustomSentencesError):
    """Raised when a symlink or path escape is detected on the fixed path."""

    def __init__(self, message: str) -> None:
        super().__init__("custom_sentences_security_error", message)


class CustomSentencesConflictError(CustomSentencesError):
    """Raised when `expected_sha256` does not match the current on-disk file."""

    def __init__(self, message: str) -> None:
        super().__init__("custom_sentences_conflict", message)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: yaml.SafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, (str, int, float, bool)) or key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate or non-scalar YAML key: {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _contains_template_markers(value: str) -> bool:
    return any(marker in value for marker in _TEMPLATE_MARKERS)


def _is_simple_scalar(value: Any) -> bool:
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        return len(value) <= 120 and not _has_control_chars(value) and not _contains_template_markers(value)
    return False


def _is_simple_scalar_or_list(value: Any) -> bool:
    if _is_simple_scalar(value):
        return True
    if isinstance(value, list) and 1 <= len(value) <= 20:
        return all(_is_simple_scalar(item) for item in value)
    return False


def _validate_lists_dict(raw_lists: Any, *, label: str) -> dict[str, Any]:
    if not isinstance(raw_lists, dict):
        raise CustomSentencesValidationError(f"Sekcja '{label}' musi być słownikiem.")
    if len(raw_lists) > MAX_LISTS:
        raise CustomSentencesValidationError(f"Sekcja '{label}' przekracza limit {MAX_LISTS} list.")
    clean_lists: dict[str, Any] = {}
    for list_name, list_def in raw_lists.items():
        if not isinstance(list_name, str) or not _IDENTIFIER_RE.fullmatch(list_name):
            raise CustomSentencesValidationError(f"Nieprawidłowa nazwa listy '{list_name}' w '{label}'.")
        if not isinstance(list_def, dict) or not list_def:
            raise CustomSentencesValidationError(f"Definicja listy '{list_name}' musi być niepustym słownikiem.")
        extra_keys = set(list_def.keys()) - ALLOWED_LIST_KEYS
        if extra_keys:
            raise CustomSentencesValidationError(
                f"Lista '{list_name}' zawiera niedozwolone klucze: {', '.join(sorted(extra_keys))}."
            )
        if ("values" in list_def) == ("range" in list_def):
            raise CustomSentencesValidationError(
                f"Lista '{list_name}' musi definiować dokładnie jeden z kluczy: 'values' albo 'range'."
            )
        if "values" in list_def:
            vals = list_def["values"]
            if not isinstance(vals, list) or not vals or len(vals) > MAX_LIST_VALUES:
                raise CustomSentencesValidationError(
                    f"Lista '{list_name}.values' musi zawierać od 1 do {MAX_LIST_VALUES} elementów."
                )
            clean_vals: list[Any] = []
            for item in vals:
                if isinstance(item, str):
                    s = item.strip()
                    if not s or len(s) > 120 or _has_control_chars(s) or _contains_template_markers(s):
                        raise CustomSentencesValidationError(f"Nieprawidłowa wartość tekstowa w liście '{list_name}'.")
                    clean_vals.append(s)
                elif isinstance(item, dict):
                    if set(item.keys()) != {"in", "out"}:
                        raise CustomSentencesValidationError(
                            f"Element słownikowy w '{list_name}.values' może zawierać wyłącznie klucze 'in' oraz 'out'."
                        )
                    in_val = item["in"]
                    out_val = item["out"]
                    if not isinstance(in_val, str) or not in_val.strip() or len(in_val) > 120:
                        raise CustomSentencesValidationError(f"Nieprawidłowa wartość 'in' w liście '{list_name}'.")
                    if _has_control_chars(in_val) or _contains_template_markers(in_val):
                        raise CustomSentencesValidationError(f"Niedozwolone znaki w '{list_name}.values[].in'.")
                    if not _is_simple_scalar(out_val):
                        raise CustomSentencesValidationError(f"Nieprawidłowa wartość 'out' w liście '{list_name}'.")
                    clean_vals.append({"in": in_val.strip(), "out": out_val})
                else:
                    raise CustomSentencesValidationError(f"Nieobsługiwany typ elementu w '{list_name}.values'.")
            clean_lists[list_name] = {"values": clean_vals}
        else:
            rng = list_def["range"]
            if not isinstance(rng, dict):
                raise CustomSentencesValidationError(f"Sekcja '{list_name}.range' musi być słownikiem.")
            allowed_rng_keys = {"from", "to", "step"}
            if not {"from", "to"}.issubset(rng.keys()) or (set(rng.keys()) - allowed_rng_keys):
                raise CustomSentencesValidationError(
                    f"Sekcja '{list_name}.range' wymaga kluczy 'from' i 'to' (opcjonalnie 'step')."
                )
            for rk in ("from", "to", "step"):
                if rk in rng and (isinstance(rng[rk], bool) or not isinstance(rng[rk], (int, float))):
                    raise CustomSentencesValidationError(f"Parametr '{list_name}.range.{rk}' musi być liczbą.")
            clean_lists[list_name] = {"range": dict(rng)}
    return clean_lists


def _iter_strings(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        out: list[str] = []
        for item in val:
            out.extend(_iter_strings(item))
        return out
    if isinstance(val, dict):
        out = []
        for k, v in val.items():
            if isinstance(k, str):
                out.append(k)
            out.extend(_iter_strings(v))
        return out
    return []


def detect_sensitive_custom_sentences(parsed: dict[str, Any]) -> tuple[bool, str | None]:
    """Detect whether validated custom_sentences YAML touches lock/alarm/door/gate/garage/cover-opening."""
    reasons: list[str] = []

    intents = parsed.get("intents") if isinstance(parsed.get("intents"), dict) else {}
    for intent_name, intent_body in intents.items():
        if not isinstance(intent_body, dict):
            continue
        for block in intent_body.get("data") or []:
            if not isinstance(block, dict):
                continue
            slots = block.get("slots") if isinstance(block.get("slots"), dict) else {}
            req_ctx = block.get("requires_context") if isinstance(block.get("requires_context"), dict) else {}

            domains: set[str] = set()
            for src in (slots.get("domain"), req_ctx.get("domain")):
                for s in _iter_strings(src):
                    domains.add(s.strip().lower())

            dclasses: set[str] = set()
            for src in (slots.get("device_class"), req_ctx.get("device_class")):
                for s in _iter_strings(src):
                    dclasses.add(s.strip().lower())

            if domains & SENSITIVE_DOMAINS:
                reasons.append("zamek / alarm")
            if dclasses & SENSITIVE_DEVICE_CLASSES:
                reasons.append("drzwi / brama / garaż")
            if intent_name in COVER_OPENING_INTENTS:
                if domains & COVER_OPENING_DOMAINS or dclasses & COVER_DEVICE_CLASSES:
                    reasons.append("otwieranie osłon / rolet / zaworów")

            texts = [
                *_iter_strings(block.get("sentences")),
                *_iter_strings(slots),
                *_iter_strings(block.get("lists")),
            ]
            for txt in texts:
                if _SENSITIVE_KEYWORDS_RE.search(txt):
                    reasons.append("dostęp / bezpieczeństwo")
                    break
            if intent_name in COVER_OPENING_INTENTS:
                for txt in texts:
                    if _COVER_KEYWORDS_RE.search(txt):
                        reasons.append("otwieranie osłon / rolet")
                        break

    for txt in _iter_strings(parsed.get("lists")):
        if _SENSITIVE_KEYWORDS_RE.search(txt):
            reasons.append("dostęp / bezpieczeństwo")
            break

    if not reasons:
        return False, None
    uniq = list(dict.fromkeys(reasons))
    return (
        True,
        "Zdania custom_sentences dotyczą obszaru wrażliwego "
        f"({', '.join(uniq)} — zamek, alarm, brama, garaż, drzwi lub otwieranie osłon) "
        "i wymagają jawnego potwierdzenia bezpieczeństwa (allow_sensitive=true).",
    )


_PANEL_INTENT_RE = re.compile(r"^HAPanel[A-Z][A-Za-z0-9]{1,40}$")


def validate_custom_sentences_yaml(
    content: Any,
    *,
    allow_sensitive: bool = False,
    panel_intents: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Safely parse and strictly validate a managed custom_sentences file.

    `panel_intents`: intencje z zarządzanego pakietu `intent_script` (0.3.23); `None` (kontrola polityki
    bez dostępu do plików) przyjmuje każdą nazwę `HAPanel<Nazwa>`, zapis podaje faktyczny zbiór."""
    if not isinstance(content, str):
        raise CustomSentencesValidationError("Zawartość pliku custom_sentences musi być tekstem YAML.")
    if "\x00" in content:
        raise CustomSentencesValidationError("Plik custom_sentences zawiera niedozwolony znak NUL.")
    raw_bytes = content.encode("utf-8")
    if not raw_bytes.strip():
        raise CustomSentencesValidationError("Plik custom_sentences nie może być pusty.")
    if len(raw_bytes) > MAX_CUSTOM_SENTENCES_BYTES:
        raise CustomSentencesValidationError(
            f"Plik custom_sentences przekracza maksymalny rozmiar {MAX_CUSTOM_SENTENCES_BYTES} bajtów."
        )
    if _contains_template_markers(content):
        raise CustomSentencesValidationError(
            "Plik custom_sentences zawiera niedozwoloną składnię szablonów Jinja."
        )

    try:
        parsed = yaml.load(content, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise CustomSentencesValidationError(f"Nieprawidłowa składnia YAML: {exc}") from exc

    if not isinstance(parsed, dict):
        raise CustomSentencesValidationError("Plik custom_sentences musi mieć strukturę słownika YAML.")

    extra_top = set(parsed.keys()) - ALLOWED_TOP_LEVEL_KEYS
    if extra_top:
        raise CustomSentencesValidationError(
            f"Plik custom_sentences zawiera niedozwolone klucze główne: {', '.join(sorted(extra_top))}."
        )

    lang = parsed.get("language")
    if not isinstance(lang, str) or lang.strip().lower() != "pl":
        raise CustomSentencesValidationError(
            "Plik custom_sentences/pl/ha_panel.yaml wymaga pola language: 'pl'."
        )

    intents_raw = parsed.get("intents")
    if not isinstance(intents_raw, dict):
        raise CustomSentencesValidationError("Sekcja 'intents' musi być słownikiem.")
    if len(intents_raw) > MAX_INTENTS:
        raise CustomSentencesValidationError(f"Sekcja 'intents' przekracza limit {MAX_INTENTS} intencji.")

    clean_intents: dict[str, Any] = {}
    for intent_name, intent_body in intents_raw.items():
        panel_ok = isinstance(intent_name, str) and _PANEL_INTENT_RE.match(intent_name) and (
            panel_intents is None or intent_name in panel_intents
        )
        if not isinstance(intent_name, str) or (intent_name not in SAFE_CUSTOM_SENTENCE_INTENTS and not panel_ok):
            raise CustomSentencesValidationError(
                f"Intencja '{intent_name}' nie znajduje się na białej liście wbudowanych bezpiecznych intencji HA "
                "(nowe intencje wymagają konfiguracji intent_script w configuration.yaml)."
            )
        if not isinstance(intent_body, dict) or set(intent_body.keys()) != {"data"}:
            raise CustomSentencesValidationError(
                f"Intencja '{intent_name}' musi być słownikiem zawierającym wyłącznie klucz 'data'."
            )
        data_list = intent_body.get("data")
        if not isinstance(data_list, list) or not data_list or len(data_list) > MAX_DATA_BLOCKS_PER_INTENT:
            raise CustomSentencesValidationError(
                f"Sekcja '{intent_name}.data' musi być niepustą listą (maks. {MAX_DATA_BLOCKS_PER_INTENT} bloków)."
            )

        clean_blocks: list[dict[str, Any]] = []
        for idx, block in enumerate(data_list):
            if not isinstance(block, dict):
                raise CustomSentencesValidationError(
                    f"Element #{idx + 1} w '{intent_name}.data' musi być słownikiem."
                )
            extra_block = set(block.keys()) - ALLOWED_DATA_ITEM_KEYS
            if extra_block:
                raise CustomSentencesValidationError(
                    f"Blok #{idx + 1} w '{intent_name}.data' zawiera niedozwolone klucze: {', '.join(sorted(extra_block))}."
                )
            raw_sents = block.get("sentences")
            if not isinstance(raw_sents, list) or not raw_sents or len(raw_sents) > MAX_SENTENCES_PER_BLOCK:
                raise CustomSentencesValidationError(
                    f"Blok #{idx + 1} w '{intent_name}.data' wymaga niepustej listy 'sentences' (maks. {MAX_SENTENCES_PER_BLOCK})."
                )
            clean_sents: list[str] = []
            for s in raw_sents:
                if not isinstance(s, str):
                    raise CustomSentencesValidationError(
                        f"Wszystkie elementy 'sentences' w '{intent_name}' muszą być tekstem."
                    )
                cs = s.strip()
                if len(cs) < 2 or len(cs) > MAX_SENTENCE_LEN or _has_control_chars(cs) or _contains_template_markers(cs):
                    raise CustomSentencesValidationError(
                        f"Nieprawidłowe zdanie w '{intent_name}.data' (długość 2–{MAX_SENTENCE_LEN}, bez znaków sterujących)."
                    )
                clean_sents.append(cs)

            clean_block: dict[str, Any] = {"sentences": clean_sents}

            if "slots" in block:
                raw_slots = block["slots"]
                if not isinstance(raw_slots, dict) or len(raw_slots) > MAX_SLOTS_PER_BLOCK:
                    raise CustomSentencesValidationError(
                        f"Pole 'slots' w '{intent_name}' musi być słownikiem (maks. {MAX_SLOTS_PER_BLOCK} wpisów)."
                    )
                clean_slots: dict[str, Any] = {}
                for sk, sv in raw_slots.items():
                    if not isinstance(sk, str) or not _IDENTIFIER_RE.fullmatch(sk):
                        raise CustomSentencesValidationError(f"Nieprawidłowy klucz slotu '{sk}' w '{intent_name}'.")
                    if not _is_simple_scalar_or_list(sv):
                        raise CustomSentencesValidationError(
                            f"Nieprawidłowa wartość slotu '{sk}' w '{intent_name}'."
                        )
                    clean_slots[sk] = sv
                if clean_slots:
                    clean_block["slots"] = clean_slots

            if "requires_context" in block:
                raw_ctx = block["requires_context"]
                if not isinstance(raw_ctx, dict) or not raw_ctx or len(raw_ctx) > len(ALLOWED_CONTEXT_KEYS):
                    raise CustomSentencesValidationError(
                        f"Pole 'requires_context' w '{intent_name}' musi być niepustym słownikiem."
                    )
                extra_ctx = set(raw_ctx.keys()) - ALLOWED_CONTEXT_KEYS
                if extra_ctx:
                    raise CustomSentencesValidationError(
                        f"Pole 'requires_context' zawiera niedozwolone klucze: {', '.join(sorted(extra_ctx))}."
                    )
                clean_ctx: dict[str, Any] = {}
                for ck, cv in raw_ctx.items():
                    if isinstance(cv, dict):
                        if set(cv.keys()) != {"slot"} or type(cv["slot"]) is not bool:
                            raise CustomSentencesValidationError(
                                f"Nieprawidłowa wartość kontekstu '{ck}' w '{intent_name}'."
                            )
                        clean_ctx[ck] = {"slot": cv["slot"]}
                    elif _is_simple_scalar_or_list(cv):
                        clean_ctx[ck] = cv
                    else:
                        raise CustomSentencesValidationError(
                            f"Nieprawidłowa wartość kontekstu '{ck}' w '{intent_name}'."
                        )
                clean_block["requires_context"] = clean_ctx

            if "lists" in block:
                clean_block["lists"] = _validate_lists_dict(block["lists"], label=f"{intent_name}.data.lists")

            clean_blocks.append(clean_block)

        clean_intents[intent_name] = {"data": clean_blocks}

    validated: dict[str, Any] = {
        "language": "pl",
        "intents": clean_intents,
    }
    if "lists" in parsed:
        validated["lists"] = _validate_lists_dict(parsed["lists"], label="lists")

    is_sensitive, sensitive_reason = detect_sensitive_custom_sentences(validated)
    if is_sensitive and not allow_sensitive:
        raise CustomSentencesValidationError(
            sensitive_reason
            or "Zdania dotyczą obszaru wrażliwego i wymagają jawnego potwierdzenia (allow_sensitive=true).",
            code="sensitive_confirmation_required",
        )

    return validated


def _check_not_symlink(
    path: Path,
    label: str,
    *,
    error_cls: type[Exception] = CustomSentencesSecurityError,
) -> None:
    if os.path.islink(path):
        raise error_cls(
            f"Odmowa operacji: element ścieżki '{label}' jest dowiązaniem symbolicznym (symlink)."
        )


def validate_managed_file_name(file_name: Any) -> str:
    """Nazwa pliku zarządzanego (`None` = `ha_panel.yaml`); tylko `ha_panel.yaml`, `panel_<grupa>.yaml` i `asystent_<grupa>.yaml`."""
    if file_name is None:
        return CUSTOM_SENTENCES_REL_PARTS[2]
    if not isinstance(file_name, str) or not MANAGED_FILE_RE.fullmatch(file_name):
        raise CustomSentencesValidationError(
            "Dozwolone pliki: ha_panel.yaml, panel_<grupa>.yaml lub asystent_<grupa>.yaml (małe litery, cyfry, podkreślenia)."
        )
    return file_name


def _resolve_fixed_paths(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    create_dirs: bool = False,
    file_name: str | None = None,
) -> tuple[Path, Path, Path]:
    """Validate every component along the fixed path `<config_root>/custom_sentences/pl/ha_panel.yaml`.

    Returns `(parent_dir, target_file, backup_file)`. Never accepts a caller path argument.
    """
    root = Path(config_root)
    if not root.exists():
        raise CustomSentencesSecurityError(
            f"Katalog konfiguracji Home Assistant ({root}) nie jest dostępny w kontenerze dodatku."
        )
    _check_not_symlink(root, str(root))
    if not root.is_dir():
        raise CustomSentencesSecurityError("Ścieżka katalogu konfiguracji Home Assistant nie jest katalogiem.")

    real_root = os.path.realpath(root)

    cur = root
    for part in CUSTOM_SENTENCES_REL_PARTS[:-1]:
        cur = cur / part
        if os.path.lexists(cur):
            _check_not_symlink(cur, part)
            if not cur.is_dir():
                raise CustomSentencesSecurityError(
                    f"Element ścieżki '{part}' istnieje, ale nie jest katalogiem."
                )
        elif create_dirs:
            os.mkdir(cur, mode=0o755)
            _check_not_symlink(cur, part)

    name = validate_managed_file_name(file_name)
    parent_dir = root / CUSTOM_SENTENCES_REL_PARTS[0] / CUSTOM_SENTENCES_REL_PARTS[1]
    target_file = parent_dir / name
    backup_file = parent_dir / f"{name}.bak"

    # Verify target and backup are not symlinks (and not directories)
    if os.path.lexists(target_file):
        _check_not_symlink(target_file, name)
        if target_file.is_dir():
            raise CustomSentencesSecurityError("Docelowa ścieżka ha_panel.yaml jest katalogiem.")
    if os.path.lexists(backup_file):
        _check_not_symlink(backup_file, backup_file.name)
        if backup_file.is_dir():
            raise CustomSentencesSecurityError("Ścieżka kopii zapasowej ha_panel.yaml.bak jest katalogiem.")

    expected_real_parent = os.path.join(real_root, *CUSTOM_SENTENCES_REL_PARTS[:-1])
    if parent_dir.exists() and os.path.realpath(parent_dir) != expected_real_parent:
        raise CustomSentencesSecurityError(
            "Wykryto przekierowanie ścieżki custom_sentences/pl poza katalog konfiguracji HA."
        )
    if target_file.exists():
        expected_real_target = os.path.join(expected_real_parent, name)
        if os.path.realpath(target_file) != expected_real_target:
            raise CustomSentencesSecurityError(
                "Wykryto przekierowanie pliku ha_panel.yaml poza dozwoloną ścieżkę."
            )

    return parent_dir, target_file, backup_file


def _read_regular_file_bytes(path: Path) -> bytes:
    """Read file bytes safely without following symlinks and enforcing size limit."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CustomSentencesSecurityError(f"Nie można bezpiecznie otworzyć pliku ha_panel.yaml: {exc}") from exc
    try:
        st = os.fstat(fd)
        if st.st_size > MAX_CUSTOM_SENTENCES_BYTES:
            raise CustomSentencesValidationError(
                f"Istniejący plik ha_panel.yaml przekracza limit {MAX_CUSTOM_SENTENCES_BYTES} bajtów."
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CUSTOM_SENTENCES_BYTES:
                raise CustomSentencesValidationError(
                    f"Istniejący plik ha_panel.yaml przekracza limit {MAX_CUSTOM_SENTENCES_BYTES} bajtów."
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_bytes(
    parent_dir: Path,
    dest_path: Path,
    data: bytes,
    *,
    error_cls: type[Exception] = CustomSentencesSecurityError,
) -> None:
    """Atomically write bytes to `dest_path` using temp file in same directory + fsync + os.replace."""
    _check_not_symlink(parent_dir, parent_dir.name, error_cls=error_cls)
    if os.path.lexists(dest_path):
        _check_not_symlink(dest_path, dest_path.name, error_cls=error_cls)

    tmp_name = f".{dest_path.name}.tmp.{secrets.token_hex(8)}"
    tmp_path = parent_dir / tmp_name
    flags = (
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(tmp_path, flags, 0o644)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write while saving {dest_path.name}.")
            written += n
        os.fsync(fd)
    except Exception:
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    else:
        os.close(fd)

    try:
        # Re-check dest_path is not a symlink right before atomic replace
        if os.path.lexists(dest_path):
            _check_not_symlink(dest_path, dest_path.name, error_cls=error_cls)
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_custom_sentences_file(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    file_name: str | None = None,
) -> dict[str, Any]:
    """Read the fixed `custom_sentences/pl/ha_panel.yaml` file (or report absence)."""
    _parent_dir, target_file, _backup_file = _resolve_fixed_paths(config_root, create_dirs=False, file_name=file_name)
    if not os.path.lexists(target_file):
        return {
            "file_path": f"{CUSTOM_SENTENCES_BASE_DIR}/{target_file.name}",
            "exists": False,
            "content": "",
            "sha256": None,
            "size_bytes": 0,
        }

    raw = _read_regular_file_bytes(target_file)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CustomSentencesValidationError(
            "Istniejący plik ha_panel.yaml nie jest poprawnym tekstem UTF-8."
        ) from exc

    return {
        "file_path": f"{CUSTOM_SENTENCES_BASE_DIR}/{target_file.name}",
        "exists": True,
        "content": text,
        "sha256": _sha256_hex(raw),
        "size_bytes": len(raw),
    }


def write_custom_sentences_file(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    content: str,
    allow_sensitive: bool = False,
    expected_sha256: str | None = None,
    remove_file: bool = False,
    file_name: str | None = None,
    backup_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Validate, back up, and atomically write (or remove on undo) `custom_sentences/pl/ha_panel.yaml`.

    Kopia `<plik>.bak`: w `backup_dir` (agent 0.3.22+: katalog danych dodatku) albo obok pliku.

    `expected_sha256`:
      - `None`: skip optimistic concurrency check
      - `""`: require the file to NOT exist currently
      - 64-char hex string: require the existing file's SHA-256 to match exactly
    """
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str):
            raise CustomSentencesValidationError("Parametr expected_sha256 musi być tekstem lub null.")
        if expected_sha256 != "" and not _SHA256_RE.fullmatch(expected_sha256):
            raise CustomSentencesValidationError("Nieprawidłowy format expected_sha256.")

    if remove_file:
        if content != "":
            raise CustomSentencesValidationError("Usunięcie pliku (remove_file=true) wymaga pustego parametru content.")
        parent_dir, target_file, backup_file = _resolve_fixed_paths(config_root, create_dirs=False, file_name=file_name)
        existed = os.path.lexists(target_file)
        if not existed:
            if expected_sha256 not in (None, ""):
                raise CustomSentencesConflictError(
                    "Plik custom_sentences/pl/ha_panel.yaml nie istnieje już w Home Assistant (konflikt SHA-256)."
                )
            return {
                "file_path": f"{CUSTOM_SENTENCES_BASE_DIR}/{target_file.name}",
                "written": True,
                "removed": False,
                "exists": False,
                "sha256": None,
                "size_bytes": 0,
                "backup_created": False,
            }

        prev_bytes = _read_regular_file_bytes(target_file)
        prev_sha = _sha256_hex(prev_bytes)
        if expected_sha256 is not None and prev_sha != expected_sha256:
            raise CustomSentencesConflictError(
                "Plik custom_sentences/pl/ha_panel.yaml zmienił się w Home Assistant od czasu ostatniego odczytu."
            )
        _write_backup(backup_dir, f"{target_file.name}.bak", (parent_dir, backup_file), prev_bytes)
        _check_not_symlink(target_file, target_file.name)
        os.unlink(target_file)
        return {
            "file_path": f"{CUSTOM_SENTENCES_BASE_DIR}/{target_file.name}",
            "written": True,
            "removed": True,
            "exists": False,
            "sha256": None,
            "size_bytes": 0,
            "backup_created": True,
        }

    # Strict validation BEFORE touching filesystem
    from .intent_scripts import defined_intents

    validate_custom_sentences_yaml(content, allow_sensitive=allow_sensitive, panel_intents=defined_intents(config_root))
    new_bytes = content.encode("utf-8")

    parent_dir, target_file, backup_file = _resolve_fixed_paths(config_root, create_dirs=True, file_name=file_name)
    existed = os.path.lexists(target_file)
    backup_created = False

    if existed:
        prev_bytes = _read_regular_file_bytes(target_file)
        prev_sha = _sha256_hex(prev_bytes)
        if expected_sha256 is not None and prev_sha != expected_sha256:
            raise CustomSentencesConflictError(
                "Plik custom_sentences/pl/ha_panel.yaml zmienił się w Home Assistant od czasu ostatniego odczytu."
            )
        _write_backup(backup_dir, f"{target_file.name}.bak", (parent_dir, backup_file), prev_bytes)
        backup_created = True
    else:
        if expected_sha256 not in (None, ""):
            raise CustomSentencesConflictError(
                "Oczekiwano istniejącego pliku custom_sentences/pl/ha_panel.yaml, ale plik nie istnieje."
            )

    _atomic_write_bytes(parent_dir, target_file, new_bytes)
    new_sha = _sha256_hex(new_bytes)
    return {
        "file_path": f"{CUSTOM_SENTENCES_BASE_DIR}/{target_file.name}",
        "written": True,
        "removed": False,
        "exists": True,
        "sha256": new_sha,
        "size_bytes": len(new_bytes),
        "backup_created": backup_created,
    }


def _is_within_dir(real_path: str, real_base_dir: str) -> bool:
    try:
        return os.path.commonpath([real_base_dir, real_path]) == real_base_dir and real_path != real_base_dir
    except ValueError:
        return False


def _read_regular_file_limited(path: Path, *, max_bytes: int) -> tuple[bytes | None, float | None, str | None]:
    """Read regular file bytes safely with O_NOFOLLOW. Returns `(raw, mtime, skip_reason)`."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        if os.path.islink(path):
            return None, None, "symlink"
        return None, None, "unreadable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, None, "not_regular_file"
        if st.st_size > max_bytes:
            return None, None, "too_large"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, None, "too_large"
            chunks.append(chunk)
        return b"".join(chunks), float(st.st_mtime), None
    except OSError:
        return None, None, "unreadable"
    finally:
        os.close(fd)


def list_custom_sentences_files(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    access_level: str = "read",
    max_files: int = LIST_MAX_FILES,
    max_file_bytes: int = LIST_MAX_FILE_BYTES,
    max_total_bytes: int = LIST_MAX_TOTAL_BYTES,
) -> dict[str, Any]:
    """Recursively read raw UTF-8 `custom_sentences/pl/**/*.yaml` files without parsing or writing.

    Strictly read-only, fixed language `pl`, refuses symlinks and path escapes outside
    `custom_sentences/pl`, enforces file/size/total byte limits, and returns sorted paths.
    """
    limits_meta = {
        "max_files": max_files,
        "max_file_bytes": max_file_bytes,
        "max_total_bytes": max_total_bytes,
    }
    empty_resp = {
        "language": "pl",
        "base_dir": CUSTOM_SENTENCES_BASE_DIR,
        "addon_version": ADDON_VERSION,
        "access_level": access_level,
        "files": [],
        "skipped": [],
        "total_files": 0,
        "total_bytes": 0,
        "limits": limits_meta,
    }

    root = Path(config_root)
    if not root.exists():
        raise CustomSentencesSecurityError(
            f"Katalog konfiguracji Home Assistant ({root}) nie jest dostępny w kontenerze dodatku."
        )
    _check_not_symlink(root, str(root))
    if not root.is_dir():
        raise CustomSentencesSecurityError("Ścieżka katalogu konfiguracji Home Assistant nie jest katalogiem.")

    real_root = os.path.realpath(root)

    # Check base components `custom_sentences` and `custom_sentences/pl`
    cs_dir = root / CUSTOM_SENTENCES_REL_PARTS[0]
    if not os.path.lexists(cs_dir):
        return empty_resp
    _check_not_symlink(cs_dir, CUSTOM_SENTENCES_REL_PARTS[0])
    if not cs_dir.is_dir():
        raise CustomSentencesSecurityError("Element ścieżki 'custom_sentences' nie jest katalogiem.")

    pl_dir = cs_dir / CUSTOM_SENTENCES_REL_PARTS[1]
    if not os.path.lexists(pl_dir):
        return empty_resp
    _check_not_symlink(pl_dir, CUSTOM_SENTENCES_REL_PARTS[1])
    if not pl_dir.is_dir():
        raise CustomSentencesSecurityError("Element ścieżki 'custom_sentences/pl' nie jest katalogiem.")

    expected_real_pl = os.path.join(real_root, *CUSTOM_SENTENCES_REL_PARTS[:-1])
    real_pl_dir = os.path.realpath(pl_dir)
    if real_pl_dir != expected_real_pl:
        raise CustomSentencesSecurityError(
            "Wykryto przekierowanie ścieżki custom_sentences/pl poza katalog konfiguracji HA."
        )

    candidates: list[tuple[str, Path]] = []
    skipped: list[dict[str, str]] = []

    def _walk(current_dir: Path, rel_parts: tuple[str, ...]) -> None:
        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError:
            return
        for entry in entries:
            entry_path = Path(entry.path)
            entry_rel_parts = (*rel_parts, entry.name)
            rel_posix = "/".join((CUSTOM_SENTENCES_BASE_DIR, *entry_rel_parts))

            if os.path.islink(entry_path):
                # Never follow symlinks (file or directory)
                if entry.name.endswith(".yaml") or entry_path.is_dir():
                    skipped.append({"file_path": rel_posix, "reason": "symlink"})
                continue

            try:
                lstat_res = os.lstat(entry_path)
            except OSError:
                if entry.name.endswith(".yaml"):
                    skipped.append({"file_path": rel_posix, "reason": "unreadable"})
                continue

            if stat.S_ISDIR(lstat_res.st_mode):
                if entry.name.endswith(".yaml"):
                    skipped.append({"file_path": rel_posix, "reason": "not_regular_file"})
                    continue
                real_sub = os.path.realpath(entry_path)
                if not _is_within_dir(real_sub, real_pl_dir):
                    skipped.append({"file_path": rel_posix, "reason": "outside_dir"})
                    continue
                _walk(entry_path, entry_rel_parts)
                continue

            if not entry.name.endswith(".yaml"):
                continue

            if not stat.S_ISREG(lstat_res.st_mode):
                skipped.append({"file_path": rel_posix, "reason": "not_regular_file"})
                continue

            candidates.append((rel_posix, entry_path))

    _walk(pl_dir, ())
    candidates.sort(key=lambda pair: pair[0])

    files: list[dict[str, Any]] = []
    total_bytes = 0

    for file_path, full_path in candidates:
        if os.path.islink(full_path):
            skipped.append({"file_path": file_path, "reason": "symlink"})
            continue

        real_file = os.path.realpath(full_path)
        if not _is_within_dir(real_file, real_pl_dir):
            skipped.append({"file_path": file_path, "reason": "outside_dir"})
            continue

        try:
            st = os.lstat(full_path)
        except OSError:
            skipped.append({"file_path": file_path, "reason": "unreadable"})
            continue

        if not stat.S_ISREG(st.st_mode):
            skipped.append({"file_path": file_path, "reason": "not_regular_file"})
            continue

        if len(files) >= max_files:
            skipped.append({"file_path": file_path, "reason": "limit_files"})
            continue

        if st.st_size > max_file_bytes:
            skipped.append({"file_path": file_path, "reason": "too_large"})
            continue

        if total_bytes + st.st_size > max_total_bytes:
            skipped.append({"file_path": file_path, "reason": "limit_total"})
            continue

        raw, mtime, skip_reason = _read_regular_file_limited(full_path, max_bytes=max_file_bytes)
        if skip_reason is not None or raw is None:
            skipped.append({"file_path": file_path, "reason": skip_reason or "unreadable"})
            continue

        if total_bytes + len(raw) > max_total_bytes:
            skipped.append({"file_path": file_path, "reason": "limit_total"})
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append({"file_path": file_path, "reason": "unreadable"})
            continue

        modified_at = (
            datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
            if mtime is not None
            else datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        )
        files.append(
            {
                "file_path": file_path,
                "managed_by_panel": file_path.count("/") == 2 and bool(MANAGED_FILE_RE.fullmatch(file_path.rsplit("/", 1)[-1])),
                "size_bytes": len(raw),
                "sha256": _sha256_hex(raw),
                "modified_at": modified_at,
                "content": text,
                "truncated": False,
            }
        )
        total_bytes += len(raw)

    skipped.sort(key=lambda item: item["file_path"])
    return {
        "language": "pl",
        "base_dir": CUSTOM_SENTENCES_BASE_DIR,
        "addon_version": ADDON_VERSION,
        "access_level": access_level,
        "files": files,
        "skipped": skipped,
        "total_files": len(files),
        "total_bytes": total_bytes,
        "limits": limits_meta,
    }


# ---------------------------------------------------------------------------
# 0.3.20: removing sentences from user-owned `custom_sentences/pl/**/*.yaml` files + undo
# ---------------------------------------------------------------------------

PANEL_BACKUP_SUFFIX = ".panel.bak"
# 0.3.22: agent trzyma kopie w katalogu danych dodatku (`/data/custom_sentences_backups`), nie w konfiguracji HA.
# Bez `backup_dir` (wywołania bezpośrednie) kopia zostaje obok pliku jak w 0.3.20/0.3.21.
BACKUP_DIR_NAME = "custom_sentences_backups"
USER_FILE_MAX_SEGMENTS = 2  # `<name>.yaml` or `<subdir>/<name>.yaml` below `custom_sentences/pl`
MAX_REMOVE_ITEMS = 50
MAX_REMOVE_INTENT_LEN = 100
MAX_REMOVE_SENTENCE_LEN = 500
MAX_USER_FILE_PATH_LEN = 300


def _invalid_param(message: str) -> CustomSentencesValidationError:
    return CustomSentencesValidationError(message, code="invalid_params")


def validate_user_sentences_path(file_path: Any) -> tuple[str, ...]:
    """Validate a caller-supplied path of a user file below `custom_sentences/pl` (no I/O).

    Returns the path segments below `custom_sentences/pl`. The panel-managed file is refused.
    """
    if not isinstance(file_path, str) or not file_path:
        raise _invalid_param("Parametr 'file_path' musi być niepustym tekstem.")
    if (
        len(file_path) > MAX_USER_FILE_PATH_LEN
        or "\\" in file_path
        or ":" in file_path
        or file_path.startswith("/")
        or _has_control_chars(file_path)
    ):
        raise _invalid_param("Niedozwolona ścieżka pliku custom_sentences.")
    prefix = CUSTOM_SENTENCES_BASE_DIR + "/"
    if not file_path.startswith(prefix):
        raise _invalid_param(f"Ścieżka musi zaczynać się od '{prefix}'.")
    segments = tuple(file_path[len(prefix):].split("/"))
    if not 1 <= len(segments) <= USER_FILE_MAX_SEGMENTS:
        raise _invalid_param("Dozwolony jest plik w custom_sentences/pl lub w jednym podkatalogu.")
    for seg in segments:
        if seg in ("", ".", "..") or seg.startswith(".") or seg != seg.strip():
            raise _invalid_param("Niedozwolony element ścieżki pliku custom_sentences.")
    if not segments[-1].endswith(".yaml"):
        raise _invalid_param("Dozwolone są tylko pliki .yaml.")
    if file_path == MANAGED_CUSTOM_SENTENCES_PATH:
        raise CustomSentencesError(
            "managed_file",
            "Plik ha_panel.yaml zarządzany przez panel zmienia się komendą write_custom_sentences.",
        )
    return segments


def validate_remove_items(remove: Any) -> list[tuple[str, str]]:
    """Validate the `remove` list (1..50 `{"intent", "sentence"}`); duplicates are collapsed."""
    if not isinstance(remove, list) or not 1 <= len(remove) <= MAX_REMOVE_ITEMS:
        raise _invalid_param(f"Parametr 'remove' musi być listą 1–{MAX_REMOVE_ITEMS} elementów.")
    pairs: list[tuple[str, str]] = []
    for item in remove:
        if not isinstance(item, dict) or set(item.keys()) != {"intent", "sentence"}:
            raise _invalid_param("Każdy element 'remove' musi mieć dokładnie klucze 'intent' i 'sentence'.")
        intent, sentence = item["intent"], item["sentence"]
        if (
            not isinstance(intent, str)
            or not isinstance(sentence, str)
            or not intent
            or not sentence
            or len(intent) > MAX_REMOVE_INTENT_LEN
            or len(sentence) > MAX_REMOVE_SENTENCE_LEN
        ):
            raise _invalid_param("Pola 'intent' i 'sentence' muszą być niepustymi tekstami w limicie długości.")
        if (intent, sentence) not in pairs:
            pairs.append((intent, sentence))
    return pairs


def _validate_expected_sha(expected_sha256: Any) -> str:
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
        raise _invalid_param("Parametr 'expected_sha256' musi być 64-znakowym skrótem SHA-256 (hex).")
    return expected_sha256


def _resolve_user_file(
    config_root: str | Path, segments: tuple[str, ...]
) -> tuple[Path, Path, Path]:
    """Check every path component (no symlinks, no escapes); returns `(parent, target, backup)`."""
    root = Path(config_root)
    if not root.exists():
        raise CustomSentencesSecurityError(
            f"Katalog konfiguracji Home Assistant ({root}) nie jest dostępny w kontenerze dodatku."
        )
    _check_not_symlink(root, str(root))
    if not root.is_dir():
        raise CustomSentencesSecurityError("Ścieżka katalogu konfiguracji Home Assistant nie jest katalogiem.")
    real_root = os.path.realpath(root)

    cur = root
    for part in (*CUSTOM_SENTENCES_REL_PARTS[:-1], *segments[:-1]):
        cur = cur / part
        if not os.path.lexists(cur):
            raise CustomSentencesError("not_found", "Plik custom_sentences nie istnieje w Home Assistant.")
        _check_not_symlink(cur, part)
        if not cur.is_dir():
            raise CustomSentencesSecurityError(f"Element ścieżki '{part}' nie jest katalogiem.")
    parent_dir = cur
    expected_real_parent = os.path.join(real_root, *CUSTOM_SENTENCES_REL_PARTS[:-1], *segments[:-1])
    if os.path.realpath(parent_dir) != expected_real_parent:
        raise CustomSentencesSecurityError("Wykryto przekierowanie ścieżki poza custom_sentences/pl.")

    target = parent_dir / segments[-1]
    backup = parent_dir / f"{segments[-1]}{PANEL_BACKUP_SUFFIX}"
    if not os.path.lexists(target):
        raise CustomSentencesError("not_found", "Plik custom_sentences nie istnieje w Home Assistant.")
    _check_not_symlink(target, segments[-1])
    if not stat.S_ISREG(os.lstat(target).st_mode):
        raise CustomSentencesSecurityError("Docelowa ścieżka nie jest zwykłym plikiem.")
    if os.path.lexists(backup):
        _check_backup_file(backup)
    return parent_dir, target, backup


def _check_backup_file(backup: Path) -> None:
    _check_not_symlink(backup, backup.name)
    if not stat.S_ISREG(os.lstat(backup).st_mode):
        raise CustomSentencesSecurityError("Ścieżka kopii zapasowej .panel.bak nie jest zwykłym plikiem.")


def _backup_location(
    backup_dir: str | Path | None, name: str, legacy: tuple[Path, Path]
) -> tuple[Path, Path]:
    """Katalog i plik kopii: `<backup_dir>/<name>` albo (bez `backup_dir`) dawne miejsce obok pliku."""
    if backup_dir is None:
        return legacy
    root = Path(backup_dir)
    if os.path.lexists(root):
        _check_not_symlink(root, root.name)
        if not root.is_dir():
            raise CustomSentencesSecurityError("Katalog kopii zapasowych dodatku nie jest katalogiem.")
    path = root / name
    if os.path.lexists(path):
        _check_backup_file(path)
    return root, path


def _user_backup_name(segments: tuple[str, ...]) -> str:
    return "__".join(segments) + PANEL_BACKUP_SUFFIX


def _write_backup(backup_dir: str | Path | None, name: str, legacy: tuple[Path, Path], data: bytes) -> None:
    """Zapis kopii; przy `backup_dir` dawna kopia w custom_sentences jest usuwana (nieaktualna)."""
    bak_root, bak_path = _backup_location(backup_dir, name, legacy)
    if backup_dir is not None:
        bak_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    _atomic_write_bytes(bak_root, bak_path, data)
    if bak_path != legacy[1] and os.path.lexists(legacy[1]):
        _check_not_symlink(legacy[1], legacy[1].name)
        os.unlink(legacy[1])


def _read_user_file(path: Path) -> bytes:
    raw, _mtime, reason = _read_regular_file_limited(path, max_bytes=LIST_MAX_FILE_BYTES)
    if reason == "symlink":
        raise CustomSentencesSecurityError("Odmowa operacji: plik jest dowiązaniem symbolicznym (symlink).")
    if reason == "too_large":
        raise CustomSentencesValidationError(
            f"Plik przekracza limit {LIST_MAX_FILE_BYTES} bajtów.", code="too_large"
        )
    if reason is not None or raw is None:
        raise CustomSentencesError("unreadable", "Nie można bezpiecznie odczytać pliku custom_sentences.")
    return raw


def _last_line(node: yaml.Node) -> int:
    """Ostatnia linia treści węzła (bez komentarzy i pustych linii, które należą do następnego)."""
    if isinstance(node, yaml.ScalarNode) or node.flow_style:
        end = node.end_mark
        return end.line - 1 if end.column == 0 else end.line
    last = node.value[-1]
    return _last_line(last[1] if isinstance(node, yaml.MappingNode) else last)


def _child(node: yaml.Node | None, key: str) -> tuple[yaml.Node, yaml.Node] | None:
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if k.value == key:
                return k, v
    return None


def _remove_from_text(text: str, pairs: list[tuple[str, str]]) -> str:
    """Wycina z tekstu YAML tylko usuwane zdania i opróżnione bloki; reszta zostaje bajt w bajt."""
    lines = text.splitlines(keepends=True)
    drop: set[int] = set()
    flow: list[tuple[yaml.Node, list[yaml.Node]]] = []
    intents_key, intents_node = _child(yaml.compose(text, Loader=_UniqueKeySafeLoader), "intents")
    emptied_intents = 0
    for intent_key, block in intents_node.value:
        wanted = {sentence for intent, sentence in pairs if intent == intent_key.value}
        data = _child(block, "data")
        if not wanted or not data or not isinstance(data[1], yaml.SequenceNode):
            continue
        emptied: list[yaml.Node] = []
        for item in data[1].value:
            found = _child(item, "sentences")
            if not found or not isinstance(found[1], yaml.SequenceNode):
                continue
            seq = found[1]
            kept = [n for n in seq.value if n.value not in wanted]
            if len(kept) == len(seq.value):
                continue
            if not kept:
                emptied.append(item)
            elif seq.flow_style:
                flow.append((seq, kept))
            else:
                for n in seq.value:
                    if n.value in wanted:
                        drop.update(range(n.start_mark.line, _last_line(n) + 1))
        if emptied and len(emptied) == len(data[1].value):
            drop.update(range(intent_key.start_mark.line, _last_line(block) + 1))
            emptied_intents += 1
            continue
        for item in emptied:
            start = item.start_mark.line
            while start and lines[start - 1].strip() == "-":
                start -= 1
            drop.update(range(start, _last_line(item) + 1))
    for seq, kept in sorted(flow, key=lambda f: f[0].start_mark.index, reverse=True):
        first, last = seq.start_mark.line, seq.end_mark.line
        new = "[" + ", ".join(text[n.start_mark.index:n.end_mark.index] for n in kept) + "]"
        head = lines[first][: seq.start_mark.column]
        lines[first] = head + new + lines[last][seq.end_mark.column:]
        drop.update(range(first + 1, last + 1))
    if emptied_intents and emptied_intents == len(intents_node.value):
        row, col = intents_key.end_mark.line, intents_key.end_mark.column
        lines[row] = lines[row][:col] + lines[row][col:].replace(":", ": {}", 1)
    return "".join(line for i, line in enumerate(lines) if i not in drop)


def remove_custom_sentences_from_file(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    file_path: Any,
    expected_sha256: Any,
    remove: Any,
    backup_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Remove exact sentences from a user `custom_sentences/pl` file (never adds anything).

    Backs up the original bytes to `<backup_dir>/<file>.panel.bak` (katalog danych dodatku, poza
    konfiguracją HA; stara kopia obok pliku z 0.3.20 jest usuwana) and writes atomically. Every requested
    `(intent, sentence)` pair must exist, otherwise nothing is written (`not_found`).
    """
    segments = validate_user_sentences_path(file_path)
    expected = _validate_expected_sha(expected_sha256)
    pairs = validate_remove_items(remove)

    parent_dir, target, backup = _resolve_user_file(config_root, segments)
    raw = _read_user_file(target)
    prev_sha = _sha256_hex(raw)
    if prev_sha != expected:
        raise CustomSentencesConflictError(
            f"Plik {file_path} zmienił się w Home Assistant od czasu ostatniego odczytu."
        )
    try:
        doc = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeySafeLoader)  # noqa: S506 - SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CustomSentencesValidationError(f"Plik {file_path} nie jest poprawnym YAML w UTF-8.") from exc
    intents = doc.get("intents") if isinstance(doc, dict) else None
    if not isinstance(intents, dict):
        raise CustomSentencesError("not_found", f"Plik {file_path} nie zawiera sekcji 'intents'.")

    missing: list[dict[str, str]] = []
    touched: dict[str, list[dict[str, Any]]] = {}
    for intent, sentence in pairs:
        block = intents.get(intent)
        data = block.get("data") if isinstance(block, dict) else None
        found = False
        if isinstance(data, list):
            for item in data:
                sents = item.get("sentences") if isinstance(item, dict) else None
                if isinstance(sents, list) and sentence in sents:
                    item["sentences"] = [s for s in sents if s != sentence]
                    touched.setdefault(intent, []).append(item)
                    found = True
        if not found:
            missing.append({"intent": intent, "sentence": sentence})
    if missing:
        err = CustomSentencesError(
            "not_found",
            "Nie znaleziono w pliku zdań: "
            + "; ".join(f"{m['intent']}: {m['sentence']}" for m in missing[:5]),
        )
        err.missing = missing  # type: ignore[attr-defined]
        raise err

    for intent, items in touched.items():
        block = intents[intent]
        emptied = [it for it in items if not it["sentences"]]
        if emptied:
            block["data"] = [it for it in block["data"] if not any(it is e for e in emptied)]
            if not block["data"]:
                del intents[intent]
    if not intents:
        doc.setdefault("language", "pl")
        doc["intents"] = {}

    text = raw.decode("utf-8")
    try:
        new_text = _remove_from_text(text, pairs)
        if not intents and "language" not in yaml.load(new_text, Loader=_UniqueKeySafeLoader):  # noqa: S506
            new_text = "language: pl\n" + new_text
        same = yaml.load(new_text, Loader=_UniqueKeySafeLoader) == doc  # noqa: S506
    except (yaml.YAMLError, TypeError, IndexError):
        same = False
    if not same:  # np. kotwice YAML: lepiej odmówić niż przepisać plik i skasować komentarze
        raise CustomSentencesValidationError(
            f"Układ pliku {file_path} nie pozwala usunąć zdań bez przepisania całości — przenieś je ręcznie."
        )
    new_bytes = new_text.encode("utf-8")
    _write_backup(backup_dir, _user_backup_name(segments), (parent_dir, backup), raw)
    _atomic_write_bytes(parent_dir, target, new_bytes)
    return {
        "file_path": file_path,
        "sha256": _sha256_hex(new_bytes),
        "previous_sha256": prev_sha,
        "removed": len(pairs),
        "backup": True,
    }


def restore_custom_sentences_file(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    file_path: Any,
    expected_sha256: Any,
    backup_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Restore a user file from its `.panel.bak` (undo of `remove_custom_sentences_from_file`).

    Najpierw kopia w katalogu danych dodatku, potem stara kopia obok pliku (0.3.20).
    """
    segments = validate_user_sentences_path(file_path)
    expected = _validate_expected_sha(expected_sha256)
    parent_dir, target, backup = _resolve_user_file(config_root, segments)
    current = _read_user_file(target)
    if _sha256_hex(current) != expected:
        raise CustomSentencesConflictError(
            f"Plik {file_path} zmienił się w Home Assistant od czasu ostatniej zmiany panelu."
        )
    _bak_root, bak_path = _backup_location(backup_dir, _user_backup_name(segments), (parent_dir, backup))
    source = bak_path if os.path.lexists(bak_path) else backup
    if not os.path.lexists(source):
        raise CustomSentencesError("no_backup", f"Brak kopii zapasowej {segments[-1]}{PANEL_BACKUP_SUFFIX}.")
    restored = _read_user_file(source)
    _atomic_write_bytes(parent_dir, target, restored)
    for path in (bak_path, backup):
        if os.path.lexists(path):
            _check_not_symlink(path, path.name)
            os.unlink(path)
    return {"file_path": file_path, "sha256": _sha256_hex(restored)}
