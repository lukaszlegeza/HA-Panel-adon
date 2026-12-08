"""Zarządzany pakiet `packages/ha_panel_intents.yaml` z `intent_script` (dodatek 0.3.23, Audyt Assist zadanie 4).

- Jedyny plik, który dodatek zapisuje w `packages/`: `ha_panel_intents.yaml` (stała ścieżka, bez symlinków).
- Treść ściśle walidowana: tylko `intent_script`, intencje `HAPanel<Nazwa>`, akcje z bezpiecznej listy usług
  (bez zamków, alarmów i syren), cele wyłącznie `entity_id` tej samej domeny, `speech` jako stały tekst,
  żadnej składni Jinja. Kopia przed każdym zapisem w katalogu danych dodatku.
- `configuration.yaml`: dodatek potrafi tylko dopisać `packages: !include_dir_named packages` (ze znacznikiem
  `# HA Panel`) i usunąć dokładnie te linie przy cofnięciu; innej treści konfiguracji nie zmienia.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

from .const import DEFAULT_HA_CONFIG_DIR
from .custom_sentences import (
    CustomSentencesConflictError,
    CustomSentencesSecurityError,
    CustomSentencesValidationError,
    _atomic_write_bytes,
    _check_not_symlink,
    _contains_template_markers,
    _has_control_chars,
    _is_simple_scalar,
    _read_regular_file_bytes,
    _sha256_hex,
    _UniqueKeySafeLoader,
    _write_backup,
)

PACKAGES_DIR = "packages"
INTENTS_FILE = "ha_panel_intents.yaml"
CONFIG_FILE = "configuration.yaml"
MARKER = "# HA Panel"
MAX_BYTES = 64 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
MAX_INTENTS = 30
MAX_ACTIONS = 10
MAX_DATA_KEYS = 10
MAX_SPEECH = 200

INTENT_NAME_RE = re.compile(r"^HAPanel[A-Z][A-Za-z0-9]{1,40}$")
_ENTITY_RE = re.compile(r"^[a-z_][a-z0-9_]*\.[a-z0-9_]+$")
_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_PACKAGES_LINE_RE = re.compile(r"^\s+packages\s*:", re.MULTILINE)
_HA_BLOCK_RE = re.compile(r"^homeassistant\s*:")  # każdy klucz główny homeassistant (też `: !include …`)

# Usługi dozwolone w intencjach głosowych (podzbiór listy automatyzacji panelu, bez zamków, alarmów i syren).
SAFE_SERVICES: dict[str, frozenset[str]] = {
    "light": frozenset({"turn_on", "turn_off", "toggle"}),
    "switch": frozenset({"turn_on", "turn_off", "toggle"}),
    "cover": frozenset({"open_cover", "close_cover", "stop_cover", "set_cover_position", "toggle"}),
    "climate": frozenset({"turn_on", "turn_off", "set_temperature", "set_hvac_mode", "set_preset_mode"}),
    "fan": frozenset({"turn_on", "turn_off", "toggle", "set_percentage", "set_preset_mode"}),
    "media_player": frozenset({"turn_on", "turn_off", "volume_set", "media_play", "media_pause", "media_stop", "select_source"}),
    "scene": frozenset({"turn_on"}),
    "script": frozenset({"turn_on"}),
    "vacuum": frozenset({"start", "pause", "stop", "return_to_base"}),
    "input_boolean": frozenset({"turn_on", "turn_off", "toggle"}),
    "input_select": frozenset({"select_option"}),
    "input_button": frozenset({"press"}),
    "button": frozenset({"press"}),
}


def _err(msg: str) -> CustomSentencesValidationError:
    return CustomSentencesValidationError(msg)


def _validate_action(act: Any, where: str) -> None:
    if not isinstance(act, dict) or not act or set(act) - {"action", "target", "data"}:
        raise _err(f"{where}: akcja może mieć tylko klucze action, target, data.")
    svc = act.get("action")
    if not isinstance(svc, str) or svc.count(".") != 1:
        raise _err(f"{where}: nieprawidłowa usługa.")
    dom, name = svc.split(".")
    if name not in SAFE_SERVICES.get(dom, frozenset()):
        raise _err(f"{where}: usługa {svc} nie jest dozwolona w intencjach głosowych.")
    target = act.get("target")
    if not isinstance(target, dict) or set(target) != {"entity_id"}:
        raise _err(f"{where}: cel akcji musi być wyłącznie target.entity_id.")
    eids = target["entity_id"] if isinstance(target["entity_id"], list) else [target["entity_id"]]
    if not eids or len(eids) > 20:
        raise _err(f"{where}: od 1 do 20 encji w target.entity_id.")
    for eid in eids:
        if not isinstance(eid, str) or not _ENTITY_RE.match(eid) or eid.split(".")[0] != dom:
            raise _err(f"{where}: encja {eid!r} musi należeć do domeny usługi {dom}.")
    data = act.get("data", {})
    if not isinstance(data, dict) or len(data) > MAX_DATA_KEYS:
        raise _err(f"{where}: data musi być słownikiem (maks. {MAX_DATA_KEYS} kluczy).")
    for k, v in data.items():
        if not isinstance(k, str) or not _KEY_RE.match(k) or k == "entity_id" or not _is_simple_scalar(v):
            raise _err(f"{where}: nieprawidłowy klucz lub wartość w data.")


def validate_intent_scripts_yaml(content: Any) -> dict[str, Any]:
    """Ścisła walidacja treści pakietu; zwraca sparsowany słownik."""
    if not isinstance(content, str) or "\x00" in content:
        raise _err("Treść pakietu intencji musi być tekstem YAML.")
    raw = content.encode("utf-8")
    if not raw.strip() or len(raw) > MAX_BYTES:
        raise _err(f"Pakiet intencji nie może być pusty ani większy niż {MAX_BYTES} bajtów.")
    if _contains_template_markers(content):
        raise _err("Pakiet intencji zawiera niedozwoloną składnię szablonów Jinja.")
    try:
        doc = yaml.load(content, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise _err(f"Nieprawidłowa składnia YAML: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"intent_script"} or not isinstance(doc["intent_script"], dict):
        raise _err("Pakiet może zawierać wyłącznie klucz główny intent_script (słownik intencji).")
    intents = doc["intent_script"]
    if not intents or len(intents) > MAX_INTENTS:
        raise _err(f"Pakiet musi mieć od 1 do {MAX_INTENTS} intencji.")
    for name, body in intents.items():
        if not isinstance(name, str) or not INTENT_NAME_RE.match(name):
            raise _err(f"Nazwa intencji {name!r} musi mieć postać HAPanel<Nazwa> (litery i cyfry).")
        if not isinstance(body, dict) or set(body) - {"action", "speech"} or "action" not in body:
            raise _err(f"{name}: dozwolone klucze to action i speech.")
        actions = body["action"] if isinstance(body["action"], list) else [body["action"]]
        if not actions or len(actions) > MAX_ACTIONS:
            raise _err(f"{name}: od 1 do {MAX_ACTIONS} akcji.")
        for i, act in enumerate(actions):
            _validate_action(act, f"{name}.action[{i}]")
        if "speech" in body:
            sp = body["speech"]
            text = sp.get("text") if isinstance(sp, dict) and set(sp) == {"text"} else None
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_SPEECH or _has_control_chars(text):
                raise _err(f"{name}: speech musi być stałym tekstem (speech.text, maks. {MAX_SPEECH} znaków).")
    return doc


def defined_intents(config_root: str | Path = DEFAULT_HA_CONFIG_DIR) -> frozenset[str]:
    """Intencje zdefiniowane w zarządzanym pakiecie (walidator custom_sentences je przyjmuje)."""
    try:
        res = read_intent_scripts(config_root)
        if res["exists"]:
            return frozenset(validate_intent_scripts_yaml(res["content"])["intent_script"])
    except Exception:
        pass
    return frozenset()


def _root(config_root: str | Path) -> Path:
    root = Path(config_root)
    if not root.is_dir():
        raise CustomSentencesSecurityError(f"Katalog konfiguracji Home Assistant ({root}) nie jest dostępny.")
    _check_not_symlink(root, str(root))
    return root


def _paths(config_root: str | Path, *, create: bool = False) -> tuple[Path, Path]:
    root = _root(config_root)
    pkg = root / PACKAGES_DIR
    if os.path.lexists(pkg):
        _check_not_symlink(pkg, PACKAGES_DIR)
        if not pkg.is_dir():
            raise CustomSentencesSecurityError("Ścieżka packages nie jest katalogiem.")
    elif create:
        pkg.mkdir(mode=0o755)
    target = pkg / INTENTS_FILE
    if os.path.lexists(target):
        _check_not_symlink(target, INTENTS_FILE)
    return pkg, target


def read_intent_scripts(config_root: str | Path = DEFAULT_HA_CONFIG_DIR) -> dict[str, Any]:
    _pkg, target = _paths(config_root)
    path = f"{PACKAGES_DIR}/{INTENTS_FILE}"
    if not os.path.lexists(target):
        return {"file_path": path, "exists": False, "content": "", "sha256": None, **packages_status(config_root)}
    raw = _read_regular_file_bytes(target)
    return {"file_path": path, "exists": True, "content": raw.decode("utf-8", "replace"), "sha256": _sha256_hex(raw),
            **packages_status(config_root)}


def _check_sha(current: bytes | None, expected: Any) -> None:
    if expected is None:
        return
    if not isinstance(expected, str) or (expected and not _SHA_RE.match(expected)):
        raise _err("Nieprawidłowy format expected_sha256.")
    if (expected == "") != (current is None) or (current is not None and _sha256_hex(current) != expected):
        raise CustomSentencesConflictError("Plik zmienił się w Home Assistant od czasu ostatniego odczytu.")


def write_intent_scripts(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    content: str,
    expected_sha256: str | None,
    remove_file: bool = False,
    backup_dir: str | Path | None = None,
) -> dict[str, Any]:
    if not remove_file:
        validate_intent_scripts_yaml(content)
    elif content != "":
        raise _err("Usunięcie pakietu wymaga pustej treści.")
    pkg, target = _paths(config_root, create=not remove_file)
    prev = _read_regular_file_bytes(target) if os.path.lexists(target) else None
    _check_sha(prev, expected_sha256)
    if prev is not None:
        _write_backup(backup_dir, f"{INTENTS_FILE}.bak", (pkg, pkg / f"{INTENTS_FILE}.bak"), prev)
    if remove_file:
        if prev is not None:
            os.unlink(target)
        return {"file_path": f"{PACKAGES_DIR}/{INTENTS_FILE}", "written": True, "removed": prev is not None,
                "exists": False, "sha256": None}
    data = content.encode("utf-8")
    _atomic_write_bytes(pkg, target, data)
    return {"file_path": f"{PACKAGES_DIR}/{INTENTS_FILE}", "written": True, "removed": False, "exists": True,
            "sha256": _sha256_hex(data)}


# ==================== configuration.yaml: packages ====================


def _config(config_root: str | Path) -> tuple[Path, bytes]:
    path = _root(config_root) / CONFIG_FILE
    _check_not_symlink(path, CONFIG_FILE)
    raw = _read_regular_file_bytes(path)
    if len(raw) > MAX_CONFIG_BYTES:
        raise _err("configuration.yaml jest za duży do bezpiecznej edycji.")
    return path, raw


def _ha_block(text: str) -> tuple[int, int] | None:
    """Zakres linii bloku `homeassistant:` (od nagłówka do następnego klucza głównego)."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if _HA_BLOCK_RE.match(line):
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j][:1] in (" ", "\t", "#")):
                j += 1
            return i, j
    return None


def packages_status(config_root: str | Path = DEFAULT_HA_CONFIG_DIR) -> dict[str, Any]:
    try:
        _path, raw = _config(config_root)
    except Exception:
        return {"packages_enabled": False, "packages_editable": False, "config_sha256": None}
    text = raw.decode("utf-8", "replace")
    block = _ha_block(text)
    body = "\n".join(text.split("\n")[block[0] + 1 : block[1]]) if block else ""
    has_packages = bool(block and _PACKAGES_LINE_RE.search(body))
    enabled = has_packages and re.search(r"packages\s*:\s*!include_dir_(merge_)?named\s+packages\s*(#.*)?$", body, re.M)
    head = text.split("\n")[block[0]].split("#")[0].strip().replace(" ", "") if block else ""
    inline = bool(block and head != "homeassistant:")  # np. `homeassistant: !include …` — nie ruszamy
    return {
        "packages_enabled": bool(enabled),
        # dopisać umiemy tylko, gdy packages nie ma wcale (inna konfiguracja packages = ręcznie)
        "packages_editable": not has_packages and not inline,
        "config_sha256": _sha256_hex(raw),
    }


def enable_packages(config_root: str | Path = DEFAULT_HA_CONFIG_DIR, *, expected_sha256: str,
                    backup_dir: str | Path | None = None) -> dict[str, Any]:
    path, raw = _config(config_root)
    _check_sha(raw, expected_sha256)
    st = packages_status(config_root)
    if st["packages_enabled"]:
        return {"changed": False, **st}
    if not st["packages_editable"]:
        raise CustomSentencesConflictError(
            "configuration.yaml ma już własną konfigurację packages — dopisz katalog packages ręcznie."
        )
    text = raw.decode("utf-8")
    lines = text.split("\n")
    block = _ha_block(text)
    if block:
        child = next((ln for ln in lines[block[0] + 1 : block[1]] if ln.strip() and not ln.lstrip().startswith("#")), "  x")
        indent = child[: len(child) - len(child.lstrip())] or "  "
        lines.insert(block[0] + 1, f"{indent}packages: !include_dir_named packages  {MARKER}")
        new = "\n".join(lines)
    else:
        new = text.rstrip("\n") + f"\n\nhomeassistant:  {MARKER}\n  packages: !include_dir_named packages  {MARKER}\n"
    _write_backup(backup_dir, f"{CONFIG_FILE}.bak", (path.parent, path.parent / f"{CONFIG_FILE}.panel.bak"), raw)
    data = new.encode("utf-8")
    _atomic_write_bytes(path.parent, path, data)
    return {"changed": True, **packages_status(config_root)}


def disable_packages(config_root: str | Path = DEFAULT_HA_CONFIG_DIR, *, expected_sha256: str,
                     backup_dir: str | Path | None = None) -> dict[str, Any]:
    """Usuwa wyłącznie linie dopisane przez panel (ze znacznikiem `# HA Panel`)."""
    path, raw = _config(config_root)
    _check_sha(raw, expected_sha256)
    text = raw.decode("utf-8")
    kept = [ln for ln in text.split("\n") if not (ln.rstrip().endswith(MARKER) and (
        ln.lstrip().startswith("packages:") or ln.startswith("homeassistant:")))]
    new = "\n".join(kept)
    if new == text:
        return {"changed": False, **packages_status(config_root)}
    if not new.endswith("\n"):
        new += "\n"
    new = re.sub(r"\n{3,}$", "\n", new)
    _write_backup(backup_dir, f"{CONFIG_FILE}.bak", (path.parent, path.parent / f"{CONFIG_FILE}.panel.bak"), raw)
    _atomic_write_bytes(path.parent, path, new.encode("utf-8"))
    return {"changed": True, **packages_status(config_root)}
