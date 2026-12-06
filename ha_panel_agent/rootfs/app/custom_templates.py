"""Strict, validated reader/writer for `custom_templates/*_pl.jinja` Jinja macro files.

Security invariants:
- Scans and writes ONLY direct children of `<ha_config_dir>/custom_templates/` (non-recursive).
- File names MUST strictly match `^[a-z0-9_]{1,40}_pl\\.jinja$` (never accepts path separators,
  `..`, or arbitrary filenames; target path is constructed strictly from the validated filename).
- Refuses symlinks and directory escapes in EVERY path component (`<config>`, `custom_templates`,
  and the target `.jinja` file).
- Enforces strict limits: max 20 files on listing, max 64 KiB UTF-8 per file.
- Validates Jinja content before writing: no NUL or control characters (except `\\n`, `\\t`, `\\r`),
  parses cleanly with `jinja2.Environment().parse()`, allows ONLY `{% macro %}...{% endmacro %}`,
  comments `{# #}`, and whitespace at the top level, and forbids `secrets`, `__`, and `config.`
  anywhere in the file.
- Writes atomically via temp file + `fsync` + `os.replace` (sharing helpers with `custom_sentences.py`).
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

import jinja2
from jinja2 import nodes as jinja_nodes

from .const import CUSTOM_TEMPLATES_DIR_NAME, DEFAULT_HA_CONFIG_DIR
from .custom_sentences import (
    _atomic_write_bytes,
    _check_not_symlink,
    _is_within_dir,
    _read_regular_file_limited,
    _sha256_hex,
)

MAX_CUSTOM_TEMPLATE_BYTES = 64 * 1024  # 64 KiB
LIST_MAX_TEMPLATES = 20

CUSTOM_TEMPLATE_NAME_RE = re.compile(r"\A[a-z0-9_]{1,40}_pl\.jinja\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_FORBIDDEN_SUBSTRINGS_CI = ("secrets", "config.")


class CustomTemplatesError(Exception):
    """Base error for `custom_templates/*_pl.jinja` operations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CustomTemplatesValidationError(CustomTemplatesError):
    """Raised when filename, syntax, AST, forbidden-token, or size validation fails."""

    def __init__(self, message: str, *, code: str = "invalid_custom_template") -> None:
        super().__init__(code, message)


class CustomTemplatesSecurityError(CustomTemplatesError):
    """Raised when a symlink or path escape is detected under `custom_templates`."""

    def __init__(self, message: str) -> None:
        super().__init__("custom_templates_security_error", message)


class CustomTemplatesConflictError(CustomTemplatesError):
    """Raised when optimistic concurrency (`expected_sha256`) fails without `force=True`."""

    def __init__(self, message: str) -> None:
        super().__init__("custom_templates_conflict", message)


def validate_custom_template_name(name: Any) -> str:
    """Strictly validate a `custom_templates` filename against `^[a-z0-9_]{1,40}_pl\\.jinja$`."""
    if not isinstance(name, str):
        raise CustomTemplatesValidationError("Parametr 'name' dla custom_templates musi być tekstem.")
    if not CUSTOM_TEMPLATE_NAME_RE.fullmatch(name):
        raise CustomTemplatesValidationError(
            "Nieprawidłowa nazwa pliku szablonu (dozwolony wzorzec: ^[a-z0-9_]{1,40}_pl\\.jinja$)."
        )
    return name


def _has_forbidden_control_chars(value: str) -> bool:
    return any((ord(ch) < 32 and ch not in ("\n", "\t", "\r")) or ord(ch) == 127 for ch in value)


def validate_custom_template_content(content: Any) -> str:
    """Validate Jinja macro file content before writing to `custom_templates/*_pl.jinja`."""
    if not isinstance(content, str):
        raise CustomTemplatesValidationError("Zawartość pliku szablonu musi być tekstem.")
    if "\x00" in content:
        raise CustomTemplatesValidationError("Plik szablonu zawiera niedozwolony znak NUL.")
    if _has_forbidden_control_chars(content):
        raise CustomTemplatesValidationError(
            "Plik szablonu zawiera niedozwolone znaki sterujące (dozwolone są wyłącznie \\n, \\t, \\r)."
        )

    raw_bytes = content.encode("utf-8")
    if not raw_bytes.strip():
        raise CustomTemplatesValidationError(
            "Plik szablonu nie może być pusty (do usunięcia użyj remove_file=true)."
        )
    if len(raw_bytes) > MAX_CUSTOM_TEMPLATE_BYTES:
        raise CustomTemplatesValidationError(
            f"Plik szablonu przekracza maksymalny rozmiar {MAX_CUSTOM_TEMPLATE_BYTES} bajtów."
        )

    if "__" in content:
        raise CustomTemplatesValidationError(
            "Plik szablonu zawiera niedozwoloną sekwencję '__'."
        )
    lowered = content.lower()
    for token in _FORBIDDEN_SUBSTRINGS_CI:
        if token in lowered:
            raise CustomTemplatesValidationError(
                f"Plik szablonu zawiera niedozwolone słowo '{token}'."
            )

    try:
        parsed = jinja2.Environment().parse(content)
    except jinja2.TemplateSyntaxError as exc:
        raise CustomTemplatesValidationError(f"Nieprawidłowa składnia Jinja2: {exc}") from exc

    for node in parsed.body:
        if isinstance(node, jinja_nodes.Macro):
            continue
        if isinstance(node, jinja_nodes.Output) and all(
            isinstance(child, jinja_nodes.TemplateData) and not child.data.strip()
            for child in node.nodes
        ):
            continue
        raise CustomTemplatesValidationError(
            "Na najwyższym poziomie pliku szablonu dozwolone są wyłącznie makra "
            "{% macro %}...{% endmacro %}, komentarze {# #} i białe znaki."
        )

    return content


def _validate_expected_sha256(expected_sha256: Any) -> str | None:
    if expected_sha256 is None:
        return None
    if not isinstance(expected_sha256, str):
        raise CustomTemplatesValidationError("Parametr 'expected_sha256' musi być tekstem lub null.")
    if expected_sha256 != "" and not _SHA256_RE.fullmatch(expected_sha256):
        raise CustomTemplatesValidationError("Nieprawidłowy format expected_sha256.")
    return expected_sha256


def _resolve_templates_dir(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    create_dir: bool = False,
) -> tuple[Path, str]:
    """Validate `<config_root>` and `<config_root>/custom_templates` against symlinks and escapes."""
    root = Path(config_root)
    if not root.exists():
        raise CustomTemplatesSecurityError(
            f"Katalog konfiguracji Home Assistant ({root}) nie jest dostępny w kontenerze dodatku."
        )
    _check_not_symlink(root, str(root), error_cls=CustomTemplatesSecurityError)
    if not root.is_dir():
        raise CustomTemplatesSecurityError("Ścieżka katalogu konfiguracji Home Assistant nie jest katalogiem.")

    real_root = os.path.realpath(root)
    templates_dir = root / CUSTOM_TEMPLATES_DIR_NAME

    if os.path.lexists(templates_dir):
        _check_not_symlink(templates_dir, CUSTOM_TEMPLATES_DIR_NAME, error_cls=CustomTemplatesSecurityError)
        if not templates_dir.is_dir():
            raise CustomTemplatesSecurityError(
                f"Element ścieżki '{CUSTOM_TEMPLATES_DIR_NAME}' istnieje, ale nie jest katalogiem."
            )
    elif create_dir:
        os.mkdir(templates_dir, mode=0o755)
        _check_not_symlink(templates_dir, CUSTOM_TEMPLATES_DIR_NAME, error_cls=CustomTemplatesSecurityError)

    expected_real_dir = os.path.join(real_root, CUSTOM_TEMPLATES_DIR_NAME)
    if templates_dir.exists() and os.path.realpath(templates_dir) != expected_real_dir:
        raise CustomTemplatesSecurityError(
            "Wykryto przekierowanie ścieżki custom_templates poza katalog konfiguracji HA."
        )
    return templates_dir, expected_real_dir


def _resolve_template_file(
    config_root: str | Path,
    name: Any,
    *,
    create_dir: bool = False,
) -> tuple[Path, Path, str]:
    """Validate `name` and resolve `<config_root>/custom_templates/<name>` with symlink/escape checks."""
    clean_name = validate_custom_template_name(name)
    templates_dir, expected_real_dir = _resolve_templates_dir(config_root, create_dir=create_dir)
    target_file = templates_dir / clean_name

    if os.path.lexists(target_file):
        _check_not_symlink(target_file, clean_name, error_cls=CustomTemplatesSecurityError)
        if target_file.is_dir():
            raise CustomTemplatesSecurityError(f"Docelowa ścieżka '{clean_name}' jest katalogiem.")
        real_target = os.path.realpath(target_file)
        expected_real_target = os.path.join(expected_real_dir, clean_name)
        if not _is_within_dir(real_target, expected_real_dir) or real_target != expected_real_target:
            raise CustomTemplatesSecurityError(
                f"Wykryto przekierowanie pliku '{clean_name}' poza katalog custom_templates."
            )

    return templates_dir, target_file, clean_name


def _read_regular_template_bytes(path: Path, label: str) -> bytes:
    """Read existing template file bytes safely without following symlinks and enforcing size limit."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CustomTemplatesSecurityError(
            f"Nie można bezpiecznie otworzyć pliku '{label}': {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CustomTemplatesSecurityError(f"Plik '{label}' nie jest zwykłym plikiem.")
        if st.st_size > MAX_CUSTOM_TEMPLATE_BYTES:
            raise CustomTemplatesValidationError(
                f"Istniejący plik '{label}' przekracza limit {MAX_CUSTOM_TEMPLATE_BYTES} bajtów."
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CUSTOM_TEMPLATE_BYTES:
                raise CustomTemplatesValidationError(
                    f"Istniejący plik '{label}' przekracza limit {MAX_CUSTOM_TEMPLATE_BYTES} bajtów."
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def list_custom_templates_files(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    max_files: int = LIST_MAX_TEMPLATES,
    max_file_bytes: int = MAX_CUSTOM_TEMPLATE_BYTES,
) -> dict[str, Any]:
    """Non-recursively list `<config_root>/custom_templates/*_pl.jinja` files (strictly read-only)."""
    root = Path(config_root)
    if not root.exists():
        raise CustomTemplatesSecurityError(
            f"Katalog konfiguracji Home Assistant ({root}) nie jest dostępny w kontenerze dodatku."
        )
    _check_not_symlink(root, str(root), error_cls=CustomTemplatesSecurityError)
    if not root.is_dir():
        raise CustomTemplatesSecurityError("Ścieżka katalogu konfiguracji Home Assistant nie jest katalogiem.")

    templates_dir = root / CUSTOM_TEMPLATES_DIR_NAME
    if not os.path.lexists(templates_dir):
        return {"files": [], "truncated": False}

    templates_dir, real_templates_dir = _resolve_templates_dir(config_root, create_dir=False)

    try:
        entries = sorted(os.scandir(templates_dir), key=lambda e: e.name)
    except OSError as exc:
        raise CustomTemplatesSecurityError(f"Nie można odczytać katalogu custom_templates: {exc}") from exc

    files: list[dict[str, Any]] = []
    truncated = False

    for entry in entries:
        if not CUSTOM_TEMPLATE_NAME_RE.fullmatch(entry.name):
            continue

        entry_path = templates_dir / entry.name
        if os.path.islink(entry_path):
            continue

        try:
            st = os.lstat(entry_path)
        except OSError:
            continue

        if not stat.S_ISREG(st.st_mode):
            continue

        real_file = os.path.realpath(entry_path)
        if not _is_within_dir(real_file, real_templates_dir):
            continue

        if st.st_size > max_file_bytes:
            continue

        raw, _mtime, skip_reason = _read_regular_file_limited(entry_path, max_bytes=max_file_bytes)
        if skip_reason is not None or raw is None:
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        if len(files) >= max_files:
            truncated = True
            break

        files.append(
            {
                "name": entry.name,
                "size": len(raw),
                "sha256": _sha256_hex(raw),
                "content": text,
            }
        )

    return {
        "files": files,
        "truncated": truncated,
    }


def write_custom_template_file(
    config_root: str | Path = DEFAULT_HA_CONFIG_DIR,
    *,
    name: Any,
    content: Any,
    expected_sha256: str | None = None,
    remove_file: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Validate and atomically write (or remove) `<config_root>/custom_templates/<name>`.

    Concurrency semantics:
    - `force=True`: overwrites or removes without SHA-256 comparison.
    - `force=False` and `expected_sha256` is `None` or `""`: requires the file to NOT exist
      (for writes) or already be absent (for removals); raises `CustomTemplatesConflictError` if it exists.
    - `force=False` and `expected_sha256` is a 64-char hex digest: requires the file to exist
      and its current SHA-256 to match exactly.
    """
    clean_name = validate_custom_template_name(name)
    if type(remove_file) is not bool:
        raise CustomTemplatesValidationError("Parametr 'remove_file' musi być wartością logiczną (bool).")
    if type(force) is not bool:
        raise CustomTemplatesValidationError("Parametr 'force' musi być wartością logiczną (bool).")
    exp_sha = _validate_expected_sha256(expected_sha256)

    if remove_file:
        if not isinstance(content, str) or content != "":
            raise CustomTemplatesValidationError(
                "Usunięcie pliku (remove_file=true) wymaga pustego parametru content."
            )
        _templates_dir, target_file, clean_name = _resolve_template_file(
            config_root, clean_name, create_dir=False
        )
        if not os.path.lexists(target_file):
            if not force and exp_sha not in (None, ""):
                raise CustomTemplatesConflictError(
                    f"Plik custom_templates/{clean_name} nie istnieje już w Home Assistant (konflikt SHA-256)."
                )
            return {
                "sha256": None,
                "written": False,
                "removed": False,
            }

        if not force:
            if exp_sha in (None, ""):
                raise CustomTemplatesConflictError(
                    f"Plik custom_templates/{clean_name} istnieje — do usunięcia podaj expected_sha256 lub force=true."
                )
            prev_bytes = _read_regular_template_bytes(target_file, clean_name)
            prev_sha = _sha256_hex(prev_bytes)
            if prev_sha != exp_sha:
                raise CustomTemplatesConflictError(
                    f"Plik custom_templates/{clean_name} zmienił się w Home Assistant od czasu ostatniego odczytu."
                )

        _check_not_symlink(target_file, clean_name, error_cls=CustomTemplatesSecurityError)
        os.unlink(target_file)
        return {
            "sha256": None,
            "written": False,
            "removed": True,
        }

    # Strict validation BEFORE touching filesystem
    validate_custom_template_content(content)
    new_bytes = content.encode("utf-8")

    # If expecting an existing file, verify presence before creating `custom_templates/`
    if not force and exp_sha not in (None, ""):
        _pre_dir, pre_target, _ = _resolve_template_file(config_root, clean_name, create_dir=False)
        if not os.path.lexists(pre_target):
            raise CustomTemplatesConflictError(
                f"Oczekiwano istniejącego pliku custom_templates/{clean_name}, ale plik nie istnieje."
            )

    templates_dir, target_file, clean_name = _resolve_template_file(
        config_root, clean_name, create_dir=True
    )
    existed = os.path.lexists(target_file)

    if not force:
        if existed:
            if exp_sha in (None, ""):
                raise CustomTemplatesConflictError(
                    f"Plik custom_templates/{clean_name} już istnieje (podaj expected_sha256 lub force=true)."
                )
            prev_bytes = _read_regular_template_bytes(target_file, clean_name)
            prev_sha = _sha256_hex(prev_bytes)
            if prev_sha != exp_sha:
                raise CustomTemplatesConflictError(
                    f"Plik custom_templates/{clean_name} zmienił się w Home Assistant od czasu ostatniego odczytu."
                )
        elif exp_sha not in (None, ""):
            raise CustomTemplatesConflictError(
                f"Oczekiwano istniejącego pliku custom_templates/{clean_name}, ale plik nie istnieje."
            )

    _atomic_write_bytes(
        templates_dir,
        target_file,
        new_bytes,
        error_cls=CustomTemplatesSecurityError,
    )
    return {
        "sha256": _sha256_hex(new_bytes),
        "written": True,
        "removed": False,
    }
