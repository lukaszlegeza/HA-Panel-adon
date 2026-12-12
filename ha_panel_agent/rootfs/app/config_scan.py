"""Read-only scan of the HA config directory for references to an entity_id (add-on 0.3.25, person 0.3.26).

Used by the panel before renaming an entity: HA's own `search/related` does not see YAML files,
packages, templates, history_stats, custom cards or `.storage`. Nothing is modified here.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SCAN_SUFFIXES = {".yaml", ".yml", ".json", ".js", ".jinja", ".py", ".conf"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", "deps", "tts", "backups", ".cloud", "image"}
SKIP_FILES = {"secrets.yaml", "home-assistant_v2.db", "known_devices.yaml"}
# .storage: tokens and personal data are never scanned, and only line numbers are returned.
SKIP_STORAGE_PREFIXES = ("auth", "onboarding", "core.uuid", "core.restore_state", "cloud", "http")
# Journal/state files: their hits must not exhaust MAX_HITS_TOTAL before real references are found.
HISTORY_FILES = {".storage/entity_manager_renames", ".storage/trace.saved_traces"}
MAX_FILE_BYTES = 3 * 1024 * 1024
MAX_FILES = 4000
MAX_HITS_PER_FILE = 20
MAX_HITS_TOTAL = 300
SNIPPET_LEN = 140

_ENTITY_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")


class ConfigScanError(ValueError):
    pass


def validate_scan_params(params: dict[str, Any]) -> str:
    if set(params) - {"entity_id"}:
        raise ConfigScanError("Komenda 'find_entity_references' przyjmuje tylko parametr 'entity_id'.")
    eid = str(params.get("entity_id") or "").strip().lower()
    if not _ENTITY_ID_RE.match(eid) or len(eid) > 255:
        raise ConfigScanError("Nieprawidłowy entity_id.")
    return eid


def find_entity_references(config_dir: Path, entity_id: str) -> dict[str, Any]:
    pattern = re.compile(rf"(?<![a-zA-Z0-9_.]){re.escape(entity_id)}(?![a-zA-Z0-9_])")
    files: list[dict[str, Any]] = []
    scanned = 0
    total = 0
    truncated = False
    root = Path(config_dir)
    if not root.is_dir():
        return {"files": [], "scanned": 0, "total_hits": 0, "truncated": False}

    stack = [root]
    while stack and not truncated:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for p in entries:
            name = p.name
            if p.is_symlink():
                continue
            if p.is_dir():
                if name in SKIP_DIRS:
                    continue
                stack.append(p)
                continue
            if name in SKIP_FILES or p.suffix.lower() not in SCAN_SUFFIXES and not (
                p.parent.name == ".storage"
            ):
                continue
            rel = p.relative_to(root).as_posix()
            in_storage = rel.startswith(".storage/")
            if in_storage and name.startswith(SKIP_STORAGE_PREFIXES):
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned += 1
            if scanned > MAX_FILES:
                truncated = True
                break
            if entity_id not in text:
                continue
            hits: list[dict[str, Any]] = []
            count = 0
            for no, line in enumerate(text.splitlines(), start=1):
                if not pattern.search(line):
                    continue
                count += 1
                if len(hits) < MAX_HITS_PER_FILE:
                    hit: dict[str, Any] = {"line": no}
                    if not in_storage:
                        hit["text"] = line.strip()[:SNIPPET_LEN]
                    hits.append(hit)
            if count:
                files.append({"file": rel, "count": count, "hits": hits, "storage": in_storage})
                total += 0 if rel in HISTORY_FILES else count
                if total >= MAX_HITS_TOTAL:
                    truncated = True
                    break
    return {"files": files, "scanned": scanned, "total_hits": total, "truncated": truncated}
