"""Attach/detach/adopt HA Panel AI models in Home Assistant (stage 1: LLM via the Ollama integration).

The panel never supplies a URL: the add-on composes it from its own `server_url`, and only
config entries created or explicitly adopted here (remembered in `/data`) are ever managed.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from .ha_bridge import HABridgeError, HomeAssistantBridge
from .voice_bridge import VOICE_PORTS

SUBENTRY_NAME = "HA Panel Assistant"
OLLAMA_PATH = "/ollama"
_FLOW_TIMEOUT = aiohttp.ClientTimeout(total=60.0)
_PROGRESS_ATTEMPTS = 30
_PROGRESS_DELAY_SECONDS = 2.0


def normalize_ollama_url(raw_url: str | None) -> str | None:
    """Normalize an HTTP(S) URL for comparison (lowercase scheme/host, strip trailing slash & default port)."""
    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        return None
    hostname = (parts.hostname or "").lower()
    if not hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
    path = parts.path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def _expected_ollama_url(server_url: str | None) -> tuple[str | None, str | None]:
    if not isinstance(server_url, str) or not server_url.strip():
        return None, None
    url = f"{server_url.strip().rstrip('/')}{OLLAMA_PATH}"
    norm = normalize_ollama_url(url)
    if norm is None:
        return None, None
    return url, norm


def _find_manual_candidate(
    entries: list[dict[str, Any]],
    expected_norm: str | None,
    *,
    exclude_entry_id: str | None = None,
) -> dict[str, Any] | None:
    if not expected_norm:
        return None
    for entry in entries:
        if entry.get("domain") != "ollama":
            continue
        eid = str(entry.get("entry_id") or "")
        if not eid or (exclude_entry_id and eid == exclude_entry_id):
            continue
        if normalize_ollama_url(str(entry.get("title") or "")) == expected_norm:
            return entry
    return None


class AIModelsManager:
    def __init__(self, bridge: HomeAssistantBridge, state_path: str | Path) -> None:
        self._bridge = bridge
        self._path = Path(state_path)
        self._lock = asyncio.Lock()

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(self._path)

    async def _rest(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> Any:
        return await self._bridge._rest_json(session, method, path, json_body=body, timeout=_FLOW_TIMEOUT)

    async def _list_entries(self, session: aiohttp.ClientSession) -> list[dict[str, Any]]:
        entries = await self._rest(session, "GET", "config/config_entries/entry")
        if not isinstance(entries, list):
            raise HABridgeError("api_error", "HA nie zwrócił listy wpisów integracji.")
        return [e for e in entries if isinstance(e, dict)]

    async def _find_entry(self, session: aiohttp.ClientSession, entry_id: str) -> dict[str, Any] | None:
        entries = await self._list_entries(session)
        return next((e for e in entries if e.get("entry_id") == entry_id), None)

    async def status(
        self,
        session: aiohttp.ClientSession,
        *,
        server_url: str | None = None,
    ) -> dict[str, Any]:
        llm = self._load().get("llm")
        _, expected_norm = _expected_ollama_url(server_url)

        if not llm:
            manual_candidate: dict[str, str] | None = None
            if expected_norm:
                entries = await self._list_entries(session)
                cand = _find_manual_candidate(entries, expected_norm)
                if cand is not None:
                    manual_candidate = {
                        "entry_id": str(cand["entry_id"]),
                        "title": str(cand.get("title") or ""),
                    }
            return {
                "llm": {
                    "attached": False,
                    "adopted": False,
                    "manual_candidate": manual_candidate,
                }
            }

        entries = await self._list_entries(session)
        remembered_id = str(llm.get("entry_id") or "")
        entry = next((e for e in entries if e.get("entry_id") == remembered_id), None)
        if entry is None:
            manual_candidate = None
            if expected_norm:
                cand = _find_manual_candidate(entries, expected_norm)
                if cand is not None:
                    manual_candidate = {
                        "entry_id": str(cand["entry_id"]),
                        "title": str(cand.get("title") or ""),
                    }
            return {
                "llm": {
                    "attached": False,
                    "adopted": False,
                    "manual_candidate": manual_candidate,
                }
            }

        return {
            "llm": {
                "attached": bool(llm.get("complete")),
                "adopted": bool(llm.get("adopted", False)),
                "manual_candidate": None,
                "entry_state": entry.get("state"),
                "model": llm.get("model"),
                "url": llm.get("url"),
            }
        }

    async def adopt_llm(
        self,
        session: aiohttp.ClientSession,
        *,
        entry_id: str,
        server_url: str,
    ) -> dict[str, Any]:
        """Adopt an existing manual Ollama config entry by remembering its `entry_id` locally.

        Performs NO writes in Home Assistant (only reads `GET config/config_entries/entry`).
        """
        expected_url, expected_norm = _expected_ollama_url(server_url)
        async with self._lock:
            entries = await self._list_entries(session)

            current = self._load().get("llm")
            current_id = str((current or {}).get("entry_id") or "")
            if current_id and any(str(e.get("entry_id") or "") == current_id for e in entries):
                raise HABridgeError(
                    "already_managed",
                    "Integracja Ollama jest już zarządzana przez dodatek.",
                )

            entry = next((e for e in entries if str(e.get("entry_id") or "") == entry_id), None)
            if entry is None or entry.get("domain") != "ollama":
                raise HABridgeError(
                    "not_found",
                    "Nie znaleziono wpisu integracji Ollama o podanym identyfikatorze.",
                )

            entry_norm = normalize_ollama_url(str(entry.get("title") or ""))
            if expected_norm is None or entry_norm != expected_norm:
                raise HABridgeError(
                    "url_mismatch",
                    "Adres wpisu integracji Ollama nie odpowiada adresowi serwera HA Panel.",
                )

            record = {
                "entry_id": entry_id,
                "url": expected_url,
                "model": None,
                "complete": True,
                "adopted": True,
            }
            self._save({**self._load(), "llm": record})

        return {
            "llm": {
                "attached": True,
                "adopted": True,
                "manual_candidate": None,
                "entry_state": entry.get("state"),
                "model": None,
                "url": expected_url,
            }
        }

    async def remove(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        async with self._lock:
            removed = await self._remove_own(session)
        return {
            "removed": removed,
            "llm": {
                "attached": False,
                "adopted": False,
                "manual_candidate": None,
            },
        }

    async def _remove_own(self, session: aiohttp.ClientSession) -> bool:
        state = self._load()
        entry_id = str((state.get("llm") or {}).get("entry_id") or "")
        if not entry_id:
            return False
        removed = False
        if await self._find_entry(session, entry_id) is not None:
            await self._rest(session, "DELETE", f"config/config_entries/entry/{entry_id}")
            removed = True
        state.pop("llm", None)
        self._save(state)
        return removed

    def voice_enabled(self, kind: str) -> bool:
        """True while a Wyoming entry for `kind` exists or is being created by this add-on."""
        return f"voice_{kind}" in self._load()

    async def voice_status(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        state = self._load()
        entries = await self._list_entries(session)
        result: dict[str, Any] = {}
        for kind in VOICE_PORTS:
            record = state.get(f"voice_{kind}") or {}
            entry = next((e for e in entries if e.get("entry_id") == record.get("entry_id")), None)
            result[kind] = {
                "attached": entry is not None,
                "entry_state": entry.get("state") if entry else None,
            }
        # Wyoming entries the add-on did not create (local Piper/Whisper, satellites): reported, never touched.
        own = {str((state.get(f"voice_{k}") or {}).get("entry_id") or "") for k in VOICE_PORTS}
        result["other"] = [
            str(e.get("title") or "Wyoming")
            for e in entries
            if e.get("domain") == "wyoming" and str(e.get("entry_id") or "") not in own
        ]
        return result

    async def apply_voice(self, session: aiohttp.ClientSession, *, kind: str, host: str) -> dict[str, Any]:
        """Create the Wyoming entry pointing at this add-on's own port (never at a panel-supplied host)."""
        async with self._lock:
            await self._remove_voice(session, kind)
            # Saved before the flow: HA connects to the port while validating the form.
            self._save({**self._load(), f"voice_{kind}": {"entry_id": ""}})
            try:
                result = await self._run_flow(
                    session,
                    "config/config_entries/flow",
                    {"handler": "wyoming", "show_advanced_options": False},
                    {"host": host, "port": VOICE_PORTS[kind]},
                )
                entry_id = str((result.get("result") or {}).get("entry_id") or "")
                if not entry_id:
                    raise HABridgeError("api_error", "Kreator Wyoming nie zwrócił identyfikatora wpisu.")
            except Exception:
                await self._remove_voice(session, kind)
                raise
            self._save({**self._load(), f"voice_{kind}": {"entry_id": entry_id}})
        return await self.voice_status(session)

    async def remove_voice(self, session: aiohttp.ClientSession, *, kind: str) -> dict[str, Any]:
        async with self._lock:
            await self._remove_voice(session, kind)
        return await self.voice_status(session)

    async def _remove_voice(self, session: aiohttp.ClientSession, kind: str) -> None:
        state = self._load()
        record = state.get(f"voice_{kind}")
        if record is None:
            return
        entry_id = str(record.get("entry_id") or "")
        if entry_id and await self._find_entry(session, entry_id) is not None:
            await self._rest(session, "DELETE", f"config/config_entries/entry/{entry_id}")
        state.pop(f"voice_{kind}")
        self._save(state)

    async def apply_llm(
        self,
        session: aiohttp.ClientSession,
        *,
        server_url: str,
        model: str,
        api_key: str,
    ) -> dict[str, Any]:
        url = f"{server_url.strip().rstrip('/')}{OLLAMA_PATH}"
        expected_norm = normalize_ollama_url(url)
        async with self._lock:
            try:
                entries = await self._list_entries(session)
                own_entry_id = str((self._load().get("llm") or {}).get("entry_id") or "")
                manual = _find_manual_candidate(
                    entries,
                    expected_norm,
                    exclude_entry_id=own_entry_id or None,
                )
                if manual is not None:
                    raise HABridgeError(
                        "manual_integration_exists",
                        "W Home Assistant istnieje już ręczna integracja Ollama dla tego adresu HA Panel. "
                        "Przejmij ją zamiast tworzyć nową.",
                    )

                # The previous entry holds the old key and HA rejects a second entry with the same URL.
                await self._remove_own(session)
                result = await self._run_flow(
                    session,
                    "config/config_entries/flow",
                    {"handler": "ollama", "show_advanced_options": False},
                    {"url": url, "api_key": api_key},
                )
                entry_id = str((result.get("result") or {}).get("entry_id") or "")
                if not entry_id:
                    raise HABridgeError("api_error", "Kreator Ollama nie zwrócił identyfikatora wpisu.")
                record = {
                    "entry_id": entry_id,
                    "url": url,
                    "model": model,
                    "complete": False,
                    "adopted": False,
                }
                self._save({**self._load(), "llm": record})
                try:
                    await self._run_flow(
                        session,
                        "config/config_entries/subentries/flow",
                        {"handler": [entry_id, "conversation"]},
                        {"name": SUBENTRY_NAME, "model": model, "llm_hass_api": ["assist"]},
                    )
                except Exception:
                    await self._remove_own(session)
                    raise
                self._save({**self._load(), "llm": {**record, "complete": True}})
            except HABridgeError as exc:
                message = exc.message.replace(api_key, "***")
                if exc.code == "auth_error":
                    message = (
                        "Home Assistant odrzucił token dodatku dla kreatora integracji "
                        "(wymagane uprawnienia administratora)."
                    )
                raise HABridgeError(exc.code, message) from None
        return await self.status(session, server_url=server_url)

    async def _run_flow(
        self,
        session: aiohttp.ClientSession,
        path: str,
        start_body: dict[str, Any],
        user_input: dict[str, Any],
    ) -> dict[str, Any]:
        """Start a (sub)config flow, submit one form and wait for `create_entry`."""
        step = await self._rest(session, "POST", path, start_body)
        flow_id = str(step.get("flow_id") or "") if isinstance(step, dict) else ""
        if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", flow_id):
            raise HABridgeError("api_error", f"Kreator HA nie wystartował: {self._describe(step)}")
        done = False
        try:
            step = await self._rest(session, "POST", f"{path}/{flow_id}", user_input)
            for _ in range(_PROGRESS_ATTEMPTS):
                if not str(step.get("type", "")).startswith("progress"):
                    break
                await asyncio.sleep(_PROGRESS_DELAY_SECONDS)
                step = await self._rest(session, "GET", f"{path}/{flow_id}")
            if step.get("type") != "create_entry":
                raise HABridgeError("api_error", f"Kreator HA odrzucił konfigurację: {self._describe(step)}")
            done = True
            return step
        finally:
            if not done:
                try:
                    await self._rest(session, "DELETE", f"{path}/{flow_id}")
                except HABridgeError:
                    pass

    @staticmethod
    def _describe(step: Any) -> str:
        if not isinstance(step, dict):
            return "nieoczekiwana odpowiedź"
        parts = [f"{k}={step[k]}" for k in ("type", "step_id", "reason", "errors") if step.get(k)]
        return ", ".join(parts)[:200] or "brak szczegółów"
