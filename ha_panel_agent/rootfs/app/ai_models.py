"""Attach/detach HA Panel AI models in Home Assistant (stage 1: LLM via the Ollama integration).

The panel never supplies a URL: the add-on composes it from its own `server_url`, and only
config entries created here (remembered in `/data`) are ever removed.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import aiohttp

from .ha_bridge import HABridgeError, HomeAssistantBridge

SUBENTRY_NAME = "HA Panel"
OLLAMA_PATH = "/ollama"
_FLOW_TIMEOUT = aiohttp.ClientTimeout(total=60.0)
_PROGRESS_ATTEMPTS = 30
_PROGRESS_DELAY_SECONDS = 2.0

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

    async def _find_entry(self, session: aiohttp.ClientSession, entry_id: str) -> dict[str, Any] | None:
        entries = await self._rest(session, "GET", "config/config_entries/entry")
        if not isinstance(entries, list):
            raise HABridgeError("api_error", "HA nie zwrócił listy wpisów integracji.")
        return next((e for e in entries if isinstance(e, dict) and e.get("entry_id") == entry_id), None)

    async def status(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        llm = self._load().get("llm")
        if not llm:
            return {"llm": {"attached": False}}
        entry = await self._find_entry(session, str(llm.get("entry_id")))
        if entry is None:
            return {"llm": {"attached": False}}
        return {
            "llm": {
                "attached": bool(llm.get("complete")),
                "entry_state": entry.get("state"),
                "model": llm.get("model"),
                "url": llm.get("url"),
            }
        }

    async def remove(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        async with self._lock:
            removed = await self._remove_own(session)
        return {"removed": removed, "llm": {"attached": False}}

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

    async def apply_llm(
        self,
        session: aiohttp.ClientSession,
        *,
        server_url: str,
        model: str,
        api_key: str,
    ) -> dict[str, Any]:
        url = f"{server_url.strip().rstrip('/')}{OLLAMA_PATH}"
        async with self._lock:
            try:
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
                record = {"entry_id": entry_id, "url": url, "model": model, "complete": False}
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
        return await self.status(session)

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
