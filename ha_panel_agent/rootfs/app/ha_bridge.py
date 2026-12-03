"""Bridge between HA Panel Add-on and Home Assistant Core / Supervisor APIs."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import aiohttp

from .const import (
    DEFAULT_HA_CORE_API_URL,
    DEFAULT_HA_CORE_WS_URL,
    DEFAULT_SUPERVISOR_URL,
)

_LOGGER = logging.getLogger(__name__)


def extract_updates(states: list[dict[str, Any]]) -> list[dict[str, Any]]:
    updates: list[dict[str, Any]] = []
    for entity in states:
        eid = str(entity.get("entity_id") or "")
        if not eid.startswith("update.") or entity.get("state") != "on":
            continue
        attrs = entity.get("attributes") or {}
        updates.append(
            {
                "entity_id": eid,
                "title": attrs.get("title") or attrs.get("friendly_name"),
                "installed_version": attrs.get("installed_version"),
                "latest_version": attrs.get("latest_version"),
                "release_url": attrs.get("release_url"),
                "skipped_version": attrs.get("skipped_version"),
                "in_progress": bool(attrs.get("in_progress", False)),
            }
        )
    return updates


class HABridgeError(Exception):
    """Raised when communication with local Home Assistant Core/Supervisor fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class HomeAssistantBridge:
    """Async client talking to HA Core REST/WebSocket and Supervisor APIs using SUPERVISOR_TOKEN."""

    def __init__(
        self,
        *,
        token: str | None = None,
        core_api_url: str | None = None,
        core_ws_url: str | None = None,
        supervisor_url: str | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._token = token if token is not None else os.environ.get("SUPERVISOR_TOKEN", "")
        self._core_api_url = (
            core_api_url or os.environ.get("HA_CORE_API_URL") or DEFAULT_HA_CORE_API_URL
        ).rstrip("/")
        self._core_ws_url = core_ws_url or os.environ.get("HA_CORE_WS_URL") or DEFAULT_HA_CORE_WS_URL
        self._supervisor_url = (
            supervisor_url or os.environ.get("SUPERVISOR_URL") or DEFAULT_SUPERVISOR_URL
        ).rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    async def _rest_json(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        optional: bool = False,
        timeout: aiohttp.ClientTimeout | None = None,
    ) -> Any:
        url = f"{self._core_api_url}/{path.lstrip('/')}"
        try:
            async with session.request(
                method,
                url,
                headers=self._headers(),
                json=json_body,
                timeout=timeout or self._timeout,
            ) as resp:
                if resp.status in (401, 403):
                    raise HABridgeError("auth_error", "Home Assistant Core odrzucił SUPERVISOR_TOKEN.")
                if resp.status >= 400:
                    if optional:
                        return None
                    body = await resp.text()
                    raise HABridgeError("api_error", f"HA Core API HTTP {resp.status}: {body[:300]}")
                if resp.content_type == "application/json":
                    return await resp.json()
                text = await resp.text()
                return text
        except HABridgeError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd połączenia z HA Core API: {exc}") from exc

    async def _rest_text(self, session: aiohttp.ClientSession, path: str) -> str:
        url = f"{self._core_api_url}/{path.lstrip('/')}"
        try:
            async with session.get(url, headers=self._headers(), timeout=self._timeout) as resp:
                if resp.status in (401, 403):
                    raise HABridgeError("auth_error", "Home Assistant Core odrzucił SUPERVISOR_TOKEN.")
                if resp.status >= 400:
                    return ""
                return await resp.text()
        except HABridgeError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd odczytu logu HA Core: {exc}") from exc

    async def _ws_batch(
        self,
        session: aiohttp.ClientSession,
        commands: list[tuple[str, dict[str, Any]]],
        *,
        allow_individual_errors: bool = False,
    ) -> list[Any]:
        if not commands:
            return []
        try:
            async with session.ws_connect(self._core_ws_url, timeout=15.0) as ws:
                hello = await ws.receive_json()
                if hello.get("type") != "auth_required":
                    raise HABridgeError("api_error", f"Nieoczekiwany handshake HA WS: {hello}")

                await ws.send_json({"type": "auth", "access_token": self._token})
                auth_resp = await ws.receive_json()
                if auth_resp.get("type") == "auth_invalid":
                    raise HABridgeError("auth_error", str(auth_resp.get("message") or "HA WS auth_invalid"))
                if auth_resp.get("type") != "auth_ok":
                    raise HABridgeError("api_error", f"Nieoczekiwana odpowiedź auth HA WS: {auth_resp}")

                results: list[Any] = []
                for idx, (cmd_type, params) in enumerate(commands, start=1):
                    await ws.send_json({"id": idx, "type": cmd_type, **params})
                    while True:
                        reply = await ws.receive_json()
                        if reply.get("id") == idx:
                            break
                    if not reply.get("success", False):
                        if allow_individual_errors:
                            results.append(None)
                            continue
                        err = reply.get("error") or {}
                        raise HABridgeError(
                            "api_error",
                            f"Błąd komendy HA WS '{cmd_type}': {err.get('message', reply)}",
                        )
                    results.append(reply.get("result"))
                return results
        except HABridgeError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd HA Core WebSocket: {exc}") from exc

    async def get_config(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        data = await self._rest_json(session, "GET", "/config")
        return data if isinstance(data, dict) else {}

    async def check_connection(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        api_status = await self._rest_json(session, "GET", "/")
        config = await self.get_config(session)
        return {
            "message": api_status.get("message", "API running.") if isinstance(api_status, dict) else "API running.",
            "version": config.get("version"),
            "location_name": config.get("location_name"),
        }

    async def get_states(self, session: aiohttp.ClientSession) -> list[dict[str, Any]]:
        data = await self._rest_json(session, "GET", "/states")
        return data if isinstance(data, list) else []

    async def get_state(self, session: aiohttp.ClientSession, entity_id: str) -> dict[str, Any]:
        data = await self._rest_json(session, "GET", f"/states/{entity_id}", optional=True)
        return data if isinstance(data, dict) else {}

    async def get_repairs_issues(self, session: aiohttp.ClientSession) -> list[dict[str, Any]]:
        try:
            res = await self._ws_batch(session, [("repairs/list_issues", {})], allow_individual_errors=True)
            payload = res[0] if res and isinstance(res[0], dict) else {}
            return list(payload.get("issues") or [])
        except HABridgeError:
            return []

    async def ignore_repair_issue(
        self,
        session: aiohttp.ClientSession,
        domain: str,
        issue_id: str,
        *,
        ignore: bool = True,
    ) -> None:
        await self._ws_batch(
            session,
            [("repairs/ignore_issue", {"domain": domain, "issue_id": issue_id, "ignore": ignore})],
        )

    async def get_supervisor_endpoint(
        self,
        session: aiohttp.ClientSession,
        subpath: str,
    ) -> dict[str, Any]:
        if not self._token:
            _LOGGER.warning("Supervisor API niedostępne dla '%s': brak SUPERVISOR_TOKEN.", subpath)
            return {"data": None, "reason": "missing_supervisor_token"}
        clean = subpath.lstrip("/")
        url = f"{self._supervisor_url}/{clean}"
        req_timeout = (
            aiohttp.ClientTimeout(total=35.0)
            if clean == "store" or clean.startswith("store/")
            else aiohttp.ClientTimeout(total=20.0)
        )
        try:
            async with session.get(url, headers=self._headers(), timeout=req_timeout) as resp:
                if resp.status in (401, 403):
                    _LOGGER.warning("Supervisor API '%s' zwrócił HTTP %s (forbidden).", clean, resp.status)
                    return {"data": None, "reason": "forbidden"}
                if resp.status >= 400:
                    body = await resp.text()
                    _LOGGER.warning("Supervisor API '%s' zwrócił HTTP %s: %s", clean, resp.status, body[:200])
                    return {"data": None, "reason": f"http_{resp.status}"}
                raw = await resp.json()
                data = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
                return {"data": data, "reason": None}
        except TimeoutError:
            _LOGGER.warning("Timeout Supervisor API dla '%s'.", clean)
            return {"data": None, "reason": "timeout"}
        except Exception as exc:
            _LOGGER.warning("Błąd Supervisor API dla '%s': %s", clean, exc)
            return {"data": None, "reason": "unavailable"}

    async def get_registries(
        self,
        session: aiohttp.ClientSession,
        params: dict[str, Any],
    ) -> dict[str, list[dict[str, Any]]]:
        cmd_map: list[tuple[str, str, dict[str, Any]]] = []
        if params.get("include_devices"):
            cmd_map.append(("devices", "config/device_registry/list", {}))
        if params.get("include_entities"):
            cmd_map.append(("entities", "config/entity_registry/list", {}))
        if params.get("include_areas"):
            cmd_map.append(("areas", "config/area_registry/list", {}))
        if params.get("include_config_entries"):
            cmd_map.append(("config_entries", "config_entries/get", {}))
        if params.get("include_automation_categories"):
            cmd_map.append(
                ("automation_categories", "config/category_registry/list", {"scope": "automation"})
            )
        if params.get("include_zones"):
            cmd_map.append(("zones", "zone/list", {}))
        if params.get("include_labels"):
            cmd_map.append(("labels", "config/label_registry/list", {}))
        if not cmd_map:
            return {}
        results = await self._ws_batch(
            session,
            [(cmd, cmd_params) for _, cmd, cmd_params in cmd_map],
            allow_individual_errors=True,
        )
        output: dict[str, list[dict[str, Any]]] = {}
        for (key, _, _), res in zip(cmd_map, results, strict=True):
            output[key] = list(res) if isinstance(res, list) else []
        return output

    async def get_error_log(self, session: aiohttp.ClientSession) -> dict[str, str]:
        raw = await self._rest_text(session, "/error_log")
        return {"log": raw[-65536:]}

    async def fetch_diagnostics(self, session: aiohttp.ClientSession) -> dict[str, Any]:
        config = await self.get_config(session)
        states = await self.get_states(session)
        repairs = await self.get_repairs_issues(session)
        return {
            "ha_version": config.get("version"),
            "location_name": config.get("location_name"),
            "available_updates": extract_updates(states),
            "repairs_issues": repairs,
            "warning": None,
        }

    async def call_service(
        self,
        session: aiohttp.ClientSession,
        domain: str,
        service: str,
        service_data: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        payload = service_data or {}
        if domain == "update" and service == "install":
            return await self._trigger_update_install(session, payload)
        res = await self._rest_json(
            session,
            "POST",
            f"/services/{domain}/{service}",
            json_body=payload,
        )
        return res if isinstance(res, list) else []

    async def _trigger_update_install(
        self,
        session: aiohttp.ClientSession,
        service_data: dict[str, Any],
        *,
        ack_wait_seconds: float = 4.0,
    ) -> list[dict[str, Any]]:
        """Trigger HA `update.install` without failing on the 15s RPC timeout.

        HA Core's REST `/services/update/install` blocks until backup + download + install finish
        (often 1–10 minutes on HAOS). We wait briefly to catch immediate validation/auth errors,
        then acknowledge as in-progress while the installation task finishes in the background.
        """
        long_timeout = aiohttp.ClientTimeout(total=600.0)
        entity_id = str(service_data.get("entity_id") or "")

        async def _run_install() -> Any:
            return await self._rest_json(
                session,
                "POST",
                "/services/update/install",
                json_body=service_data,
                timeout=long_timeout,
            )

        task: asyncio.Task[Any] = asyncio.create_task(_run_install())
        self._bg_tasks.add(task)

        def _on_done(t: asyncio.Task[Any]) -> None:
            self._bg_tasks.discard(t)
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                _LOGGER.warning("Tło update.install dla '%s' zakończone błędem: %s", entity_id, exc)

        task.add_done_callback(_on_done)

        done, _ = await asyncio.wait({task}, timeout=ack_wait_seconds)
        if task in done:
            res = task.result()
            return res if isinstance(res, list) else []

        # Still running after ack_wait_seconds -> HAOS is actively backing up / downloading / installing
        current_state: dict[str, Any] = {}
        if entity_id:
            try:
                current_state = await self.get_state(session, entity_id)
            except Exception:
                current_state = {}
        attrs = dict(current_state.get("attributes") or {})
        attrs["in_progress"] = True
        return [
            {
                "entity_id": entity_id,
                "state": current_state.get("state", "on"),
                "attributes": attrs,
            }
        ]

    async def get_automation_details(
        self,
        session: aiohttp.ClientSession,
        automation_id: str,
    ) -> dict[str, Any]:
        cfg = await self._rest_json(
            session,
            "GET",
            f"/config/automation/config/{automation_id}",
            optional=True,
        )
        traces: list[dict[str, Any]] = []
        try:
            ws_res = await self._ws_batch(
                session,
                [("trace/list", {"domain": "automation", "item_id": automation_id})],
                allow_individual_errors=True,
            )
            if ws_res and isinstance(ws_res[0], list):
                traces = ws_res[0]
        except HABridgeError:
            traces = []
        return {
            "config": cfg if isinstance(cfg, dict) else None,
            "traces": traces,
        }

    async def write_logbook_denial(
        self,
        session: aiohttp.ClientSession,
        method: str,
        reason: str,
    ) -> None:
        try:
            await self._rest_json(
                session,
                "POST",
                "/services/logbook/log",
                json_body={
                    "name": "HA Panel Agent",
                    "message": f"Zablokowano zdalną komendę '{method}' (polityka lokalna): {reason}",
                    "domain": "ha_panel_agent",
                },
                optional=True,
            )
        except Exception:
            _LOGGER.warning("HA Panel Agent blocked '%s': %s", method, reason)

    async def ws_command(
        self,
        session: aiohttp.ClientSession,
        command_type: str,
        params: dict[str, Any] | None = None,
    ) -> Any:
        results = await self._ws_batch(session, [(command_type, dict(params or {}))])
        return results[0] if results else None

    async def ha_rest(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        clean = path.lstrip("/")
        if clean.startswith("api/"):
            clean = clean.removeprefix("api/")
        return await self._rest_json(
            session,
            method.upper(),
            f"/{clean}",
            json_body=json_body,
        )

    async def supervisor_action(
        self,
        session: aiohttp.ClientSession,
        method: str,
        subpath: str,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not self._token:
            return {"data": None, "reason": "unavailable"}
        clean = subpath.lstrip("/")
        http_method = method.upper()
        if http_method == "GET":
            return await self.get_supervisor_endpoint(session, clean)
        url = f"{self._supervisor_url}/{clean}"
        is_long = clean.endswith("/update") or clean.endswith("/install") or clean.endswith("/uninstall")
        timeout = aiohttp.ClientTimeout(total=600.0 if is_long else 60.0)
        try:
            async with session.request(
                http_method,
                url,
                headers=self._headers(),
                json=json_body,
                timeout=timeout,
            ) as resp:
                if resp.status in (401, 403):
                    raise HABridgeError("auth_error", "Supervisor odrzucił uprawnienia dla tej operacji dodatku.")
                if resp.status >= 400:
                    body = await resp.text()
                    raise HABridgeError("api_error", f"Supervisor API HTTP {resp.status}: {body[:300]}")
                if resp.content_type == "application/json":
                    raw = await resp.json()
                    data = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
                    return {"data": data, "reason": None}
                return {"data": {"ok": True}, "reason": None}
        except HABridgeError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd Supervisor API: {exc}") from exc
