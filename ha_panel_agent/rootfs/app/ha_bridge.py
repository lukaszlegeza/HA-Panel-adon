"""Bridge between HA Panel Add-on and Home Assistant Core / Supervisor APIs."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import posixpath
import time
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from .const import (
    DEFAULT_HA_CORE_API_URL,
    DEFAULT_HA_CORE_WS_URL,
    DEFAULT_SUPERVISOR_URL,
)
from .crypto import (
    ALLOWED_CONFIG_FLOW_DOMAINS,
    ALLOWED_FETCH_IMAGE_CONTENT_TYPES,
    MAX_HA_IMAGE_BYTES,
    is_valid_image_signature,
    validate_call_service_target,
    validate_flow_id,
    validate_ha_image_path,
    validate_ha_rest_request,
    validate_upload_image_params,
    validate_ws_command_params,
)

_LOGGER = logging.getLogger(__name__)

ASSIST_PIPELINE_RUN_TIMEOUT_SECONDS = 20.0
ASSIST_PIPELINE_RUN_MAX_EVENTS = 50


def _normalize_assist_pipeline_event(ev: dict[str, Any]) -> dict[str, Any]:
    raw_data = ev.get("data")
    return {
        "type": ev.get("type"),
        "data": raw_data if isinstance(raw_data, dict) else {},
        "timestamp": ev.get("timestamp"),
    }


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
        self._allowed_config_flows: dict[str, tuple[str, float]] = {}
        self._config_flow_ttl_seconds = 600.0
        self._assist_pipeline_timeout = ASSIST_PIPELINE_RUN_TIMEOUT_SECONDS
        self._assist_pipeline_max_events = ASSIST_PIPELINE_RUN_MAX_EVENTS

    def _prune_config_flows(self, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        expired = [fid for fid, (_dom, exp) in self._allowed_config_flows.items() if exp <= current]
        for fid in expired:
            self._allowed_config_flows.pop(fid, None)

    def active_config_flow_ids(self, domain: str = "systemmonitor") -> frozenset[str]:
        self._prune_config_flows()
        return frozenset(fid for fid, (dom, _exp) in self._allowed_config_flows.items() if dom == domain)

    def _register_config_flow(self, flow_id: str, domain: str) -> None:
        now = time.monotonic()
        self._prune_config_flows(now)
        if len(self._allowed_config_flows) >= 64:
            oldest = min(self._allowed_config_flows.items(), key=lambda item: item[1][1])[0]
            self._allowed_config_flows.pop(oldest, None)
        self._allowed_config_flows[flow_id] = (domain, now + self._config_flow_ttl_seconds)

    def _discard_config_flow(self, flow_id: str) -> None:
        self._allowed_config_flows.pop(flow_id, None)

    @staticmethod
    def _build_safe_same_origin_url(base_url: str, relative_path: str) -> str:
        base_clean = base_url.rstrip("/")
        url = f"{base_clean}{relative_path}"
        base_parts = urlsplit(base_clean)
        target_parts = urlsplit(url)
        if (
            target_parts.scheme != base_parts.scheme
            or target_parts.netloc != base_parts.netloc
            or target_parts.query
            or target_parts.fragment
        ):
            raise HABridgeError("api_error", "Niedozwolony docelowy adres URL zapytania do HA.")
        expected_path = f"{base_parts.path.rstrip('/')}{relative_path}"
        if target_parts.path != expected_path or posixpath.normpath(target_parts.path) != expected_path:
            raise HABridgeError("api_error", "Wykryto próbę normalizacji ścieżki URL poza dozwolony zakres.")
        return url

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
                allow_redirects=False,
            ) as resp:
                if 300 <= resp.status < 400:
                    raise HABridgeError(
                        "api_error",
                        f"HA Core API zwrócił niedozwolone przekierowanie HTTP {resp.status}.",
                    )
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

    async def _ws_assist_pipeline_run(
        self,
        session: aiohttp.ClientSession,
        params: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
        max_events: int | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Run `assist_pipeline/run` over HA WS and collect subscription events until `run-end`/`error`."""
        limit_seconds = (
            self._assist_pipeline_timeout
            if timeout_seconds is None
            else float(timeout_seconds)
        )
        limit_events = (
            self._assist_pipeline_max_events
            if max_events is None
            else int(max_events)
        )
        deadline = time.monotonic() + limit_seconds

        async def _recv_json(ws: Any) -> Any:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("assist_pipeline/run timeout")
            return await asyncio.wait_for(ws.receive_json(), timeout=remaining)

        try:
            async with session.ws_connect(self._core_ws_url, timeout=limit_seconds) as ws:
                hello = await _recv_json(ws)
                if not isinstance(hello, dict) or hello.get("type") != "auth_required":
                    raise HABridgeError("api_error", f"Nieoczekiwany handshake HA WS: {hello}")

                await ws.send_json({"type": "auth", "access_token": self._token})
                auth_resp = await _recv_json(ws)
                if not isinstance(auth_resp, dict):
                    raise HABridgeError("api_error", f"Nieoczekiwana odpowiedź auth HA WS: {auth_resp}")
                if auth_resp.get("type") == "auth_invalid":
                    raise HABridgeError("auth_error", str(auth_resp.get("message") or "HA WS auth_invalid"))
                if auth_resp.get("type") != "auth_ok":
                    raise HABridgeError("api_error", f"Nieoczekiwana odpowiedź auth HA WS: {auth_resp}")

                cmd_id = 1
                await ws.send_json({"id": cmd_id, "type": "assist_pipeline/run", **params})

                events: list[dict[str, Any]] = []
                finished = False

                while True:
                    reply = await _recv_json(ws)
                    if not isinstance(reply, dict) or reply.get("id") != cmd_id:
                        continue
                    msg_type = reply.get("type")
                    if msg_type == "result":
                        if not reply.get("success", False):
                            err = reply.get("error") or {}
                            raise HABridgeError(
                                "api_error",
                                f"Błąd komendy HA WS 'assist_pipeline/run': {err.get('message', reply)}",
                            )
                        break
                    if msg_type == "event":
                        ev = reply.get("event")
                        if isinstance(ev, dict) and len(events) < limit_events:
                            norm = _normalize_assist_pipeline_event(ev)
                            events.append(norm)
                            if norm.get("type") in ("run-end", "error") or len(events) >= limit_events:
                                finished = True

                while not finished and len(events) < limit_events:
                    ev_msg = await _recv_json(ws)
                    if not isinstance(ev_msg, dict):
                        continue
                    if ev_msg.get("id") != cmd_id or ev_msg.get("type") != "event":
                        continue
                    ev = ev_msg.get("event")
                    if not isinstance(ev, dict):
                        continue
                    norm = _normalize_assist_pipeline_event(ev)
                    events.append(norm)
                    if norm.get("type") in ("run-end", "error"):
                        break

                return {"events": events}
        except HABridgeError:
            raise
        except TimeoutError as exc:
            raise HABridgeError(
                "connection_error",
                f"Przekroczono limit czasu ({limit_seconds:g}s) dla komendy HA WS 'assist_pipeline/run'.",
            ) from exc
        except (aiohttp.ClientError, ValueError, TypeError) as exc:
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

    async def supervisor_text(self, session: aiohttp.ClientSession, subpath: str) -> str:
        """GET a plain-text Supervisor endpoint (logs); the caller passes a fixed path."""
        if not self._token:
            raise HABridgeError("auth_error", "Brak SUPERVISOR_TOKEN.")
        try:
            async with session.get(
                f"{self._supervisor_url}/{subpath.lstrip('/')}",
                headers={"Authorization": f"Bearer {self._token}", "Accept": "text/plain"},
                timeout=aiohttp.ClientTimeout(total=30.0),
            ) as resp:
                if resp.status >= 400:
                    raise HABridgeError("api_error", f"Supervisor API HTTP {resp.status}")
                return await resp.text()
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd Supervisor API: {exc}") from exc

    async def get_self_options(
        self,
        session: aiohttp.ClientSession,
    ) -> dict[str, Any] | None:
        """Read current add-on options from Supervisor API (`GET /addons/self/info`)."""
        res = await self.get_supervisor_endpoint(session, "addons/self/info")
        data = res.get("data")
        if isinstance(data, dict) and isinstance(data.get("options"), dict):
            return dict(data["options"])
        return None

    async def update_self_options(
        self,
        session: aiohttp.ClientSession,
        options: dict[str, Any],
    ) -> bool:
        """Persist add-on options via Supervisor API (`POST /addons/self/options`). Never logs options."""
        if not self._token:
            _LOGGER.warning("Nie można zapisać konfiguracji dodatku: brak SUPERVISOR_TOKEN.")
            return False
        url = f"{self._supervisor_url}/addons/self/options"
        try:
            async with session.post(
                url,
                headers=self._headers(),
                json={"options": options},
                timeout=aiohttp.ClientTimeout(total=15.0),
                allow_redirects=False,
            ) as resp:
                if resp.status >= 400:
                    _LOGGER.warning(
                        "Supervisor API POST /addons/self/options zwrócił HTTP %s.",
                        resp.status,
                    )
                    return False
                return True
        except (aiohttp.ClientError, TimeoutError) as exc:
            _LOGGER.warning("Błąd zapisu opcji dodatku przez Supervisor API: %s", type(exc).__name__)
            return False
        except Exception as exc:
            _LOGGER.warning("Nieoczekiwany błąd zapisu opcji dodatku przez Supervisor API: %s", type(exc).__name__)
            return False

    async def restart_self(
        self,
        session: aiohttp.ClientSession,
    ) -> bool:
        """Trigger add-on restart via Supervisor API (`POST /addons/self/restart`)."""
        if not self._token:
            _LOGGER.warning("Nie można zrestartować dodatku: brak SUPERVISOR_TOKEN.")
            return False
        url = f"{self._supervisor_url}/addons/self/restart"
        try:
            async with session.post(
                url,
                headers=self._headers(),
                timeout=aiohttp.ClientTimeout(total=15.0),
                allow_redirects=False,
            ) as resp:
                if resp.status >= 400:
                    _LOGGER.warning(
                        "Supervisor API POST /addons/self/restart zwrócił HTTP %s.",
                        resp.status,
                    )
                    return False
                return True
        except (aiohttp.ClientError, TimeoutError) as exc:
            _LOGGER.warning("Błąd restartu dodatku przez Supervisor API: %s", type(exc).__name__)
            return False
        except Exception as exc:
            _LOGGER.warning("Nieoczekiwany błąd restartu dodatku przez Supervisor API: %s", type(exc).__name__)
            return False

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
        try:
            clean_domain, clean_service = validate_call_service_target(domain, service)
        except ValueError as exc:
            raise HABridgeError("api_error", str(exc)) from exc
        payload = service_data or {}
        if clean_domain == "update" and clean_service == "install":
            return await self._trigger_update_install(session, payload)
        self._build_safe_same_origin_url(self._core_api_url, f"/services/{clean_domain}/{clean_service}")
        res = await self._rest_json(
            session,
            "POST",
            f"/services/{clean_domain}/{clean_service}",
            json_body=payload,
        )
        return res if isinstance(res, list) else []

    async def accept_marketplace_warning(self, session: aiohttp.ClientSession) -> None:
        """Accept HA Marketplace warning for the add-on's own HA user (only after explicit panel confirm)."""
        await self._ws_batch(session, [("marketplace/warning/accept", {})])

    async def _trigger_update_install(
        self,
        session: aiohttp.ClientSession,
        service_data: dict[str, Any],
        *,
        ack_wait_seconds: float = 4.0,
    ) -> list[dict[str, Any]]:
        """Trigger HA `update.install` without failing on the 15s RPC timeout.

        WS `call_service` (not REST) because REST hides the HA error message behind a bare HTTP 500.
        The call blocks until backup + download + install finish (often 1–10 minutes on HAOS).
        We wait briefly to catch immediate errors, then acknowledge as in-progress while the
        installation task finishes in the background.
        """
        entity_id = str(service_data.get("entity_id") or "")

        async def _run_install() -> Any:
            command = {"domain": "update", "service": "install", "service_data": service_data}
            try:
                return await asyncio.wait_for(
                    self._ws_batch(session, [("call_service", command)]), timeout=600.0
                )
            except (TypeError, ValueError) as exc:  # socket closed mid-install
                raise HABridgeError("connection_error", f"HA Core zamknął WebSocket: {exc}") from exc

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
            task.result()
            return []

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
        try:
            validated_params = validate_ws_command_params(command_type, params)
        except ValueError as exc:
            raise HABridgeError("api_error", str(exc)) from exc
        if command_type == "assist_pipeline/run":
            return await self._ws_assist_pipeline_run(session, validated_params)
        results = await self._ws_batch(session, [(command_type, validated_params)])
        return results[0] if results else None

    async def ha_rest(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        try:
            http_method, clean_path, category = validate_ha_rest_request(
                method,
                path,
                json_body,
                allowed_config_flow_ids=self.active_config_flow_ids(),
            )
        except ValueError as exc:
            raise HABridgeError("api_error", str(exc)) from exc

        self._build_safe_same_origin_url(self._core_api_url, f"/{clean_path}")
        res = await self._rest_json(
            session,
            http_method,
            f"/{clean_path}",
            json_body=json_body,
        )

        if category == "config_flow_start" and isinstance(res, dict):
            resp_handler = res.get("handler")
            if resp_handler is not None and str(resp_handler) not in ALLOWED_CONFIG_FLOW_DOMAINS:
                raise HABridgeError("api_error", "Nieoczekiwana domena kreatora integracji w odpowiedzi HA.")
            flow_id_raw = res.get("flow_id")
            if flow_id_raw and res.get("type") not in ("create_entry", "abort"):
                try:
                    valid_fid = validate_flow_id(str(flow_id_raw))
                except ValueError as exc:
                    raise HABridgeError("api_error", str(exc)) from exc
                self._register_config_flow(valid_fid, str((json_body or {}).get("handler") or "systemmonitor"))

        elif category == "config_flow_step":
            step_flow_id = clean_path.rsplit("/", 1)[1]
            if http_method == "DELETE":
                self._discard_config_flow(step_flow_id)
            elif isinstance(res, dict):
                resp_handler = res.get("handler")
                if resp_handler is not None and str(resp_handler) not in ALLOWED_CONFIG_FLOW_DOMAINS:
                    self._discard_config_flow(step_flow_id)
                    raise HABridgeError("api_error", "Nieoczekiwana domena kreatora integracji w odpowiedzi HA.")
                if res.get("type") in ("create_entry", "abort"):
                    self._discard_config_flow(step_flow_id)

        return res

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
            result = await self.get_supervisor_endpoint(session, clean)
            # Add-on options hold passwords and keys (also our own); they never leave the home.
            if clean.endswith("/info") and isinstance(result.get("data"), dict):
                result["data"] = {k: v for k, v in result["data"].items() if k != "options"}
            return result
        url = f"{self._supervisor_url}/{clean}"
        is_long = clean.endswith("/update") or clean.endswith("/install") or clean.endswith("/uninstall") or clean == "store/repositories"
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

    async def fetch_ha_image(
        self,
        session: aiohttp.ClientSession,
        picture_path: str,
    ) -> dict[str, Any] | None:
        """Read avatar image bytes from HA Core (`/api/image/serve/...` or `/local/...`, max 2 MB)."""
        try:
            clean = validate_ha_image_path(picture_path)
        except ValueError as exc:
            raise HABridgeError("api_error", str(exc)) from exc

        core_root = self._core_api_url.removesuffix("/api")
        url = self._build_safe_same_origin_url(core_root, clean)
        try:
            async with session.get(
                url,
                headers={"Authorization": f"Bearer {self._token}"},
                timeout=self._timeout,
                allow_redirects=False,
            ) as resp:
                if 300 <= resp.status < 400:
                    raise HABridgeError(
                        "api_error",
                        f"Odrzucono przekierowanie (HTTP {resp.status}) podczas pobierania obrazu HA.",
                    )
                if resp.status >= 400:
                    return None

                raw_ctype = None
                content_length = None
                for hdr_k, hdr_v in resp.headers.items():
                    low_k = hdr_k.lower()
                    if low_k == "content-type" and raw_ctype is None:
                        raw_ctype = hdr_v
                    elif low_k == "content-length" and content_length is None:
                        content_length = hdr_v

                ctype = (raw_ctype or "").split(";")[0].strip().lower()
                if ctype not in ALLOWED_FETCH_IMAGE_CONTENT_TYPES:
                    raise HABridgeError(
                        "api_error",
                        f"Niedozwolony typ zawartości odpowiedzi obrazu HA: '{ctype or 'brak'}'.",
                    )

                if content_length is not None:
                    try:
                        parsed_len = int(content_length)
                    except ValueError as exc:
                        raise HABridgeError("api_error", "Nieprawidłowy nagłówek Content-Length odpowiedzi obrazu HA.") from exc
                    if parsed_len < 0 or parsed_len > MAX_HA_IMAGE_BYTES:
                        raise HABridgeError("api_error", "Obraz HA przekracza maksymalny rozmiar 2 MB.")

                content_stream = getattr(resp, "content", None)
                if content_stream is not None and hasattr(content_stream, "iter_chunked"):
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in content_stream.iter_chunked(64 * 1024):
                        total += len(chunk)
                        if total > MAX_HA_IMAGE_BYTES:
                            raise HABridgeError("api_error", "Obraz HA przekracza maksymalny rozmiar 2 MB.")
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                else:
                    raw = await resp.read()
                    if len(raw) > MAX_HA_IMAGE_BYTES:
                        raise HABridgeError("api_error", "Obraz HA przekracza maksymalny rozmiar 2 MB.")

                if not is_valid_image_signature(ctype, raw):
                    raise HABridgeError("api_error", "Odpowiedź z HA nie zawiera poprawnego pliku obrazu.")

                return {
                    "content_b64": base64.b64encode(raw).decode("ascii"),
                    "content_type": ctype,
                }
        except HABridgeError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd pobierania zdjęcia z HA: {exc}") from exc

    async def upload_ha_image(
        self,
        session: aiohttp.ClientSession,
        *,
        filename: str,
        content_b64: str,
        content_type: str,
    ) -> dict[str, Any]:
        """Upload avatar image to HA Core `/api/image` (PNG/JPEG/WEBP, max 2 MB)."""
        try:
            clean_filename, clean_ctype, raw = validate_upload_image_params(
                filename=filename,
                content_type=content_type,
                content_b64=content_b64,
            )
        except ValueError as exc:
            raise HABridgeError("api_error", str(exc)) from exc

        form = aiohttp.FormData()
        form.add_field("file", raw, filename=clean_filename, content_type=clean_ctype)
        url = self._build_safe_same_origin_url(self._core_api_url, "/image")
        try:
            async with session.post(
                url,
                headers={"Authorization": f"Bearer {self._token}"},
                data=form,
                timeout=aiohttp.ClientTimeout(total=25.0),
                allow_redirects=False,
            ) as resp:
                if 300 <= resp.status < 400:
                    raise HABridgeError(
                        "api_error",
                        f"Odrzucono przekierowanie (HTTP {resp.status}) podczas przesyłania zdjęcia do HA.",
                    )
                if resp.status in (401, 403):
                    raise HABridgeError("auth_error", "Home Assistant Core odrzucił uprawnienia dla /api/image.")
                if resp.status >= 400:
                    body = await resp.text()
                    raise HABridgeError("api_error", f"HA /api/image HTTP {resp.status}: {body[:250]}")
                data = await resp.json()
                return dict(data) if isinstance(data, dict) else {}
        except HABridgeError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise HABridgeError("connection_error", f"Błąd przesyłania zdjęcia do HA: {exc}") from exc
