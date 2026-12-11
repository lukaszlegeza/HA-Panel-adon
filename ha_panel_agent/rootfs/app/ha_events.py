"""Home Assistant Core WebSocket event watcher with area classification and debounce."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

import aiohttp

from .const import CHANGED_DEBOUNCE_SECONDS

if TYPE_CHECKING:
    from .ha_bridge import HomeAssistantBridge

_LOGGER = logging.getLogger(__name__)

SUBSCRIBED_EVENT_TYPES: tuple[str, ...] = (
    "entity_registry_updated",
    "automation_reloaded",
    "state_changed",
    "repairs_issue_registry_updated",
    "area_registry_updated",
    "label_registry_updated",
    "category_registry_updated",
    "device_registry_updated",
)

_REGISTRY_EVENT_TYPES = frozenset(
    {
        "area_registry_updated",
        "label_registry_updated",
        "category_registry_updated",
        "device_registry_updated",
    }
)

_SNAPSHOT_AREAS = frozenset({"updates", "repairs"})
ALL_CHANGE_AREAS = frozenset({"entities", "automations", "updates", "repairs", "registries"})

ChangedCallback = Callable[[list[str], bool], Awaitable[None] | None]


def classify_event(event: Any) -> set[str]:
    """Map a Home Assistant event payload to panel refresh areas."""
    if not isinstance(event, dict):
        return set()

    event_type = event.get("event_type")
    if event_type == "state_changed":
        data = event.get("data")
        if isinstance(data, dict):
            entity_id = data.get("entity_id")
            if isinstance(entity_id, str) and entity_id.startswith("update."):
                return {"updates"}
        return set()

    if event_type == "entity_registry_updated":
        areas = {"entities"}
        data = event.get("data")
        if isinstance(data, dict):
            entity_id = data.get("entity_id")
            if isinstance(entity_id, str) and entity_id.startswith("automation."):
                areas.add("automations")
            old_entity_id = data.get("old_entity_id")
            if isinstance(old_entity_id, str) and old_entity_id.startswith("automation."):
                areas.add("automations")
        return areas

    if event_type == "automation_reloaded":
        return {"automations"}

    if event_type == "repairs_issue_registry_updated":
        return {"repairs"}

    if event_type in _REGISTRY_EVENT_TYPES:
        return {"registries"}

    return set()


class HAEventWatcher:
    """Subscribes to selected HA Core WS events and emits debounced area updates."""

    def __init__(
        self,
        bridge: HomeAssistantBridge,
        on_changed: ChangedCallback,
        *,
        debounce_seconds: float = CHANGED_DEBOUNCE_SECONDS,
        initial_backoff_seconds: float = 5.0,
        max_backoff_seconds: float = 60.0,
    ) -> None:
        self._bridge = bridge
        self._on_changed = on_changed
        self._debounce_seconds = float(debounce_seconds)
        self._initial_backoff_seconds = float(initial_backoff_seconds)
        self._max_backoff_seconds = float(max_backoff_seconds)
        self._stop_event = asyncio.Event()
        self._pending_areas: set[str] = set()
        self._flush_task: asyncio.Task[None] | None = None
        self._session_subscribed = False

    def stop(self) -> None:
        self._stop_event.set()
        if self._flush_task is not None and not self._flush_task.done():
            self._flush_task.cancel()
        self._pending_areas.clear()

    def record_event(self, event: Any) -> None:
        if self._stop_event.is_set():
            return
        areas = classify_event(event)
        if not areas:
            return
        self._pending_areas.update(areas)
        if self._flush_task is None or self._flush_task.done():
            self._flush_task = asyncio.create_task(self._flush_after_delay())

    async def _flush_after_delay(self) -> None:
        try:
            await asyncio.sleep(self._debounce_seconds)
            if self._stop_event.is_set() or not self._pending_areas:
                return
            areas = sorted(self._pending_areas)
            self._pending_areas.clear()
            self._flush_task = None
            snapshot = bool(_SNAPSHOT_AREAS.intersection(areas))
            result = self._on_changed(areas, snapshot)
            if inspect.isawaitable(result):
                await result
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOGGER.warning("Błąd obsługi zgrupowanych zdarzeń HA: %s", exc)

    async def _cancel_flush_task(self) -> None:
        task = self._flush_task
        self._flush_task = None
        self._pending_areas.clear()
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    def _handle_ws_message(self, payload: Any) -> None:
        if not isinstance(payload, dict):
            return
        msg_type = payload.get("type")
        if msg_type == "event":
            self.record_event(payload.get("event"))
        elif msg_type == "result" and not payload.get("success", True):
            err = payload.get("error") or {}
            _LOGGER.warning(
                "Błąd subskrypcji zdarzeń HA WS (id=%s): %s",
                payload.get("id"),
                err.get("message", err),
            )

    async def _wait_next_msg(self, ws: Any) -> Any:
        recv_task = asyncio.create_task(ws.receive())
        stop_task = asyncio.create_task(self._stop_event.wait())
        try:
            done, pending = await asyncio.wait(
                {recv_task, stop_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
        except asyncio.CancelledError:
            for task in (recv_task, stop_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(recv_task, stop_task, return_exceptions=True)
            raise

        for task in pending:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        if stop_task in done:
            if recv_task in done and not recv_task.cancelled():
                recv_task.exception()
            return None
        return recv_task.result()

    async def _listen_once(self, session: aiohttp.ClientSession) -> None:
        ws_url = self._bridge._core_ws_url
        token = self._bridge._token

        async with session.ws_connect(ws_url, timeout=15.0, heartbeat=30.0) as ws:
            hello = await asyncio.wait_for(ws.receive_json(), timeout=15.0)
            if not isinstance(hello, dict) or hello.get("type") != "auth_required":
                raise RuntimeError(f"Nieoczekiwany handshake HA WS: {hello}")

            await ws.send_json({"type": "auth", "access_token": token})
            auth_resp = await asyncio.wait_for(ws.receive_json(), timeout=15.0)
            if not isinstance(auth_resp, dict) or auth_resp.get("type") != "auth_ok":
                raise RuntimeError(f"Błąd autoryzacji HA WS: {auth_resp}")

            for sub_id, event_type in enumerate(SUBSCRIBED_EVENT_TYPES, start=1):
                await ws.send_json(
                    {
                        "id": sub_id,
                        "type": "subscribe_events",
                        "event_type": event_type,
                    }
                )
            self._session_subscribed = True

            close_types = {aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR}
            for extra_name in ("CLOSE", "CLOSING"):
                extra_val = getattr(aiohttp.WSMsgType, extra_name, None)
                if extra_val is not None:
                    close_types.add(extra_val)

            while not self._stop_event.is_set():
                msg = await self._wait_next_msg(ws)
                if msg is None:
                    break
                if msg.type == aiohttp.WSMsgType.TEXT:
                    try:
                        payload = json.loads(msg.data)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    self._handle_ws_message(payload)
                elif msg.type in close_types:
                    break

    async def run(self, session: aiohttp.ClientSession) -> None:
        backoff = self._initial_backoff_seconds
        try:
            while not self._stop_event.is_set():
                self._session_subscribed = False
                try:
                    await self._listen_once(session)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    if self._session_subscribed:
                        backoff = self._initial_backoff_seconds
                    _LOGGER.warning(
                        "Przerwano nasłuch zdarzeń HA WS (%s). Ponowna próba za %.0fs.",
                        exc,
                        backoff,
                    )
                else:
                    if self._session_subscribed:
                        backoff = self._initial_backoff_seconds

                if self._stop_event.is_set():
                    break
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                except TimeoutError:
                    pass
                if not self._session_subscribed:
                    backoff = min(backoff * 2, self._max_backoff_seconds)
        finally:
            await self._cancel_flush_task()
