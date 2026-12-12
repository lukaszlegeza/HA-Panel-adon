"""Tests for Add-on v0.3.19: HA Core WS event watcher, debounce, changed push, and periodic snapshot."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from test_addon import ADDON_DIR, _ensure_aiohttp_stub
from ha_panel_addon.const import (
    ADDON_VERSION,
    CHANGED_DEBOUNCE_SECONDS,
    SNAPSHOT_PUSH_INTERVAL_SECONDS,
)
from ha_panel_addon.state_store import CredentialsStore


class _FakeHAEventWS:
    """In-memory mock of `aiohttp.ClientWebSocketResponse` for HA event subscription tests."""

    def __init__(
        self,
        handshake: list[Any],
        messages: list[Any],
        *,
        hold_open: bool = True,
    ) -> None:
        self._handshake = list(handshake)
        self._messages = list(messages)
        self._hold_open = hold_open
        self.sent: list[dict[str, Any]] = []
        self.closed = False

    async def __aenter__(self) -> "_FakeHAEventWS":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.closed = True

    async def send_json(self, data: dict[str, Any]) -> None:
        self.sent.append(dict(data))

    async def receive_json(self) -> Any:
        if not self._handshake:
            raise RuntimeError("Unexpected receive_json")
        item = self._handshake.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def receive(self) -> Any:
        if self._messages:
            item = self._messages.pop(0)
            if isinstance(item, Exception):
                raise item
            if callable(item):
                return await item()
            return item
        if self._hold_open:
            await asyncio.Future()
        import aiohttp

        return SimpleNamespace(type=aiohttp.WSMsgType.CLOSED, data=None)


class _FakeWSSession:
    """In-memory mock of `aiohttp.ClientSession` yielding scripted WS connections."""

    def __init__(self, connections: list[Any]) -> None:
        self._connections = list(connections)
        self.connect_calls: list[tuple[str, dict[str, Any]]] = []

    def ws_connect(self, url: str, **kwargs: Any) -> Any:
        self.connect_calls.append((url, kwargs))
        if not self._connections:
            raise RuntimeError("No more fake WS connections")
        conn = self._connections.pop(0)
        if isinstance(conn, Exception):
            raise conn
        return conn


def test_v0319_constants_version_and_changelog() -> None:
    assert ADDON_VERSION == "0.3.26"
    assert CHANGED_DEBOUNCE_SECONDS == 10
    assert SNAPSHOT_PUSH_INTERVAL_SECONDS == 900

    config_yaml = (ADDON_DIR / "config.yaml").read_text(encoding="utf-8")
    assert 'version: "0.3.26"' in config_yaml

    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 0.3.19" in changelog
    assert "changed" in changelog
    assert "snapshot_push" in changelog


def test_v0319_classify_event_all_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_events import classify_event

    assert classify_event(
        {"event_type": "entity_registry_updated", "data": {"entity_id": "light.salon"}}
    ) == {"entities"}
    assert classify_event(
        {"event_type": "entity_registry_updated", "data": {"entity_id": "automation.noc"}}
    ) == {"entities", "automations"}
    assert classify_event(
        {"event_type": "entity_registry_updated", "data": {"old_entity_id": "automation.old"}}
    ) == {"entities", "automations"}
    assert classify_event({"event_type": "entity_registry_updated", "data": None}) == {"entities"}

    assert classify_event({"event_type": "automation_reloaded", "data": {}}) == {"automations"}

    assert classify_event(
        {"event_type": "state_changed", "data": {"entity_id": "update.home_assistant_core_update"}}
    ) == {"updates"}
    assert classify_event(
        {"event_type": "state_changed", "data": {"entity_id": "light.x"}}
    ) == set()
    assert classify_event(
        {"event_type": "state_changed", "data": {"entity_id": "sensor.temperature"}}
    ) == set()
    assert classify_event({"event_type": "state_changed", "data": {}}) == set()
    assert classify_event({"event_type": "state_changed", "data": None}) == set()

    assert classify_event({"event_type": "repairs_issue_registry_updated", "data": {}}) == {"repairs"}

    for reg_ev in ("area_registry_updated", "label_registry_updated", "device_registry_updated"):
        assert classify_event({"event_type": reg_ev, "data": {}}) == {"registries"}

    for ignored in (
        None,
        "not-a-dict",
        {},
        {"event_type": "call_service", "data": {}},
        {"event_type": "time_changed", "data": {}},
    ):
        assert classify_event(ignored) == set()


def test_v0319_debounce_coalesces_storm_and_sets_snapshot_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HomeAssistantBridge
    from ha_panel_addon.ha_events import HAEventWatcher

    received: list[tuple[list[str], bool]] = []
    flushed = asyncio.Event()

    async def _on_changed(areas: list[str], snapshot: bool) -> None:
        received.append((areas, snapshot))
        flushed.set()

    async def _run() -> None:
        watcher = HAEventWatcher(
            HomeAssistantBridge(token="sup-token"),
            _on_changed,
            debounce_seconds=0.05,
        )
        # Storm of ignored and relevant events within one debounce window
        for idx in range(20):
            watcher.record_event({"event_type": "state_changed", "data": {"entity_id": f"light.l_{idx}"}})
        watcher.record_event({"event_type": "entity_registry_updated", "data": {"entity_id": "sensor.t1"}})
        watcher.record_event({"event_type": "entity_registry_updated", "data": {"entity_id": "automation.a1"}})
        watcher.record_event({"event_type": "area_registry_updated", "data": {}})
        watcher.record_event({"event_type": "state_changed", "data": {"entity_id": "update.core"}})
        watcher.record_event({"event_type": "automation_reloaded", "data": {}})

        assert received == []
        await asyncio.wait_for(flushed.wait(), timeout=1.0)
        assert received == [(["automations", "entities", "registries", "updates"], True)]

        # Second wave after quiet period without updates/repairs -> snapshot=False
        flushed.clear()
        watcher.record_event({"event_type": "device_registry_updated", "data": {}})
        watcher.record_event({"event_type": "label_registry_updated", "data": {}})
        await asyncio.wait_for(flushed.wait(), timeout=1.0)
        assert received[-1] == (["registries"], False)

        # Repairs event -> snapshot=True
        flushed.clear()
        watcher.record_event({"event_type": "repairs_issue_registry_updated", "data": {}})
        await asyncio.wait_for(flushed.wait(), timeout=1.0)
        assert received[-1] == (["repairs"], True)

        watcher.stop()

    asyncio.run(_run())


def test_v0319_watcher_subscribes_7_events_and_handles_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    import aiohttp
    from ha_panel_addon.ha_bridge import HomeAssistantBridge
    from ha_panel_addon.ha_events import HAEventWatcher, SUBSCRIBED_EVENT_TYPES

    def _text(payload: dict[str, Any]) -> Any:
        return SimpleNamespace(type=aiohttp.WSMsgType.TEXT, data=json.dumps(payload))

    raw_frames: list[dict[str, Any]] = [
        *({"id": i, "type": "result", "success": True, "result": None} for i in range(1, 8)),
        {
            "id": 3,
            "type": "event",
            "event": {"event_type": "state_changed", "data": {"entity_id": "light.salon"}},
        },
        {
            "id": 1,
            "type": "event",
            "event": {"event_type": "entity_registry_updated", "data": {"entity_id": "automation.noc"}},
        },
        {
            "id": 3,
            "type": "event",
            "event": {"event_type": "state_changed", "data": {"entity_id": "update.ha_core"}},
        },
    ]
    ws = _FakeHAEventWS(
        handshake=[
            {"type": "auth_required", "ha_version": "2026.12.0"},
            {"type": "auth_ok", "ha_version": "2026.12.0"},
        ],
        messages=[_text(frame) for frame in raw_frames],
    )
    session = _FakeWSSession([ws])
    bridge = HomeAssistantBridge(token="sup-token", core_ws_url="ws://supervisor/core/websocket")

    received: list[tuple[list[str], bool]] = []
    got_cb = asyncio.Event()

    async def _on_changed(areas: list[str], snapshot: bool) -> None:
        received.append((areas, snapshot))
        got_cb.set()

    async def _run() -> None:
        watcher = HAEventWatcher(bridge, _on_changed, debounce_seconds=0.05)
        task = asyncio.create_task(watcher.run(session))  # type: ignore[arg-type]
        try:
            await asyncio.wait_for(got_cb.wait(), timeout=1.0)
        finally:
            watcher.stop()
            await asyncio.wait_for(task, timeout=1.0)

    asyncio.run(_run())

    assert session.connect_calls[0][0] == "ws://supervisor/core/websocket"
    assert ws.sent[0] == {"type": "auth", "access_token": "sup-token"}
    subs = ws.sent[1:]
    assert len(subs) == 8
    assert [s["type"] for s in subs] == ["subscribe_events"] * 8
    assert [s["id"] for s in subs] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert [s["event_type"] for s in subs] == list(SUBSCRIBED_EVENT_TYPES)
    assert received == [(["automations", "entities", "updates"], True)]


def test_v0319_watcher_reconnects_after_error_without_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    import aiohttp
    from ha_panel_addon.ha_bridge import HomeAssistantBridge
    from ha_panel_addon.ha_events import HAEventWatcher

    ws_second = _FakeHAEventWS(
        handshake=[
            {"type": "auth_required"},
            {"type": "auth_ok"},
        ],
        messages=[
            SimpleNamespace(
                type=aiohttp.WSMsgType.TEXT,
                data=json.dumps(
                    {
                        "id": 4,
                        "type": "event",
                        "event": {"event_type": "repairs_issue_registry_updated", "data": {}},
                    }
                ),
            )
        ],
    )
    session = _FakeWSSession([ConnectionError("HA restarting"), ws_second])
    bridge = HomeAssistantBridge(token="sup-token")

    received: list[tuple[list[str], bool]] = []
    got_cb = asyncio.Event()

    async def _on_changed(areas: list[str], snapshot: bool) -> None:
        received.append((areas, snapshot))
        got_cb.set()

    async def _run() -> None:
        watcher = HAEventWatcher(
            bridge,
            _on_changed,
            debounce_seconds=0.03,
            initial_backoff_seconds=0.02,
            max_backoff_seconds=0.05,
        )
        task = asyncio.create_task(watcher.run(session))  # type: ignore[arg-type]
        try:
            await asyncio.wait_for(got_cb.wait(), timeout=1.0)
        finally:
            watcher.stop()
            await asyncio.wait_for(task, timeout=1.0)

    asyncio.run(_run())

    assert len(session.connect_calls) == 2
    assert received == [(["repairs"], True)]


def test_v0319_tunnel_agent_changed_callback_closed_ws_and_snapshot_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    import ha_panel_addon.tunnel_agent as tunnel_agent_mod
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    class _FakeBridge:
        def __init__(self) -> None:
            self.diag_calls = 0

        async def fetch_diagnostics(self, _session: Any) -> dict[str, Any]:
            self.diag_calls += 1
            return {
                "ha_version": "2026.12.0",
                "location_name": "Dom",
                "available_updates": [{"entity_id": "update.core"}],
                "repairs_issues": [{"issue_id": "i1"}],
            }

    class _FakeTunnelWS:
        def __init__(self) -> None:
            self.closed = False
            self.sent: list[dict[str, Any]] = []
            self.on_send = asyncio.Event()

        async def send_json(self, data: dict[str, Any]) -> None:
            if self.closed:
                raise RuntimeError("ws is closed")
            self.sent.append(dict(data))
            self.on_send.set()

    bridge = _FakeBridge()
    ws = _FakeTunnelWS()
    agent = HAPanelAddonAgent(
        {"access_level_global": "read"},
        store=CredentialsStore(tmp_path / "creds.json"),
        bridge=bridge,  # type: ignore[arg-type]
    )

    async def _run() -> None:
        # 1. snapshot=False sends only sorted `changed` payload with unix float timestamp
        await agent._send_changed(ws, SimpleNamespace(), ["entities", "automations"], False)  # type: ignore[arg-type]
        assert len(ws.sent) == 1
        assert ws.sent[0]["type"] == "changed"
        assert ws.sent[0]["areas"] == ["automations", "entities"]
        assert isinstance(ws.sent[0]["at"], float)
        assert bridge.diag_calls == 0

        # 2. snapshot=True sends `snapshot_push` first, then `changed`
        await agent._send_changed(ws, SimpleNamespace(), ["updates"], True)  # type: ignore[arg-type]
        assert [m["type"] for m in ws.sent[1:]] == ["snapshot_push", "changed"]
        assert ws.sent[1]["available_updates"] == [{"entity_id": "update.core"}]
        assert ws.sent[1]["repairs_issues"] == [{"issue_id": "i1"}]
        assert bridge.diag_calls == 1

        # 3. Periodic _snapshot_loop sends snapshot_push and cancels cleanly
        monkeypatch.setattr(tunnel_agent_mod, "SNAPSHOT_PUSH_INTERVAL_SECONDS", 0.02)
        ws.on_send.clear()
        snap_task = asyncio.create_task(agent._snapshot_loop(ws, SimpleNamespace()))  # type: ignore[arg-type]
        try:
            await asyncio.wait_for(ws.on_send.wait(), timeout=1.0)
        finally:
            snap_task.cancel()
            try:
                await snap_task
            except asyncio.CancelledError:
                pass
        assert ws.sent[-1]["type"] == "snapshot_push"
        assert bridge.diag_calls >= 2

        # 4. Closed WS sends nothing and raises no exception
        before = len(ws.sent)
        ws.closed = True
        await agent._send_changed(ws, SimpleNamespace(), ["updates", "repairs"], True)  # type: ignore[arg-type]
        assert len(ws.sent) == before

    asyncio.run(_run())
