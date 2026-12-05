"""Add-on info returned to the remote panel never contains add-on options (secrets)."""

from __future__ import annotations

import asyncio

import pytest

from test_addon import _ensure_aiohttp_stub


def test_supervisor_info_strips_options(monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HomeAssistantBridge

    bridge = HomeAssistantBridge.__new__(HomeAssistantBridge)
    bridge._token = "test"

    async def fake_get(session, subpath):
        return {"data": {"slug": "self", "options": {"backup_encryption_key": "x"}}, "reason": None}

    bridge.get_supervisor_endpoint = fake_get
    for path in ("addons/self/info", "store/addons/core_ssh/info"):
        result = asyncio.run(bridge.supervisor_action(None, "GET", path))
        assert result["data"] == {"slug": "self"}
