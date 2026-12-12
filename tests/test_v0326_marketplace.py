from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

from test_addon import _ensure_aiohttp_stub


def test_accept_marketplace_warning_sends_ws_command(monkeypatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HomeAssistantBridge

    bridge = HomeAssistantBridge(token="sup-token")
    sent: list[Any] = []

    async def _fake_ws_batch(_session: Any, commands: Any, **_kwargs: Any) -> list[Any]:
        sent.extend(commands)
        return [{}]

    monkeypatch.setattr(bridge, "_ws_batch", _fake_ws_batch)
    asyncio.run(bridge.accept_marketplace_warning(SimpleNamespace()))
    assert sent == [("marketplace/warning/accept", {})]
