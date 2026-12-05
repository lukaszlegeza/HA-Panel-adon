"""TTS/STT: voice policy, Wyoming flow handling and the local port bridge."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from test_ai_models import FakeBridge, WRITABLE, _ensure_aiohttp_stub
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator


def test_voice_policy_accepts_only_kind() -> None:
    LocalPolicyEvaluator(WRITABLE).assert_allowed("ai_voice_apply", {"kind": "tts"}, ["control_entities"])
    LocalPolicyEvaluator({}).assert_allowed("ai_voice_status", {}, [])
    with pytest.raises(LocalPolicyError):
        LocalPolicyEvaluator({}).assert_allowed("ai_voice_apply", {"kind": "tts"}, ["control_entities"])
    for params in ({"kind": "llm"}, {"kind": "stt", "host": "evil"}, {}):
        with pytest.raises(LocalPolicyError):
            LocalPolicyEvaluator(WRITABLE).assert_allowed("ai_voice_apply", params, ["control_entities"])


def test_apply_voice_replaces_own_entry_and_failure_closes_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ai_models import AIModelsManager
    from ha_panel_addon.ha_bridge import HABridgeError

    bridge = FakeBridge()
    manager = AIModelsManager(bridge, tmp_path / "ai_models.json")
    apply = lambda: asyncio.run(manager.apply_voice(None, kind="stt", host="addon-host"))
    assert apply()["stt"]["attached"] is True
    assert bridge.inputs[-1] == {"host": "addon-host", "port": 10300}
    assert apply()["tts"]["attached"] is False
    assert set(bridge.entries) == {"foreign", "own2"} and manager.voice_enabled("stt")
    asyncio.run(manager.remove_voice(None, kind="stt"))
    assert set(bridge.entries) == {"foreign"} and not manager.voice_enabled("stt")

    async def broken(*args, **kwargs):
        raise HABridgeError("api_error", "cannot_connect")

    monkeypatch.setattr(manager, "_run_flow", broken)
    with pytest.raises(HABridgeError):
        apply()
    assert not manager.voice_enabled("stt")
