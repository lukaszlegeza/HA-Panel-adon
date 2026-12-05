"""Stage 1 (LLM): ai_models_* policy and Home Assistant flow handling."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from test_addon import _ensure_aiohttp_stub  # also loads the add-on as `ha_panel_addon`
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator

KEY = "hpo_1a2b3c4d.Ab-_secretsecretsecretvalue"
APPLY = {"llm": {"model": "Qwen/Qwen3.8-27B-FP8", "api_key": KEY}}
WRITABLE = {"read_only_mode": False, "allow_service_calls": True}


def test_policy_requires_write_access_and_rejects_foreign_url() -> None:
    LocalPolicyEvaluator(WRITABLE).assert_allowed("ai_models_apply", APPLY, ["control_entities"])
    LocalPolicyEvaluator({}).assert_allowed("ai_models_status", {}, [])
    for opts in ({}, {"read_only_mode": False}, {"allow_service_calls": True}):
        for method, params in (("ai_models_apply", APPLY), ("ai_models_remove", {})):
            with pytest.raises(LocalPolicyError):
                LocalPolicyEvaluator(opts).assert_allowed(method, params, ["control_entities"])
    with pytest.raises(LocalPolicyError):
        LocalPolicyEvaluator(WRITABLE).assert_allowed("ai_models_apply", APPLY, ["view_overview"])
    with pytest.raises(LocalPolicyError):
        LocalPolicyEvaluator(WRITABLE).assert_allowed(
            "ai_models_apply", {"llm": {**APPLY["llm"], "url": "http://evil"}}, ["control_entities"]
        )


@pytest.fixture(autouse=True)
def _addon_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    global AIModelsManager, HABridgeError
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ai_models import AIModelsManager
    from ha_panel_addon.ha_bridge import HABridgeError


class FakeBridge:
    def __init__(self, *, fail_subentry: bool = False) -> None:
        self.fail_subentry = fail_subentry
        self.entries: dict[str, str] = {"foreign": "loaded"}
        self.inputs: list[dict[str, Any]] = []
        self._next = 0

    async def _rest_json(self, session, method, path, *, json_body=None, timeout=None) -> Any:
        if method == "GET" and path == "config/config_entries/entry":
            return [{"entry_id": k, "state": v} for k, v in self.entries.items()]
        if method == "DELETE" and path.startswith("config/config_entries/entry/"):
            self.entries.pop(path.rsplit("/", 1)[1])
            return {}
        if method == "DELETE":
            return {}
        if path in ("config/config_entries/flow", "config/config_entries/subentries/flow"):
            return {"flow_id": "sub" if "subentries" in path else "main", "type": "form"}
        self.inputs.append(json_body or {})
        if path.endswith("/main"):
            self._next += 1
            entry_id = f"own{self._next}"
            self.entries[entry_id] = "loaded"
            return {"type": "create_entry", "result": {"entry_id": entry_id}}
        if self.fail_subentry:
            raise HABridgeError("api_error", f"HA Core API HTTP 400: bad {KEY}")
        return {"type": "create_entry"}


def _apply(manager: Any) -> dict[str, Any]:
    return asyncio.run(
        manager.apply_llm(None, server_url="https://panel/", model="m:1", api_key=KEY)
    )


def test_apply_replaces_own_entry_and_remove_keeps_foreign(tmp_path: Path) -> None:
    bridge = FakeBridge()
    manager = AIModelsManager(bridge, tmp_path / "ai_models.json")
    result = _apply(manager)
    assert result["llm"]["attached"] is True
    assert bridge.inputs[0] == {"url": "https://panel/ollama", "api_key": KEY}
    _apply(manager)
    assert set(bridge.entries) == {"foreign", "own2"}
    assert asyncio.run(manager.remove(None))["removed"] is True
    assert set(bridge.entries) == {"foreign"}
    assert KEY not in (tmp_path / "ai_models.json").read_text(encoding="utf-8")


def test_failed_subentry_rolls_back_and_hides_key(tmp_path: Path) -> None:
    bridge = FakeBridge(fail_subentry=True)
    manager = AIModelsManager(bridge, tmp_path / "ai_models.json")
    with pytest.raises(HABridgeError) as err:
        _apply(manager)
    assert KEY not in err.value.message
    assert set(bridge.entries) == {"foreign"}
    assert asyncio.run(manager.status(None)) == {
        "llm": {"attached": False, "adopted": False, "manual_candidate": None}
    }
