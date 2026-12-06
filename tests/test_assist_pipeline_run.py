"""Tests for Add-on v0.3.15 (Spec A2): WS `assist_pipeline/run` through tunnel, validation, policy, and limits."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from test_addon import ADDON_DIR, _ensure_aiohttp_stub
from ha_panel_addon.const import ERR_PERMISSION_DENIED_LOCAL
from ha_panel_addon.crypto import (
    MAX_ASSIST_PIPELINE_INPUT_TEXT_CHARS,
    LocalPolicyError,
    LocalPolicyEvaluator,
    validate_ws_command_params,
)
from ha_panel_addon.ingress import build_public_access_state
from ha_panel_addon.state_store import CredentialsStore


class _FakeHAWebSocket:
    """In-memory mock of `aiohttp.ClientWebSocketResponse` for HA Core WS tests."""

    def __init__(
        self,
        incoming: list[Any],
        *,
        delay_on_exhaust: float | None = None,
    ) -> None:
        self._incoming = list(incoming)
        self._delay_on_exhaust = delay_on_exhaust
        self.sent: list[dict[str, Any]] = []
        self.closed = False

    async def __aenter__(self) -> "_FakeHAWebSocket":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.closed = True

    async def send_json(self, data: dict[str, Any]) -> None:
        self.sent.append(dict(data))

    async def receive_json(self) -> Any:
        if self._incoming:
            item = self._incoming.pop(0)
            if isinstance(item, Exception):
                raise item
            if callable(item):
                return await item()
            return item
        if self._delay_on_exhaust is not None:
            await asyncio.sleep(self._delay_on_exhaust)
        raise RuntimeError("No more mocked WS frames")


class _FakeWSSession:
    """In-memory mock of `aiohttp.ClientSession` providing `ws_connect`."""

    def __init__(self, ws: _FakeHAWebSocket) -> None:
        self.ws = ws
        self.connect_calls: list[tuple[str, dict[str, Any]]] = []

    def ws_connect(self, url: str, **kwargs: Any) -> _FakeHAWebSocket:
        self.connect_calls.append((url, kwargs))
        return self.ws


def test_assist_pipeline_run_docs_changelog_and_ingress() -> None:
    docs = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    assert "assist_pipeline/run" in docs
    assert "manage_automations" in docs

    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "assist_pipeline/run" in changelog
    assert "writable" in changelog

    ingress_state = build_public_access_state({})
    ent_feat = next(f for f in ingress_state["features"] if f["feature"] == "entities")
    assert "assist_pipeline/run" in ent_feat["description"]


def test_assist_pipeline_run_param_validation() -> None:
    # Minimal valid params (Polish diacritics allowed)
    minimal = validate_ws_command_params(
        "assist_pipeline/run",
        {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": "Jaka jest temperatura w sypialni?"},
        },
    )
    assert minimal == {
        "start_stage": "intent",
        "end_stage": "intent",
        "input": {"text": "Jaka jest temperatura w sypialni?"},
    }

    # Full valid params with optional pipeline & conversation_id + 200-char text boundary
    text_200 = "a" * MAX_ASSIST_PIPELINE_INPUT_TEXT_CHARS
    full = validate_ws_command_params(
        "assist_pipeline/run",
        {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": text_200},
            "pipeline": "01JABCDEF1234567890",
            "conversation_id": "conv-01J_abc.99",
        },
    )
    assert full == {
        "start_stage": "intent",
        "end_stage": "intent",
        "input": {"text": text_200},
        "pipeline": "01JABCDEF1234567890",
        "conversation_id": "conv-01J_abc.99",
    }

    # Explicit None for optional pipeline/conversation_id is omitted cleanly
    with_none_opts = validate_ws_command_params(
        "assist_pipeline/run",
        {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": "test"},
            "pipeline": None,
            "conversation_id": None,
        },
    )
    assert with_none_opts == {
        "start_stage": "intent",
        "end_stage": "intent",
        "input": {"text": "test"},
    }

    # Rejected params: audio stages (stt/tts/wake_word), bad text, control chars, extra keys, bad IDs
    bad_params_list: list[Any] = [
        None,
        "not-a-dict",
        {},
        # Audio stages must be strictly rejected
        {"start_stage": "stt", "end_stage": "intent", "input": {"text": "hej"}},
        {"start_stage": "intent", "end_stage": "tts", "input": {"text": "hej"}},
        {"start_stage": "stt", "end_stage": "tts", "input": {"text": "hej"}},
        {"start_stage": "wake_word", "end_stage": "intent", "input": {"text": "hej"}},
        # Missing or wrong stages
        {"end_stage": "intent", "input": {"text": "hej"}},
        {"start_stage": "intent", "input": {"text": "hej"}},
        {"start_stage": None, "end_stage": "intent", "input": {"text": "hej"}},
        # Bad input object / text
        {"start_stage": "intent", "end_stage": "intent"},
        {"start_stage": "intent", "end_stage": "intent", "input": "hej"},
        {"start_stage": "intent", "end_stage": "intent", "input": {}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej", "sample_rate": 16000}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": ""}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "   "}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": 123}},
        {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": "x" * (MAX_ASSIST_PIPELINE_INPUT_TEXT_CHARS + 1)},
        },
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "linia1\nlinia2"}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "abc\rdef"}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "abc\x00def"}},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "abc\x7fdef"}},
        # Extra top-level keys
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "timeout": 100},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "tts_audio_output": "mp3"},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "device_id": "dev1"},
        # Bad pipeline / conversation_id
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "pipeline": ""},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "pipeline": "../etc"},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "pipeline": "a/b"},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "pipeline": 42},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "conversation_id": ""},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "conversation_id": "../bad"},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "conversation_id": "a b"},
        {"start_stage": "intent", "end_stage": "intent", "input": {"text": "hej"}, "conversation_id": "c\x001"},
    ]
    for bad in bad_params_list:
        with pytest.raises(ValueError):
            validate_ws_command_params("assist_pipeline/run", bad)


def test_assist_pipeline_run_policy_gate() -> None:
    valid_rpc = {
        "command_type": "assist_pipeline/run",
        "params": {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": "jaka temperatura w salonie"},
            "pipeline": "01JPIPE",
        },
    }

    # 1. Default / read-only entities blocks assist_pipeline/run with local policy details
    p_default = LocalPolicyEvaluator({})
    with pytest.raises(LocalPolicyError) as e_ro:
        p_default.assert_allowed("ws_command", valid_rpc, ["manage_automations"])
    assert e_ro.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert e_ro.value.details == {
        "feature": "entities",
        "option": "access_entities",
        "effective": "read",
        "required": "read_action",
    }

    # 2. entities=read_action without manage_automations panel action -> permission_denied
    p_action = LocalPolicyEvaluator({"access_entities": "read_action"})
    with pytest.raises(LocalPolicyError) as e_perm:
        p_action.assert_allowed("ws_command", valid_rpc, ["control_entities"])
    assert e_perm.value.code == "permission_denied"

    # 3. entities=read_action + manage_automations -> allowed
    p_action.assert_allowed("ws_command", valid_rpc, ["manage_automations"])

    # 4. entities=read_action_edit + manage_automations -> allowed
    p_edit = LocalPolicyEvaluator({"access_entities": "read_action_edit"})
    p_edit.assert_allowed("ws_command", valid_rpc, ["manage_automations"])

    # 5. Inherited global=read_action -> allowed
    p_global_action = LocalPolicyEvaluator({"access_level_global": "read_action"})
    p_global_action.assert_allowed("ws_command", valid_rpc, ["manage_automations"])

    # 6. Invalid stage (stt) rejected even with maximum policy & permissions
    with pytest.raises(LocalPolicyError):
        p_edit.assert_allowed(
            "ws_command",
            {
                "command_type": "assist_pipeline/run",
                "params": {
                    "start_stage": "stt",
                    "end_stage": "intent",
                    "input": {"text": "hej"},
                },
            },
            ["manage_automations"],
        )


def test_assist_pipeline_run_ws_bridge_collects_until_run_end_and_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import (
        ASSIST_PIPELINE_RUN_MAX_EVENTS,
        ASSIST_PIPELINE_RUN_TIMEOUT_SECONDS,
        HABridgeError,
        HomeAssistantBridge,
    )

    assert ASSIST_PIPELINE_RUN_TIMEOUT_SECONDS == 20.0
    assert ASSIST_PIPELINE_RUN_MAX_EVENTS == 50

    bridge = HomeAssistantBridge(token="sup-secret-token")

    # 1. Happy path: collects events until run-end, ignores unrelated frames, stops before trailing frames
    ws_ok = _FakeHAWebSocket(
        [
            {"type": "auth_required", "ha_version": "2026.4.0"},
            {"type": "auth_ok", "ha_version": "2026.4.0"},
            {"id": 999, "type": "event", "event": {"type": "unrelated"}},
            {"id": 1, "type": "result", "success": True, "result": None},
            {"type": "pong"},
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "run-start",
                    "data": {"pipeline": "01JPIPE"},
                    "timestamp": "2026-12-06T15:00:00Z",
                },
            },
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "intent-start",
                    "data": {"engine": "conversation.home_assistant", "intent_input": "temperatura w salonie"},
                    "timestamp": "2026-12-06T15:00:01Z",
                },
            },
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "intent-end",
                    "data": {
                        "agent_id": "sentence_trigger",
                        "processed_locally": True,
                        "intent_output": {
                            "response": {
                                "response_type": "action_done",
                                "speech": {"plain": {"speech": "Salon: dwadzieścia jeden stopni."}},
                            }
                        },
                    },
                    "timestamp": "2026-12-06T15:00:02Z",
                },
            },
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "run-end",
                    "data": None,
                    "timestamp": "2026-12-06T15:00:03Z",
                },
            },
            # Must NOT be consumed after run-end
            RuntimeError("should not read past run-end"),
        ]
    )
    session_ok = _FakeWSSession(ws_ok)
    res = asyncio.run(
        bridge.ws_command(
            session_ok,  # type: ignore[arg-type]
            "assist_pipeline/run",
            {
                "start_stage": "intent",
                "end_stage": "intent",
                "input": {"text": "temperatura w salonie"},
                "pipeline": "01JPIPE",
            },
        )
    )

    assert ws_ok.sent == [
        {"type": "auth", "access_token": "sup-secret-token"},
        {
            "id": 1,
            "type": "assist_pipeline/run",
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": "temperatura w salonie"},
            "pipeline": "01JPIPE",
        },
    ]
    assert isinstance(res, dict) and set(res.keys()) == {"events"}
    events = res["events"]
    assert [e["type"] for e in events] == ["run-start", "intent-start", "intent-end", "run-end"]
    for ev in events:
        assert set(ev.keys()) == {"type", "data", "timestamp"}
        assert isinstance(ev["data"], dict)
    assert events[2]["data"]["agent_id"] == "sentence_trigger"
    assert events[2]["data"]["processed_locally"] is True
    assert events[3]["data"] == {}
    assert events[3]["timestamp"] == "2026-12-06T15:00:03Z"

    # 2. Pipeline `error` event stops collection immediately and is returned
    ws_err_event = _FakeHAWebSocket(
        [
            {"type": "auth_required"},
            {"type": "auth_ok"},
            {"id": 1, "type": "result", "success": True, "result": None},
            {
                "id": 1,
                "type": "event",
                "event": {"type": "run-start", "data": {}, "timestamp": "2026-12-06T15:01:00Z"},
            },
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "error",
                    "data": {"code": "intent-failed", "message": "Pipeline failed"},
                    "timestamp": "2026-12-06T15:01:01Z",
                },
            },
            RuntimeError("should not read past error event"),
        ]
    )
    res_err = asyncio.run(
        bridge.ws_command(
            _FakeWSSession(ws_err_event),  # type: ignore[arg-type]
            "assist_pipeline/run",
            {"start_stage": "intent", "end_stage": "intent", "input": {"text": "test"}},
        )
    )
    assert [e["type"] for e in res_err["events"]] == ["run-start", "error"]
    assert res_err["events"][1]["data"]["code"] == "intent-failed"

    # 3. WS result success=False raises HABridgeError("api_error")
    ws_res_fail = _FakeHAWebSocket(
        [
            {"type": "auth_required"},
            {"type": "auth_ok"},
            {
                "id": 1,
                "type": "result",
                "success": False,
                "error": {"code": "not_found", "message": "Pipeline not found"},
            },
        ]
    )
    with pytest.raises(HABridgeError) as exc_api:
        asyncio.run(
            bridge.ws_command(
                _FakeWSSession(ws_res_fail),  # type: ignore[arg-type]
                "assist_pipeline/run",
                {"start_stage": "intent", "end_stage": "intent", "input": {"text": "test"}},
            )
        )
    assert exc_api.value.code == "api_error"
    assert "Pipeline not found" in exc_api.value.message

    # 4. Invalid params (e.g. stt) rejected BEFORE opening WS connection
    ws_unused = _FakeHAWebSocket([])
    session_unused = _FakeWSSession(ws_unused)
    with pytest.raises(HABridgeError) as exc_bad:
        asyncio.run(
            bridge.ws_command(
                session_unused,  # type: ignore[arg-type]
                "assist_pipeline/run",
                {"start_stage": "stt", "end_stage": "intent", "input": {"text": "test"}},
            )
        )
    assert exc_bad.value.code == "api_error"
    assert session_unused.connect_calls == []


def test_assist_pipeline_run_timeout_and_max_events_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge

    # 1. Timeout when HA never sends run-end/error
    bridge_fast_timeout = HomeAssistantBridge(token="sup-token")
    bridge_fast_timeout._assist_pipeline_timeout = 0.05

    ws_hanging = _FakeHAWebSocket(
        [
            {"type": "auth_required"},
            {"type": "auth_ok"},
            {"id": 1, "type": "result", "success": True, "result": None},
            {
                "id": 1,
                "type": "event",
                "event": {"type": "run-start", "data": {}, "timestamp": "2026-12-06T15:02:00Z"},
            },
        ],
        delay_on_exhaust=1.0,
    )
    with pytest.raises(HABridgeError) as exc_to:
        asyncio.run(
            bridge_fast_timeout.ws_command(
                _FakeWSSession(ws_hanging),  # type: ignore[arg-type]
                "assist_pipeline/run",
                {"start_stage": "intent", "end_stage": "intent", "input": {"text": "test"}},
            )
        )
    assert exc_to.value.code == "connection_error"
    assert "limit czasu" in exc_to.value.message

    # 2. Max 50 events cap stops collecting even without run-end
    bridge_cap = HomeAssistantBridge(token="sup-token")
    many_events: list[Any] = [
        {"type": "auth_required"},
        {"type": "auth_ok"},
        {"id": 1, "type": "result", "success": True, "result": None},
    ]
    for i in range(70):
        many_events.append(
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "intent-progress",
                    "data": {"seq": i},
                    "timestamp": f"2026-12-06T15:03:{i:02d}Z",
                },
            }
        )
    ws_many = _FakeHAWebSocket(many_events)
    res_capped = asyncio.run(
        bridge_cap.ws_command(
            _FakeWSSession(ws_many),  # type: ignore[arg-type]
            "assist_pipeline/run",
            {"start_stage": "intent", "end_stage": "intent", "input": {"text": "test"}},
        )
    )
    assert len(res_capped["events"]) == 50
    assert res_capped["events"][0]["data"] == {"seq": 0}
    assert res_capped["events"][-1]["data"] == {"seq": 49}


def test_assist_pipeline_run_end_to_end_via_tunnel_agent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HomeAssistantBridge
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    bridge = HomeAssistantBridge(token="sup-token")
    rpc_payload = {
        "command_type": "assist_pipeline/run",
        "params": {
            "start_stage": "intent",
            "end_stage": "intent",
            "input": {"text": "jaka temperatura w kuchni"},
            "conversation_id": "conv-123",
        },
    }

    # Blocked when access_entities is default (read)
    agent_ro = HAPanelAddonAgent(
        {"access_level_global": "read"},
        store=CredentialsStore(tmp_path / "creds_ro.json"),
        bridge=bridge,
        ha_config_dir=tmp_path,
    )
    with pytest.raises(LocalPolicyError) as e_ro:
        asyncio.run(
            agent_ro.handle_rpc(
                _FakeWSSession(_FakeHAWebSocket([])),  # type: ignore[arg-type]
                "ws_command",
                rpc_payload,
                ["manage_automations"],
            )
        )
    assert e_ro.value.code == ERR_PERMISSION_DENIED_LOCAL

    # Blocked when manage_automations is missing in allowed_actions
    agent_act = HAPanelAddonAgent(
        {"access_entities": "read_action"},
        store=CredentialsStore(tmp_path / "creds_act.json"),
        bridge=bridge,
        ha_config_dir=tmp_path,
    )
    with pytest.raises(LocalPolicyError) as e_perm:
        asyncio.run(
            agent_act.handle_rpc(
                _FakeWSSession(_FakeHAWebSocket([])),  # type: ignore[arg-type]
                "ws_command",
                rpc_payload,
                ["control_entities"],
            )
        )
    assert e_perm.value.code == "permission_denied"

    # Succeeds end-to-end with access_entities=read_action + manage_automations
    ws_ok = _FakeHAWebSocket(
        [
            {"type": "auth_required"},
            {"type": "auth_ok"},
            {"id": 1, "type": "result", "success": True, "result": None},
            {
                "id": 1,
                "type": "event",
                "event": {
                    "type": "intent-end",
                    "data": {
                        "agent_id": "sentence_trigger",
                        "processed_locally": True,
                        "intent_output": {
                            "response": {
                                "response_type": "action_done",
                                "speech": {"plain": {"speech": "Kuchnia: dwadzieścia dwa stopnie."}},
                            }
                        },
                    },
                    "timestamp": "2026-12-06T15:05:00Z",
                },
            },
            {
                "id": 1,
                "type": "event",
                "event": {"type": "run-end", "data": {}, "timestamp": "2026-12-06T15:05:01Z"},
            },
        ]
    )
    res = asyncio.run(
        agent_act.handle_rpc(
            _FakeWSSession(ws_ok),  # type: ignore[arg-type]
            "ws_command",
            rpc_payload,
            ["manage_automations"],
        )
    )
    assert res == {
        "events": [
            {
                "type": "intent-end",
                "data": {
                    "agent_id": "sentence_trigger",
                    "processed_locally": True,
                    "intent_output": {
                        "response": {
                            "response_type": "action_done",
                            "speech": {"plain": {"speech": "Kuchnia: dwadzieścia dwa stopnie."}},
                        }
                    },
                },
                "timestamp": "2026-12-06T15:05:00Z",
            },
            {
                "type": "run-end",
                "data": {},
                "timestamp": "2026-12-06T15:05:01Z",
            },
        ]
    }
