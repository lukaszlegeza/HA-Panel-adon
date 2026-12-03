"""Unit tests for the HA Panel Agent Home Assistant Add-on."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ADDON_REPO_ROOT = Path(__file__).resolve().parents[1]
ADDON_DIR = ADDON_REPO_ROOT / "ha_panel_agent"
APP_ROOT = ADDON_DIR / "rootfs"

# Load `ha_panel_addon` package directly from rootfs/app without installing it globally
if "ha_panel_addon" not in sys.modules:
    spec = importlib.util.spec_from_file_location(
        "ha_panel_addon",
        APP_ROOT / "app" / "__init__.py",
        submodule_search_locations=[str(APP_ROOT / "app")],
    )
    assert spec is not None and spec.loader is not None
    pkg = importlib.util.module_from_spec(spec)
    sys.modules["ha_panel_addon"] = pkg
    spec.loader.exec_module(pkg)

from ha_panel_addon.const import ERR_PERMISSION_DENIED_LOCAL  # noqa: E402
from ha_panel_addon.crypto import (  # noqa: E402
    AntiReplayValidator,
    BackupCryptoError,
    LocalPolicyError,
    LocalPolicyEvaluator,
    ReplayProtectionError,
    compute_sha256,
    decrypt_backup_bytes,
    derive_session_secret,
    encrypt_backup_bytes,
    sign_rpc_command,
)
from ha_panel_addon.state_store import (  # noqa: E402
    CredentialsStore,
    PairedCredentials,
    hash_pairing_code,
    load_addon_options,
)


def test_addon_repository_and_manifest_structure() -> None:
    repo_yaml = (ADDON_REPO_ROOT / "repository.yaml").read_text(encoding="utf-8")
    assert "HA Panel" in repo_yaml
    assert "HA-Panel-adon" in repo_yaml

    config_yaml = (ADDON_DIR / "config.yaml").read_text(encoding="utf-8")
    for required_key in (
        'slug: "ha_panel_agent"',
        "homeassistant_api: true",
        "hassio_api: true",
        "read_only_mode: true",
        "allow_service_calls: false",
        "allow_remote_updates: false",
        "allow_cloud_backups: false",
        "backup_encryption_key:",
    ):
        assert required_key in config_yaml

    assert (ADDON_DIR / "Dockerfile").is_file()
    assert not (ADDON_DIR / "build.yaml").exists()
    assert (ADDON_DIR / "DOCS.md").is_file()
    assert (ADDON_DIR / "CHANGELOG.md").is_file()
    assert (ADDON_DIR / "translations" / "pl.yaml").is_file()
    assert (ADDON_DIR / "translations" / "en.yaml").is_file()
    assert (ADDON_DIR / "rootfs" / "run.sh").is_file()

    # Syntax-check every Python module under rootfs/app
    for py_file in (APP_ROOT / "app").glob("*.py"):
        compile(py_file.read_text(encoding="utf-8"), str(py_file), "exec")


def test_crypto_hmac_anti_replay_and_backup_encryption() -> None:
    raw_secret = "hpa_demo1234.supersecretvalue"
    session_secret = derive_session_secret(raw_secret, "nonce-abc")

    now = 1_750_000_000.0
    validator = AntiReplayValidator(time_fn=lambda: now)
    payload = {"domain": "light", "service": "turn_on"}
    sig = sign_rpc_command(
        session_secret,
        request_id="req-1",
        timestamp=now,
        action="call_service",
        payload=payload,
    )

    validator.validate(
        session_secret=session_secret,
        request_id="req-1",
        timestamp=now,
        action="call_service",
        payload=payload,
        signature=sig,
    )

    # Duplicate request_id rejected
    with pytest.raises(ReplayProtectionError) as exc_dup:
        validator.validate(
            session_secret=session_secret,
            request_id="req-1",
            timestamp=now,
            action="call_service",
            payload=payload,
            signature=sig,
        )
    assert exc_dup.value.code == "replay_duplicate_request"

    # Expired timestamp (>30s) rejected
    old_ts = now - 45
    old_sig = sign_rpc_command(
        session_secret,
        request_id="req-2",
        timestamp=old_ts,
        action="call_service",
        payload=payload,
    )
    with pytest.raises(ReplayProtectionError) as exc_exp:
        validator.validate(
            session_secret=session_secret,
            request_id="req-2",
            timestamp=old_ts,
            action="call_service",
            payload=payload,
            signature=old_sig,
        )
    assert exc_exp.value.code == "replay_timestamp_expired"

    # Client-side AES-256-GCM backup roundtrip
    plaintext = b'{"ha_version":"2026.11.2","states":42}'
    encrypted = encrypt_backup_bytes(plaintext, "very-strong-local-key")
    assert encrypted.startswith(b"HAPBENC1")
    assert decrypt_backup_bytes(encrypted, "very-strong-local-key") == plaintext
    assert len(compute_sha256(encrypted)) == 64

    with pytest.raises(BackupCryptoError):
        decrypt_backup_bytes(encrypted, "wrong-passphrase")


def test_local_policy_defaults_and_overrides() -> None:
    # Default options are strictly read-only
    default_policy = LocalPolicyEvaluator({})
    assert default_policy.read_only_mode is True
    with pytest.raises(LocalPolicyError) as exc:
        default_policy.assert_allowed("call_service", {"domain": "light", "service": "turn_on"})
    assert exc.value.code == ERR_PERMISSION_DENIED_LOCAL

    with pytest.raises(LocalPolicyError):
        default_policy.assert_allowed("create_encrypted_backup", {})

    # Read-only endpoints remain allowed
    default_policy.assert_allowed("get_states", {})
    default_policy.assert_allowed("get_error_log", {})

    # Explicitly enabled service calls + updates + backups
    permissive = LocalPolicyEvaluator(
        {
            "read_only_mode": False,
            "allow_service_calls": True,
            "allow_remote_updates": True,
            "allow_cloud_backups": True,
        }
    )
    permissive.assert_allowed("call_service", {"domain": "light", "service": "turn_on"})
    permissive.assert_allowed("call_service", {"domain": "update", "service": "install"})
    permissive.assert_allowed("create_encrypted_backup", {})

    # Local HA backup during update.install does NOT require allow_cloud_backups
    updates_only = LocalPolicyEvaluator(
        {
            "read_only_mode": False,
            "allow_service_calls": False,
            "allow_remote_updates": True,
            "allow_cloud_backups": False,
        }
    )
    updates_only.assert_allowed(
        "call_service",
        {
            "domain": "update",
            "service": "install",
            "service_data": {"entity_id": "update.home_assistant_core_update", "backup": True},
        },
    )
    with pytest.raises(LocalPolicyError):
        updates_only.assert_allowed("create_encrypted_backup", {})


def test_ha_bridge_non_blocking_update_install_and_zones_labels_registries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if importlib.util.find_spec("aiohttp") is None:
        import types

        fake_aiohttp = types.ModuleType("aiohttp")
        fake_aiohttp.ClientError = Exception  # type: ignore[attr-defined]
        fake_aiohttp.ClientTimeout = lambda **kw: kw  # type: ignore[attr-defined]
        fake_aiohttp.ClientSession = object  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "aiohttp", fake_aiohttp)

    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge

    bridge = HomeAssistantBridge(token="sup-token")

    # 1. Slow update.install returns accepted in_progress without waiting for full install
    async def _slow_rest_json(_session: Any, _method: str, _path: str, **_kwargs: Any) -> Any:
        await asyncio.sleep(0.25)
        return []

    async def _fake_get_state(_session: Any, entity_id: str) -> dict[str, Any]:
        return {"entity_id": entity_id, "state": "on", "attributes": {"in_progress": True}}

    monkeypatch.setattr(bridge, "_rest_json", _slow_rest_json)
    monkeypatch.setattr(bridge, "get_state", _fake_get_state)

    async def _run_slow() -> list[dict[str, Any]]:
        res = await bridge._trigger_update_install(
            SimpleNamespace(),  # type: ignore[arg-type]
            {"entity_id": "update.core", "backup": True},
            ack_wait_seconds=0.05,
        )
        # Drain background tasks cleanly
        if bridge._bg_tasks:
            await asyncio.gather(*list(bridge._bg_tasks), return_exceptions=True)
        return res

    slow_res = asyncio.run(_run_slow())
    assert len(slow_res) == 1
    assert slow_res[0]["entity_id"] == "update.core"
    assert slow_res[0]["attributes"]["in_progress"] is True

    # 2. Immediate HTTP error during update.install propagates as HABridgeError
    async def _failing_rest_json(_session: Any, _method: str, _path: str, **_kwargs: Any) -> Any:
        raise HABridgeError("api_error", "HA Core API HTTP 400: invalid entity")

    monkeypatch.setattr(bridge, "_rest_json", _failing_rest_json)

    with pytest.raises(HABridgeError, match="HTTP 400"):
        asyncio.run(
            bridge._trigger_update_install(
                SimpleNamespace(),  # type: ignore[arg-type]
                {"entity_id": "update.invalid"},
                ack_wait_seconds=0.5,
            )
        )

    # 3. get_registries requests zone/list and config/label_registry/list
    captured_cmds: list[tuple[str, dict[str, Any]]] = []

    async def _fake_ws_batch(
        _session: Any,
        commands: list[tuple[str, dict[str, Any]]],
        **_kwargs: Any,
    ) -> list[Any]:
        captured_cmds.extend(commands)
        return [[{"id": "home", "name": "Dom"}], [{"label_id": "lbl_1", "name": "Krytyczne"}]]

    monkeypatch.setattr(bridge, "_ws_batch", _fake_ws_batch)
    reg = asyncio.run(
        bridge.get_registries(
            SimpleNamespace(),  # type: ignore[arg-type]
            {"include_zones": True, "include_labels": True},
        )
    )
    assert [c[0] for c in captured_cmds] == ["zone/list", "config/label_registry/list"]
    assert reg["zones"][0]["id"] == "home"
    assert reg["labels"][0]["label_id"] == "lbl_1"


def test_local_policy_stage_b_management_commands() -> None:
    ro = LocalPolicyEvaluator({"read_only_mode": True, "allow_service_calls": False, "allow_remote_updates": False})
    # Read-only queries allowed even in read_only_mode
    ro.assert_allowed("ws_command", {"command_type": "search/related"})
    ro.assert_allowed("ws_command", {"command_type": "config/auth/list"})
    ro.assert_allowed("ws_command", {"command_type": "backup/config/info"})
    ro.assert_allowed("ws_command", {"command_type": "assist_pipeline/pipeline/list"})
    ro.assert_allowed("ws_command", {"command_type": "stt/engine/list"})
    ro.assert_allowed("ws_command", {"command_type": "tts/engine/list"})
    ro.assert_allowed("ws_command", {"command_type": "conversation/agent/list"})
    ro.assert_allowed("ha_rest", {"method": "GET", "path": "config/automation/config/abc"})
    ro.assert_allowed("supervisor_action", {"method": "GET", "subpath": "store"})

    # Mutating management commands blocked in read_only_mode
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("ws_command", {"command_type": "config/area_registry/create"})
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("ws_command", {"command_type": "assist_pipeline/pipeline/update"})
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("ws_command", {"command_type": "assist_pipeline/pipeline/set_preferred"})
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("ha_rest", {"method": "POST", "path": "config/automation/config/abc"})
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("supervisor_action", {"method": "POST", "subpath": "addons/core_ssh/start"})

    # Disallowed/unknown WS commands and arbitrary REST paths rejected even when permissive
    rw = LocalPolicyEvaluator(
        {
            "read_only_mode": False,
            "allow_service_calls": True,
            "allow_remote_updates": False,
        }
    )
    rw.assert_allowed("ws_command", {"command_type": "config/area_registry/create"})
    rw.assert_allowed("ws_command", {"command_type": "assist_pipeline/pipeline/update"})
    rw.assert_allowed("ws_command", {"command_type": "assist_pipeline/pipeline/set_preferred"})
    rw.assert_allowed("ha_rest", {"method": "POST", "path": "config/script/config/dobranoc"})
    rw.assert_allowed("supervisor_action", {"method": "POST", "subpath": "addons/core_ssh/start"})
    # Update/install requires allow_remote_updates=True
    with pytest.raises(LocalPolicyError):
        rw.assert_allowed("supervisor_action", {"method": "POST", "subpath": "store/addons/a0d7b954_nodered/install"})
    # Arbitrary non-whitelisted command/path rejected
    with pytest.raises(LocalPolicyError):
        rw.assert_allowed("ws_command", {"command_type": "system_log/clear"})
    with pytest.raises(LocalPolicyError):
        rw.assert_allowed("ha_rest", {"method": "POST", "path": "services/homeassistant/stop"})


def test_credentials_store_pairing_lifecycle(tmp_path: Path) -> None:
    opts_file = tmp_path / "options.json"
    opts_file.write_text(json.dumps({"server_url": "https://panel.example.com"}), encoding="utf-8")
    assert load_addon_options(opts_file)["server_url"] == "https://panel.example.com"

    store = CredentialsStore(tmp_path / "credentials.json")
    assert store.load() is None
    assert store.should_pair(server_url="https://panel.example.com", pairing_code="ABCD-1234") is True

    creds = PairedCredentials(
        server_url="https://panel.example.com",
        ws_path="/ws/agent",
        instance_id="inst-1",
        instance_name="Dom",
        key_prefix="hpa_1234",
        instance_secret="hpa_1234.secret",
        last_pairing_code_sha256=hash_pairing_code("ABCD-1234"),
    )
    store.save(creds)
    loaded = store.load()
    assert loaded == creds

    # Leaving the same pairing code in Add-on UI must NOT trigger re-pairing on restart
    assert store.should_pair(server_url="https://panel.example.com", pairing_code="abcd-1234") is False
    # Pasting a NEW pairing code (e.g. after secret rotation) DOES trigger re-pairing
    assert store.should_pair(server_url="https://panel.example.com", pairing_code="EFGH-5678") is True


def test_tunnel_agent_rpc_dispatch_and_backup_encryption(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if importlib.util.find_spec("aiohttp") is None:
        import types

        fake_aiohttp = types.ModuleType("aiohttp")
        fake_aiohttp.ClientError = Exception  # type: ignore[attr-defined]
        fake_aiohttp.ClientTimeout = lambda **kw: kw  # type: ignore[attr-defined]
        fake_aiohttp.ClientSession = object  # type: ignore[attr-defined]
        fake_aiohttp.ClientWebSocketResponse = object  # type: ignore[attr-defined]
        fake_aiohttp.TCPConnector = object  # type: ignore[attr-defined]
        fake_aiohttp.WSMsgType = SimpleNamespace(TEXT=1, CLOSED=2, ERROR=3)  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "aiohttp", fake_aiohttp)

    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent, to_ws_url

    assert to_ws_url("https://panel.example.com/") == "wss://panel.example.com/ws/agent"
    assert to_ws_url("http://127.0.0.1:8000", "/ws/agent") == "ws://127.0.0.1:8000/ws/agent"

    class _FakeBridge:
        def __init__(self) -> None:
            self.denials: list[tuple[str, str]] = []

        async def get_config(self, _session: Any) -> dict[str, Any]:
            return {"version": "2026.11.2", "location_name": "Dom Testowy"}

        async def get_states(self, _session: Any) -> list[dict[str, Any]]:
            return [{"entity_id": "light.salon", "state": "on", "attributes": {}}]

        async def write_logbook_denial(self, _session: Any, method: str, reason: str) -> None:
            self.denials.append((method, reason))

    class _FakeWS:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []

        async def send_json(self, data: dict[str, Any]) -> None:
            self.sent.append(data)

    bridge = _FakeBridge()
    ws = _FakeWS()
    agent = HAPanelAddonAgent(
        {
            "read_only_mode": False,
            "allow_service_calls": False,
            "allow_cloud_backups": True,
            "backup_encryption_key": "local-secret-passphrase",
        },
        store=CredentialsStore(tmp_path / "creds.json"),
        bridge=bridge,  # type: ignore[arg-type]
    )
    agent._session_secret = derive_session_secret("hpa_test.secret", "nonce-1")

    async def _run() -> None:
        now = int(time.time())
        # 1. Blocked service call -> LocalPolicyError + Logbook entry
        sig_block = sign_rpc_command(
            agent._session_secret,
            request_id="req-block",
            timestamp=now,
            action="call_service",
            payload={"domain": "light", "service": "turn_off"},
        )
        await agent.dispatch_rpc_and_reply(
            ws,  # type: ignore[arg-type]
            SimpleNamespace(),  # type: ignore[arg-type]
            {
                "type": "rpc_request",
                "request_id": "req-block",
                "timestamp": now,
                "action": "call_service",
                "payload": {"domain": "light", "service": "turn_off"},
                "signature": sig_block,
            },
        )
        assert ws.sent[-1]["ok"] is False
        assert ws.sent[-1]["error"]["code"] == ERR_PERMISSION_DENIED_LOCAL
        assert len(bridge.denials) == 1

        # 2. Allowed client-side AES-256-GCM encrypted backup
        sig_bak = sign_rpc_command(
            agent._session_secret,
            request_id="req-bak",
            timestamp=now,
            action="create_encrypted_backup",
            payload={},
        )
        await agent.dispatch_rpc_and_reply(
            ws,  # type: ignore[arg-type]
            SimpleNamespace(),  # type: ignore[arg-type]
            {
                "type": "rpc_request",
                "request_id": "req-bak",
                "timestamp": now,
                "action": "create_encrypted_backup",
                "payload": {},
                "signature": sig_bak,
            },
        )
        reply = ws.sent[-1]
        assert reply["ok"] is True
        enc_bytes = base64.b64decode(reply["result"]["ciphertext_b64"])
        assert compute_sha256(enc_bytes) == reply["result"]["sha256_checksum"]
        decrypted = json.loads(decrypt_backup_bytes(enc_bytes, "local-secret-passphrase").decode("utf-8"))
        assert decrypted["ha_version"] == "2026.11.2"
        assert decrypted["states_count"] == 1

    asyncio.run(_run())


def test_version_matches_config_and_run_script_loads_container_env() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "ha_panel_agent"
    version = next(
        line.split('"')[1]
        for line in (root / "config.yaml").read_text(encoding="utf-8").splitlines()
        if line.startswith("version:")
    )
    assert f'ADDON_VERSION = "{version}"' in (root / "rootfs" / "app" / "const.py").read_text(encoding="utf-8")
    assert (root / "rootfs" / "run.sh").read_bytes().startswith(b"#!/usr/bin/with-contenv sh" + bytes([10]))
    # Every Dockerfile line must start a known instruction unless it continues the previous one
    continued = False
    for line in (root / "Dockerfile").read_text(encoding="utf-8").splitlines():
        if line.strip() and not continued and not line.startswith("#"):
            assert line.split()[0] in {"FROM", "LABEL", "ENV", "WORKDIR", "COPY", "RUN", "CMD", "ARG"}, line
        continued = line.rstrip().endswith(chr(92))


def test_local_policy_allows_integration_config_lovelace_save_and_supervisor_info() -> None:
    policy_rw = LocalPolicyEvaluator(
        {
            "read_only_mode": False,
            "allow_service_calls": True,
            "allow_remote_updates": True,
            "allow_cloud_backups": False,
            "allow_view_logs": True,
        }
    )
    # Integration Options Flow & entry update
    policy_rw.assert_allowed(
        "ha_rest",
        {"method": "POST", "path": "config/config_entries/options/flow"},
        allowed_actions=["control_entities"],
    )
    policy_rw.assert_allowed(
        "ws_command",
        {"command_type": "config_entries/update"},
        allowed_actions=["control_entities"],
    )
    policy_rw.assert_allowed(
        "ws_command",
        {"command_type": "config_entries/disable"},
        allowed_actions=["control_entities"],
    )
    # Lovelace save for automatic entity_id propagation
    policy_rw.assert_allowed(
        "ws_command",
        {"command_type": "lovelace/config/save"},
        allowed_actions=["control_entities"],
    )
    # Supervisor info endpoints & dotted/uppercase slugs
    for subpath in ("addons", "store", "supervisor/info", "core/info", "os/info", "host/info"):
        policy_rw.assert_allowed("supervisor_action", {"method": "GET", "subpath": subpath})
    policy_rw.assert_allowed(
        "supervisor_action",
        {"method": "POST", "subpath": "addons/custom.MyAddon-v2/restart"},
        allowed_actions=["control_entities"],
    )

    # Read-only mode must still block writes
    policy_ro = LocalPolicyEvaluator({"read_only_mode": True, "allow_service_calls": True})
    with pytest.raises(LocalPolicyError):
        policy_ro.assert_allowed(
            "ha_rest",
            {"method": "POST", "path": "config/config_entries/options/flow"},
            allowed_actions=["control_entities"],
        )
    with pytest.raises(LocalPolicyError):
        policy_ro.assert_allowed(
            "ws_command",
            {"command_type": "lovelace/config/save"},
            allowed_actions=["control_entities"],
        )


