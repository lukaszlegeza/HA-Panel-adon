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
        'access_level_global: "read"',
        'access_entities: "global"',
        'access_custom_sentences: "global"',
        'access_updates: "global"',
        'access_backups: "global"',
        'access_ai_models: "global"',
        'access_logs: "global"',
        'access_metrics: "global"',
        'access_ha_users: "global"',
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
    # Default options are strictly read-only (`access_level_global: read`)
    default_policy = LocalPolicyEvaluator({})
    assert default_policy.global_level == "read"
    assert default_policy.effective_level("entities") == "read"
    with pytest.raises(LocalPolicyError) as exc:
        default_policy.assert_allowed("call_service", {"domain": "light", "service": "turn_on"})
    assert exc.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert exc.value.details == {
        "feature": "entities",
        "option": "access_entities",
        "effective": "read",
        "required": "read_action",
    }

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


def _ensure_aiohttp_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    if importlib.util.find_spec("aiohttp") is None:
        import types

        class _FakeFormData:
            def __init__(self) -> None:
                self.fields: list[tuple[str, bytes, str | None, str | None]] = []

            def add_field(
                self,
                name: str,
                value: bytes,
                *,
                filename: str | None = None,
                content_type: str | None = None,
            ) -> None:
                self.fields.append((name, value, filename, content_type))

        fake_aiohttp = types.ModuleType("aiohttp")
        fake_aiohttp.ClientError = Exception  # type: ignore[attr-defined]
        fake_aiohttp.ClientTimeout = lambda **kw: kw  # type: ignore[attr-defined]
        fake_aiohttp.ClientSession = object  # type: ignore[attr-defined]
        fake_aiohttp.ClientWebSocketResponse = object  # type: ignore[attr-defined]
        fake_aiohttp.TCPConnector = object  # type: ignore[attr-defined]
        fake_aiohttp.FormData = _FakeFormData  # type: ignore[attr-defined]
        fake_aiohttp.WSMsgType = SimpleNamespace(TEXT=1, CLOSED=2, ERROR=3)  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "aiohttp", fake_aiohttp)
        for mod_name in (
            "ha_panel_addon.ha_bridge",
            "ha_panel_addon.ha_events",
            "ha_panel_addon.tunnel_agent",
        ):
            mod = sys.modules.get(mod_name)
            if mod is not None and hasattr(mod, "aiohttp"):
                monkeypatch.setattr(mod, "aiohttp", fake_aiohttp)


def test_ha_bridge_non_blocking_update_install_and_zones_labels_registries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)

    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge

    bridge = HomeAssistantBridge(token="sup-token")

    # 1. Slow update.install returns accepted in_progress without waiting for full install
    async def _slow_ws_batch(_session: Any, _commands: Any, **_kwargs: Any) -> Any:
        await asyncio.sleep(0.25)
        return []

    async def _fake_get_state(_session: Any, entity_id: str) -> dict[str, Any]:
        return {"entity_id": entity_id, "state": "on", "attributes": {"in_progress": True}}

    monkeypatch.setattr(bridge, "_ws_batch", _slow_ws_batch)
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
    async def _failing_ws_batch(_session: Any, commands: Any, **_kwargs: Any) -> Any:
        assert commands[0][0] == "call_service"
        raise HABridgeError("api_error", "Błąd komendy HA WS 'call_service': invalid entity")

    monkeypatch.setattr(bridge, "_ws_batch", _failing_ws_batch)

    with pytest.raises(HABridgeError, match="invalid entity"):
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
    _ensure_aiohttp_stub(monkeypatch)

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
        allowed_actions=["manage_integrations"],
    )
    policy_rw.assert_allowed(
        "ws_command",
        {"command_type": "config_entries/disable"},
        allowed_actions=["manage_integrations"],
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


def test_addon_v035_host_metrics_policy_and_minimal_privileges(tmp_path: Path) -> None:
    from ha_panel_addon.const import ADDON_VERSION
    from ha_panel_addon.host_metrics import collect_host_metrics

    assert ADDON_VERSION == "0.3.27"
    config_yaml = (ADDON_DIR / "config.yaml").read_text(encoding="utf-8")
    assert 'version: "0.3.27"' in config_yaml
    assert 'access_metrics: "global"' in config_yaml
    # Ensure NO privilege escalation was added to config.yaml!
    import re

    for forbidden in (r"^\s*privileged:", r"^\s*full_access:\s*true", r"^\s*host_pid:\s*true", r"^\s*devices:"):
        assert not re.search(forbidden, config_yaml, re.M), forbidden

    # 1. Mock sysfs + procfs WITH thermal zone -> collects temperature + RAM/load/net/uptime
    sys_dir = tmp_path / "sys"
    tz0 = sys_dir / "class" / "thermal" / "thermal_zone0"
    tz0.mkdir(parents=True)
    (tz0 / "type").write_text("x86_pkg_temp\n", encoding="utf-8")
    (tz0 / "temp").write_text("51400\n", encoding="utf-8")

    proc_dir = tmp_path / "proc"
    (proc_dir / "net").mkdir(parents=True)
    (proc_dir / "meminfo").write_text("MemTotal:       4096000 kB\nMemAvailable:   2048000 kB\n", encoding="utf-8")
    (proc_dir / "loadavg").write_text("0.42 0.38 0.30 1/120 1234\n", encoding="utf-8")
    (proc_dir / "uptime").write_text("90060.00 10000.00\n", encoding="utf-8")
    (proc_dir / "net" / "dev").write_text(
        "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets\n"
        "  lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n"
        "  eth0: 10485760 100 0 0 0 0 0 0 5242880 50 0 0 0 0 0 0\n",
        encoding="utf-8",
    )

    metrics = collect_host_metrics(sysfs_root=sys_dir, procfs_root=proc_dir, disk_path=tmp_path)
    assert metrics["temperature_available"] is True
    assert metrics["temperature_c"] == 51.4
    assert metrics["temperature_sensor"] == "x86_pkg_temp"
    assert metrics["memory_percent"] == 50.0
    assert metrics["load_1m"] == 0.42
    assert metrics["network_rx_mb"] == 10.0
    assert metrics["network_tx_mb"] == 5.0
    assert metrics["uptime_text"] == "1 d 1 godz. 1 min"

    # 2. Without any thermal sensor -> explicitly reports unavailable + reason
    empty_sys = tmp_path / "empty_sys"
    empty_sys.mkdir()
    metrics_no_temp = collect_host_metrics(sysfs_root=empty_sys, procfs_root=proc_dir, disk_path=tmp_path)
    assert metrics_no_temp["temperature_available"] is False
    assert metrics_no_temp["temperature_c"] is None
    assert "czujnika temperatury" in (metrics_no_temp["temperature_unavailable_reason"] or "")

    # 3. Local policy checks for v0.3.5 RPCs
    tiny_png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16).decode("ascii")
    valid_upload_params = {
        "filename": "avatar.png",
        "content_type": "image/png",
        "content_b64": tiny_png_b64,
    }
    valid_sm_flow = {
        "method": "POST",
        "path": "config/config_entries/flow",
        "json_body": {"handler": "systemmonitor", "show_advanced_options": False},
    }

    policy_ro = LocalPolicyEvaluator({"read_only_mode": True, "allow_service_calls": False})
    policy_ro.assert_allowed("get_host_metrics", {})
    policy_ro.assert_allowed("ws_command", {"command_type": "person/list"})
    policy_ro.assert_allowed("fetch_ha_image", {"path": "/api/image/serve/abc/512x512"})
    policy_ro.assert_allowed("fetch_ha_image", {"path": "/local/avatars/jan.jpg"})
    with pytest.raises(LocalPolicyError):
        policy_ro.assert_allowed("fetch_ha_image", {"path": "/etc/passwd"})
    with pytest.raises(LocalPolicyError):
        policy_ro.assert_allowed("upload_ha_image", valid_upload_params, allowed_actions=["control_entities"])
    with pytest.raises(LocalPolicyError):
        policy_ro.assert_allowed("ha_rest", valid_sm_flow, allowed_actions=["control_entities"])

    policy_rw = LocalPolicyEvaluator({"read_only_mode": False, "allow_service_calls": True})
    policy_rw.assert_allowed("upload_ha_image", valid_upload_params, allowed_actions=["control_entities"])
    policy_rw.assert_allowed("ws_command", {"command_type": "person/update"}, allowed_actions=["control_entities"])
    policy_rw.assert_allowed("ha_rest", valid_sm_flow, allowed_actions=["control_entities"])


def test_fetch_ha_image_security_traversal_redirects_mime_and_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks
            self.chunks_read = 0

        async def iter_chunked(self, _size: int):
            for ch in self._chunks:
                self.chunks_read += 1
                yield ch

    class _FakeResp:
        def __init__(
            self,
            *,
            status: int = 200,
            headers: dict[str, str] | None = None,
            chunks: list[bytes] | None = None,
        ) -> None:
            self.status = status
            self.headers = headers or {}
            self.content = _FakeStream(chunks or [])

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def read(self) -> bytes:
            return b"".join(self.content._chunks)

    class _FakeSession:
        def __init__(self, response_factory: Any) -> None:
            self.calls: list[tuple[str, dict[str, Any]]] = []
            self._factory = response_factory

        def get(self, url: str, **kwargs: Any) -> _FakeResp:
            self.calls.append((url, kwargs))
            return self._factory(url, kwargs)

    policy = LocalPolicyEvaluator({"read_only_mode": True})
    bridge = HomeAssistantBridge(token="test-token", core_api_url="http://supervisor/core/api")
    agent = HAPanelAddonAgent({"read_only_mode": True}, bridge=bridge)

    malicious_paths: list[Any] = [
        # Dot-dot traversal
        "/local/../api/config",
        "/local/../../host/info",
        "/api/image/serve/../../config",
        "/api/image/serve/abc/../def/512x512",
        "/local/a/..b/pic.png",
        "/local/foo..bar.png",
        # Single-dot segment
        "/local/./avatar.png",
        "/local/avatars/./avatar.png",
        "/api/image/serve/./512x512",
        "/local/.",
        # Backslashes
        r"/local/..\api\config",
        r"/local/avatars\jan.png",
        r"/api/image/serve/abc\512x512",
        # Percent-encoding (single & double)
        "/local/%2e%2e/api/config",
        "/local/%252e%252e/api/config",
        "/local/%2e/avatar.png",
        "/local/a%2fb.png",
        "/local/a%5cb.png",
        "/local/a%00.png",
        "/api/image/serve/%2e%2e/512x512",
        # Double slashes
        "//example.com/local/avatar.png",
        "/local//avatar.png",
        "/api/image/serve//abc/512x512",
        "///local/avatar.png",
        # Query strings and fragments
        "/local/avatar.png?v=1",
        "/local/avatar.png#frag",
        "/api/image/serve/abc/512x512?x=1",
        "/api/image/serve/abc/512x512#top",
        # Control characters
        "/local/avatar.png\x00",
        "/local/avatar.png\r\nX-Injected: 1",
        "/local/\tavatar.png",
        "/local/avatar.png\x7f",
        "\n/local/avatar.png",
        # Full URLs and schemes
        "http://supervisor/core/local/avatar.png",
        "https://example.com/local/avatar.png",
        "http://127.0.0.1:8123/api/image/serve/abc/512x512",
        "file:///etc/passwd",
        # Non-image / hidden / malformed paths
        "/local/secrets.yaml",
        "/local/xss.svg",
        "/local/index.html",
        "/local/.hidden.png",
        "/local/",
        "/api/image/serve/",
        "/api/image/serve/abc",
        "/api/image/serve/abc/512x512/extra",
        "/api/config",
        "",
        None,
    ]

    never_called_session = _FakeSession(lambda *_a: _FakeResp())

    async def _check_malicious() -> None:
        for bad in malicious_paths:
            with pytest.raises(LocalPolicyError):
                policy.assert_allowed("fetch_ha_image", {"path": bad})
            with pytest.raises(LocalPolicyError):
                await agent.handle_rpc(never_called_session, "fetch_ha_image", {"path": bad}, None)  # type: ignore[arg-type]
            with pytest.raises(HABridgeError):
                await bridge.fetch_ha_image(never_called_session, bad)  # type: ignore[arg-type]
        assert never_called_session.calls == []

    asyncio.run(_check_malicious())

    # Redirects must be blocked (allow_redirects=False + 3xx rejected)
    redir_session = _FakeSession(
        lambda *_a: _FakeResp(status=302, headers={"Location": "/api/config"})
    )
    with pytest.raises(HABridgeError, match="przekierowanie"):
        asyncio.run(bridge.fetch_ha_image(redir_session, "/local/avatar.png"))  # type: ignore[arg-type]
    assert len(redir_session.calls) == 1
    assert redir_session.calls[0][1]["allow_redirects"] is False

    # Non-image Content-Type or SVG or missing Content-Type rejected
    for bad_ctype in ("application/json", "text/html", "image/svg+xml", ""):
        hdrs = {"Content-Type": bad_ctype} if bad_ctype else {}
        s_bad_ct = _FakeSession(
            lambda *_a, h=hdrs: _FakeResp(status=200, headers=h, chunks=[b'{"secret":true}'])
        )
        with pytest.raises(HABridgeError, match="Niedozwolony typ"):
            asyncio.run(bridge.fetch_ha_image(s_bad_ct, "/local/avatar.png"))  # type: ignore[arg-type]

    # Spoofed image Content-Type with non-image body rejected
    s_spoof = _FakeSession(
        lambda *_a: _FakeResp(status=200, headers={"Content-Type": "image/png"}, chunks=[b'{"secret":true}'])
    )
    with pytest.raises(HABridgeError, match="poprawnego pliku obrazu"):
        asyncio.run(bridge.fetch_ha_image(s_spoof, "/local/avatar.png"))  # type: ignore[arg-type]

    # Oversized Content-Length rejected BEFORE reading stream
    oversize_resp = _FakeResp(
        status=200,
        headers={"Content-Type": "image/png", "Content-Length": str(2 * 1024 * 1024 + 1)},
        chunks=[b"\x89PNG\r\n\x1a\n" + b"\x00" * 100],
    )
    s_big_hdr = _FakeSession(lambda *_a: oversize_resp)
    with pytest.raises(HABridgeError, match="2 MB"):
        asyncio.run(bridge.fetch_ha_image(s_big_hdr, "/local/avatar.png"))  # type: ignore[arg-type]
    assert oversize_resp.content.chunks_read == 0

    # Oversized chunked stream (without Content-Length) aborts early
    chunk_64k = b"\x00" * (64 * 1024)
    stream_resp = _FakeResp(
        status=200,
        headers={"Content-Type": "image/png"},
        chunks=[b"\x89PNG\r\n\x1a\n" + chunk_64k] + [chunk_64k] * 40,
    )
    s_big_stream = _FakeSession(lambda *_a: stream_resp)
    with pytest.raises(HABridgeError, match="2 MB"):
        asyncio.run(bridge.fetch_ha_image(s_big_stream, "/local/avatar.png"))  # type: ignore[arg-type]
    assert stream_resp.content.chunks_read < 40

    # Valid person.* image paths succeed
    valid_samples = [
        ("/api/image/serve/abc123_def/512x512", "image/png", b"\x89PNG\r\n\x1a\n" + b"\x01" * 24),
        ("/api/image/serve/user-42/original", "image/jpeg", b"\xff\xd8\xff\xe0" + b"\x02" * 24),
        ("/local/jan.jpg", "image/jpeg", b"\xff\xd8\xff\xe1" + b"\x03" * 24),
        ("/local/avatars/anna_2.webp", "image/webp", b"RIFF\x18\x00\x00\x00WEBPVP8 " + b"\x04" * 16),
        ("/local/sub/dir/photo.PNG", "image/png; charset=binary", b"\x89PNG\r\n\x1a\n" + b"\x05" * 16),
    ]
    for path, ctype_hdr, payload in valid_samples:
        s_ok = _FakeSession(
            lambda *_a, h=ctype_hdr, d=payload: _FakeResp(
                status=200,
                headers={"Content-Type": h, "Content-Length": str(len(d))},
                chunks=[d],
            )
        )
        res = asyncio.run(agent.handle_rpc(s_ok, "fetch_ha_image", {"path": path}, None))  # type: ignore[arg-type]
        assert res is not None
        assert base64.b64decode(res["content_b64"]) == payload
        assert res["content_type"] == ctype_hdr.split(";")[0].strip().lower()
        assert s_ok.calls[0][0] == f"http://supervisor/core{path}"
        assert s_ok.calls[0][1]["allow_redirects"] is False

    # HTTP 404 on valid path returns None (preserves panel 404 behavior)
    s_404 = _FakeSession(lambda *_a: _FakeResp(status=404, headers={"Content-Type": "text/plain"}))
    assert asyncio.run(bridge.fetch_ha_image(s_404, "/local/missing.png")) is None  # type: ignore[arg-type]


def test_upload_ha_image_security_and_valid_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    jpeg_bytes = b"\xff\xd8\xff\xe0" + b"\x11" * 32
    jpeg_b64 = base64.b64encode(jpeg_bytes).decode("ascii")
    webp_bytes = b"RIFF\x20\x00\x00\x00WEBPVP8 " + b"\x22" * 16
    webp_b64 = base64.b64encode(webp_bytes).decode("ascii")

    class _FakeResp:
        def __init__(self, status: int = 200, body: dict[str, Any] | None = None) -> None:
            self.status = status
            self._body = body or {"id": "img_abc123"}

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def json(self) -> dict[str, Any]:
            return self._body

        async def text(self) -> str:
            return json.dumps(self._body)

    class _FakeSession:
        def __init__(self, status: int = 200) -> None:
            self.status = status
            self.calls: list[tuple[str, dict[str, Any]]] = []

        def post(self, url: str, **kwargs: Any) -> _FakeResp:
            self.calls.append((url, kwargs))
            return _FakeResp(status=self.status)

    bridge = HomeAssistantBridge(token="test-token", core_api_url="http://supervisor/core/api")
    ro_agent = HAPanelAddonAgent({"read_only_mode": True, "allow_service_calls": True}, bridge=bridge)
    rw_agent = HAPanelAddonAgent({"read_only_mode": False, "allow_service_calls": True}, bridge=bridge)
    session = _FakeSession()

    # Blocked in read_only_mode even with valid image
    with pytest.raises(LocalPolicyError):
        asyncio.run(
            ro_agent.handle_rpc(
                session,  # type: ignore[arg-type]
                "upload_ha_image",
                {"filename": "avatar.png", "content_type": "image/png", "content_b64": png_b64},
                ["control_entities"],
            )
        )
    assert session.calls == []

    # Malicious / invalid inputs rejected by BOTH policy and bridge
    bad_payloads = [
        {"filename": "../evil.png", "content_type": "image/png", "content_b64": png_b64},
        {"filename": r"a\b.png", "content_type": "image/png", "content_b64": png_b64},
        {"filename": "a\r\nb.png", "content_type": "image/png", "content_b64": png_b64},
        {"filename": ".hidden.png", "content_type": "image/png", "content_b64": png_b64},
        {"filename": "a%2e.png", "content_type": "image/png", "content_b64": png_b64},
        {"filename": "avatar.svg", "content_type": "image/svg+xml", "content_b64": png_b64},
        {"filename": "avatar.png", "content_type": "image/png; charset=utf-8", "content_b64": png_b64},
        {"filename": "avatar.png", "content_type": "image/png", "content_b64": "!!!not-base64!!!"},
        {"filename": "avatar.png", "content_type": "image/png", "content_b64": ""},
        {
            "filename": "avatar.png",
            "content_type": "image/png",
            "content_b64": base64.b64encode(b'{"not":"png"}').decode("ascii"),
        },
        {
            "filename": "huge.png",
            "content_type": "image/png",
            "content_b64": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * (2 * 1024 * 1024)).decode("ascii"),
        },
    ]
    for bad in bad_payloads:
        with pytest.raises(LocalPolicyError):
            asyncio.run(rw_agent.handle_rpc(session, "upload_ha_image", bad, ["control_entities"]))  # type: ignore[arg-type]
        with pytest.raises(HABridgeError):
            asyncio.run(
                bridge.upload_ha_image(
                    session,  # type: ignore[arg-type]
                    filename=bad["filename"],
                    content_type=bad["content_type"],
                    content_b64=bad["content_b64"],
                )
            )
    assert session.calls == []

    # Redirect on upload rejected
    redir_session = _FakeSession(status=302)
    with pytest.raises(HABridgeError, match="przekierowanie"):
        asyncio.run(
            rw_agent.handle_rpc(
                redir_session,  # type: ignore[arg-type]
                "upload_ha_image",
                {"filename": "avatar.png", "content_type": "image/png", "content_b64": png_b64},
                ["control_entities"],
            )
        )
    assert redir_session.calls[0][1]["allow_redirects"] is False

    # Valid PNG, JPEG, WEBP uploads succeed
    for fname, ctype, b64_data in (
        ("avatar.png", "image/png", png_b64),
        ("photo_1.jpg", "image/jpeg", jpeg_b64),
        ("pic.webp", "image/webp", webp_b64),
    ):
        res = asyncio.run(
            rw_agent.handle_rpc(
                session,  # type: ignore[arg-type]
                "upload_ha_image",
                {"filename": fname, "content_type": ctype, "content_b64": b64_data},
                ["control_entities"],
            )
        )
        assert res["id"] == "img_abc123"
        assert session.calls[-1][0] == "http://supervisor/core/api/image"
        assert session.calls[-1][1]["allow_redirects"] is False


def test_config_entries_flow_only_systemmonitor_and_read_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    class _FakeResp:
        def __init__(self, status: int, body: Any) -> None:
            self.status = status
            self.content_type = "application/json"
            self._body = body

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def json(self) -> Any:
            return self._body

        async def text(self) -> str:
            return json.dumps(self._body)

    class _FakeSession:
        def __init__(self, handler_fn: Any) -> None:
            self.calls: list[tuple[str, str, Any, dict[str, Any]]] = []
            self._handler = handler_fn

        def request(self, method: str, url: str, **kwargs: Any) -> _FakeResp:
            self.calls.append((method, url, kwargs.get("json"), kwargs))
            return self._handler(method, url, kwargs.get("json"))

    bridge = HomeAssistantBridge(token="test-token", core_api_url="http://supervisor/core/api")
    rw_agent = HAPanelAddonAgent({"read_only_mode": False, "allow_service_calls": True}, bridge=bridge)
    ro_agent = HAPanelAddonAgent({"read_only_mode": True, "allow_service_calls": True}, bridge=bridge)

    never_session = _FakeSession(lambda *_a: _FakeResp(200, {}))

    # 1. Non-systemmonitor domains, GET on flow, path traversal, and unregistered flow_ids are blocked
    blocked_requests = [
        {"method": "POST", "path": "config/config_entries/flow", "json_body": {"handler": "mqtt"}},
        {"method": "POST", "path": "config/config_entries/flow", "json_body": {"handler": "command_line"}},
        {"method": "POST", "path": "config/config_entries/flow", "json_body": {}},
        {"method": "POST", "path": "config/config_entries/flow"},
        {"method": "GET", "path": "config/config_entries/flow"},
        {"method": "GET", "path": "config/config_entries/flow/sm_flow_1"},
        {"method": "POST", "path": "config/config_entries/flow/unregistered_foreign_flow", "json_body": {}},
        {"method": "DELETE", "path": "config/config_entries/flow/unregistered_foreign_flow"},
        {"method": "GET", "path": "config/config_entries/flow/../../error_log"},
        {"method": "POST", "path": "config/config_entries/flow/%2e%2e/entry/1", "json_body": {}},
        {"method": "POST", "path": "config/config_entries/flow/abc?x=1", "json_body": {}},
        {"method": "POST", "path": "config/config_entries/flow/abc#frag", "json_body": {}},
        {"method": "POST", "path": r"config/config_entries/flow\abc", "json_body": {}},
        {"method": "GET", "path": "config/automation/config/../../states"},
    ]
    for req in blocked_requests:
        with pytest.raises(LocalPolicyError):
            asyncio.run(rw_agent.handle_rpc(never_session, "ha_rest", req, ["control_entities"]))  # type: ignore[arg-type]
        with pytest.raises(HABridgeError):
            asyncio.run(
                bridge.ha_rest(
                    never_session,  # type: ignore[arg-type]
                    str(req["method"]),
                    str(req["path"]),
                    req.get("json_body"),
                )
            )
    assert never_session.calls == []

    # 2. Valid systemmonitor start blocked in read_only_mode
    start_req = {
        "method": "POST",
        "path": "config/config_entries/flow",
        "json_body": {"handler": "systemmonitor", "show_advanced_options": False},
    }
    with pytest.raises(LocalPolicyError):
        asyncio.run(ro_agent.handle_rpc(never_session, "ha_rest", start_req, ["control_entities"]))  # type: ignore[arg-type]
    assert never_session.calls == []

    # 3. Full valid System Monitor install flow (start -> step -> create_entry)
    def _sm_flow_handler(method: str, url: str, body: Any) -> _FakeResp:
        if method == "POST" and url.endswith("/config/config_entries/flow"):
            assert body["handler"] == "systemmonitor"
            return _FakeResp(
                200,
                {"type": "form", "flow_id": "sm_flow_01", "handler": "systemmonitor", "step_id": "user"},
            )
        if method == "POST" and url.endswith("/config/config_entries/flow/sm_flow_01"):
            return _FakeResp(
                200,
                {
                    "type": "create_entry",
                    "handler": "systemmonitor",
                    "result": {"entry_id": "ce_sysmon_1"},
                },
            )
        return _FakeResp(404, {"error": "unexpected"})

    flow_session = _FakeSession(_sm_flow_handler)

    step1 = asyncio.run(rw_agent.handle_rpc(flow_session, "ha_rest", start_req, ["control_entities"]))  # type: ignore[arg-type]
    assert step1["flow_id"] == "sm_flow_01"
    assert "sm_flow_01" in bridge.active_config_flow_ids()
    assert flow_session.calls[0][3]["allow_redirects"] is False

    # Continuing active flow is STILL blocked if read_only_mode is enabled
    step2_req = {
        "method": "POST",
        "path": "config/config_entries/flow/sm_flow_01",
        "json_body": {},
    }
    with pytest.raises(LocalPolicyError):
        asyncio.run(ro_agent.handle_rpc(flow_session, "ha_rest", step2_req, ["control_entities"]))  # type: ignore[arg-type]

    # Foreign flow_id is still blocked even while sm_flow_01 is active
    with pytest.raises(LocalPolicyError):
        asyncio.run(
            rw_agent.handle_rpc(
                flow_session,  # type: ignore[arg-type]
                "ha_rest",
                {"method": "POST", "path": "config/config_entries/flow/other_flow_99", "json_body": {}},
                ["control_entities"],
            )
        )

    # Valid continuation finishes and removes flow_id from active registry
    step2 = asyncio.run(rw_agent.handle_rpc(flow_session, "ha_rest", step2_req, ["control_entities"]))  # type: ignore[arg-type]
    assert step2["type"] == "create_entry"
    assert step2["result"]["entry_id"] == "ce_sysmon_1"
    assert "sm_flow_01" not in bridge.active_config_flow_ids()

    # Reusing completed flow_id is now rejected
    with pytest.raises(LocalPolicyError):
        asyncio.run(rw_agent.handle_rpc(flow_session, "ha_rest", step2_req, ["control_entities"]))  # type: ignore[arg-type]

    # 4. Unexpected handler returned by HA is rejected and NOT registered
    bad_ha_session = _FakeSession(
        lambda *_a: _FakeResp(200, {"type": "form", "flow_id": "hijacked_flow", "handler": "mqtt"})
    )
    with pytest.raises(HABridgeError, match="Nieoczekiwana domena"):
        asyncio.run(rw_agent.handle_rpc(bad_ha_session, "ha_rest", start_req, ["control_entities"]))  # type: ignore[arg-type]
    assert "hijacked_flow" not in bridge.active_config_flow_ids()

    # 5. Redirect in HA REST is rejected
    redir_session = _FakeSession(lambda *_a: _FakeResp(302, {}))
    with pytest.raises(HABridgeError, match="przekierowanie"):
        asyncio.run(rw_agent.handle_rpc(redir_session, "ha_rest", start_req, ["control_entities"]))  # type: ignore[arg-type]


def test_addon_v036_voice_assistant_ws_commands_and_strict_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.const import ADDON_VERSION
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge

    assert ADDON_VERSION == "0.3.27"
    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 0.3.6" in changelog
    assert "## 0.3.7" in changelog
    assert "## 0.3.10" in changelog
    assert "## 0.3.11" in changelog

    ro = LocalPolicyEvaluator({"read_only_mode": True, "allow_service_calls": False})
    rw_no_svc = LocalPolicyEvaluator({"read_only_mode": False, "allow_service_calls": False})
    rw = LocalPolicyEvaluator({"read_only_mode": False, "allow_service_calls": True})

    # 1. Read-only voice/registry commands allowed even in read_only_mode with valid params
    ro.assert_allowed("ws_command", {"command_type": "homeassistant/expose_entity/list", "params": {}})
    ro.assert_allowed(
        "ws_command",
        {"command_type": "config/entity_registry/get", "params": {"entity_id": "light.salon"}},
    )
    ro.assert_allowed(
        "ws_command",
        {"command_type": "assist_pipeline/pipeline_debug/list", "params": {"pipeline_id": "01JABCDEF1234567890"}},
    )
    ro.assert_allowed(
        "ws_command",
        {
            "command_type": "assist_pipeline/pipeline_debug/list",
            "params": {"pipeline_id": "conversation.home_assistant"},
        },
    )
    ro.assert_allowed(
        "ws_command",
        {
            "command_type": "assist_pipeline/pipeline_debug/get",
            "params": {"pipeline_id": "01JABCDEF1234567890", "pipeline_run_id": "01JRUN987654321"},
        },
    )

    # 2. Invalid params on read-only commands rejected
    bad_read_cases: list[dict[str, Any]] = [
        {"command_type": "homeassistant/expose_entity/list", "params": {"extra": True}},
        {"command_type": "config/entity_registry/get", "params": {}},
        {"command_type": "config/entity_registry/get", "params": {"entity_id": "INVALID.ENTITY"}},
        {"command_type": "config/entity_registry/get", "params": {"entity_id": "../secret"}},
        {"command_type": "config/entity_registry/get", "params": {"entity_id": "light.salon", "extra": 1}},
        {"command_type": "assist_pipeline/pipeline_debug/list", "params": {}},
        {"command_type": "assist_pipeline/pipeline_debug/list", "params": {"pipeline_id": "../etc"}},
        {"command_type": "assist_pipeline/pipeline_debug/list", "params": {"pipeline_id": "p1", "extra": "x"}},
        {"command_type": "assist_pipeline/pipeline_debug/get", "params": {"pipeline_id": "p1"}},
        {
            "command_type": "assist_pipeline/pipeline_debug/get",
            "params": {"pipeline_id": "p1", "pipeline_run_id": "run/../../bad"},
        },
        {
            "command_type": "assist_pipeline/pipeline_debug/get",
            "params": {"pipeline_id": "p1", "pipeline_run_id": "r1", "extra": 1},
        },
    ]
    for case in bad_read_cases:
        with pytest.raises(LocalPolicyError):
            ro.assert_allowed("ws_command", case)

    # 3. Write command homeassistant/expose_entity enforces local switches, RBAC, and strict schema
    valid_expose = {
        "command_type": "homeassistant/expose_entity",
        "params": {
            "assistants": ["conversation"],
            "entity_ids": ["light.salon", "switch.lampa_biurko"],
            "should_expose": True,
        },
    }
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("ws_command", valid_expose, allowed_actions=["control_entities"])
    with pytest.raises(LocalPolicyError):
        rw_no_svc.assert_allowed("ws_command", valid_expose, allowed_actions=["control_entities"])
    with pytest.raises(LocalPolicyError) as exc_perm:
        rw.assert_allowed("ws_command", valid_expose, allowed_actions=["view_overview"])
    assert exc_perm.value.code == "permission_denied"

    # Allowed when read_only_mode=False, allow_service_calls=True, control_entities granted
    rw.assert_allowed("ws_command", valid_expose, allowed_actions=["control_entities"])

    bad_expose_params: list[Any] = [
        None,
        "not-a-dict",
        {},
        {"assistants": ["conversation"], "entity_ids": ["light.salon"]},  # missing should_expose
        {
            "assistants": ["conversation"],
            "entity_ids": ["light.salon"],
            "should_expose": True,
            "extra": "nope",
        },
        {"assistants": [], "entity_ids": ["light.salon"], "should_expose": True},
        {"assistants": ["unknown_assistant"], "entity_ids": ["light.salon"], "should_expose": True},
        {"assistants": "conversation", "entity_ids": ["light.salon"], "should_expose": True},
        {"assistants": ["conversation"], "entity_ids": [], "should_expose": True},
        {"assistants": ["conversation"], "entity_ids": ["bad entity id"], "should_expose": True},
        {"assistants": ["conversation"], "entity_ids": ["light.UPPER"], "should_expose": True},
        {
            "assistants": ["conversation"],
            "entity_ids": [f"light.e_{i}" for i in range(101)],
            "should_expose": True,
        },
        {"assistants": ["conversation"], "entity_ids": ["light.salon"], "should_expose": 1},
        {"assistants": ["conversation"], "entity_ids": ["light.salon"], "should_expose": "true"},
        {"assistants": ["conversation"], "entity_ids": ["light.salon"], "should_expose": None},
    ]
    bridge = HomeAssistantBridge(token="sup-token")
    ws_called: list[Any] = []

    async def _fake_ws_batch(_session: Any, commands: list[tuple[str, dict[str, Any]]], **_kw: Any) -> list[Any]:
        ws_called.extend(commands)
        return [{"changed_entity_ids": ["light.salon"]}]

    monkeypatch.setattr(bridge, "_ws_batch", _fake_ws_batch)

    for bad_p in bad_expose_params:
        with pytest.raises(LocalPolicyError):
            rw.assert_allowed(
                "ws_command",
                {"command_type": "homeassistant/expose_entity", "params": bad_p},
                allowed_actions=["control_entities"],
            )
        with pytest.raises(HABridgeError):
            asyncio.run(bridge.ws_command(SimpleNamespace(), "homeassistant/expose_entity", bad_p))  # type: ignore[arg-type]

    assert ws_called == []

    # Valid call passes through bridge.ws_command with deduplicated entity_ids
    res = asyncio.run(
        bridge.ws_command(
            SimpleNamespace(),  # type: ignore[arg-type]
            "homeassistant/expose_entity",
            {
                "assistants": ["conversation"],
                "entity_ids": ["light.salon", "light.salon"],
                "should_expose": False,
            },
        )
    )
    assert res == {"changed_entity_ids": ["light.salon"]}
    assert ws_called == [
        (
            "homeassistant/expose_entity",
            {
                "assistants": ["conversation"],
                "entity_ids": ["light.salon"],
                "should_expose": False,
            },
        )
    ]

    # Ensure unrelated commands (e.g. expose_new_entities/set, entity_registry/remove) were NOT widened
    for forbidden_cmd in (
        "homeassistant/expose_new_entities/set",
        "homeassistant/expose_new_entities/get",
        "config/entity_registry/remove",
        "assist_pipeline/run",
        "assist_pipeline/device/capture",
    ):
        with pytest.raises(LocalPolicyError):
            rw.assert_allowed("ws_command", {"command_type": forbidden_cmd}, allowed_actions=["control_entities"])


def test_addon_v037_custom_sentences_manifest_docs_and_policy() -> None:
    from ha_panel_addon.const import ADDON_VERSION

    assert ADDON_VERSION == "0.3.27"
    config_yaml = (ADDON_DIR / "config.yaml").read_text(encoding="utf-8")
    assert 'version: "0.3.27"' in config_yaml
    assert "type: homeassistant_config" in config_yaml
    assert "read_only: false" in config_yaml
    assert 'access_custom_sentences: "global"' in config_yaml
    assert 'access_custom_sentences: "list(global|off|read|read_action_edit)"' in config_yaml

    reqs = (ADDON_DIR / "requirements.txt").read_text(encoding="utf-8")
    assert "PyYAML" in reqs

    docs = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    assert "homeassistant_config" in docs
    assert "secrets.yaml" in docs
    assert "custom_sentences/pl/ha_panel.yaml" in docs
    assert "access_custom_sentences" in docs

    for lang_file in ("pl.yaml", "en.yaml"):
        tr = (ADDON_DIR / "translations" / lang_file).read_text(encoding="utf-8")
        assert "access_custom_sentences:" in tr

    valid_yaml = (
        'language: "pl"\n'
        "intents:\n"
        "  HassTurnOn:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "odpal {name}"\n'
    )

    # Default policy: global=read, custom_sentences=global -> read allowed (empty params), write blocked
    default_pol = LocalPolicyEvaluator({})
    assert default_pol.effective_level("custom_sentences") == "read"
    default_pol.assert_allowed("read_custom_sentences", {})
    with pytest.raises(LocalPolicyError):
        default_pol.assert_allowed("read_custom_sentences", {"path": "../secrets.yaml"})
    with pytest.raises(LocalPolicyError):
        default_pol.assert_allowed(
            "write_custom_sentences",
            {"content": valid_yaml},
            allowed_actions=["manage_automations"],
        )

    # Legacy read_only_mode=False, allow_custom_sentences=False -> migrated to read -> write STILL blocked
    opt_off = LocalPolicyEvaluator({"read_only_mode": False, "allow_custom_sentences": False})
    with pytest.raises(LocalPolicyError, match="access_custom_sentences"):
        opt_off.assert_allowed(
            "write_custom_sentences",
            {"content": valid_yaml},
            allowed_actions=["manage_automations"],
        )

    # Legacy read_only_mode=True, allow_custom_sentences=True -> migrated to read -> write STILL blocked
    ro_on = LocalPolicyEvaluator({"read_only_mode": True, "allow_custom_sentences": True})
    with pytest.raises(LocalPolicyError, match="access_custom_sentences"):
        ro_on.assert_allowed(
            "write_custom_sentences",
            {"content": valid_yaml},
            allowed_actions=["manage_automations"],
        )

    # Both enabled: requires manage_automations, rejects ANY path / extra param
    enabled = LocalPolicyEvaluator({"read_only_mode": False, "allow_custom_sentences": True})
    with pytest.raises(LocalPolicyError) as exc_perm:
        enabled.assert_allowed(
            "write_custom_sentences",
            {"content": valid_yaml},
            allowed_actions=["view_overview"],
        )
    assert exc_perm.value.code == "permission_denied"

    for bad_key in ("path", "file", "filename", "language", "target"):
        with pytest.raises(LocalPolicyError):
            enabled.assert_allowed(
                "write_custom_sentences",
                {"content": valid_yaml, bad_key: "../secrets.yaml"},
                allowed_actions=["manage_automations"],
            )

    enabled.assert_allowed(
        "write_custom_sentences",
        {"content": valid_yaml, "allow_sensitive": False},
        allowed_actions=["manage_automations"],
    )


def test_addon_v037_custom_sentences_validation_symlinks_backup_atomic_and_reload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.custom_sentences import (
        MAX_CUSTOM_SENTENCES_BYTES,
        CustomSentencesConflictError,
        CustomSentencesSecurityError,
        CustomSentencesValidationError,
        read_custom_sentences_file,
        validate_custom_sentences_yaml,
        write_custom_sentences_file,
    )
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    # 1. Schema & safety validation cases
    valid_basic = (
        'language: "pl"\n'
        "intents:\n"
        "  HassTurnOn:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "odpal {name}"\n'
        "        slots:\n"
        '          name: "żyrandol"\n'
    )
    parsed = validate_custom_sentences_yaml(valid_basic)
    assert parsed["language"] == "pl"

    # Verified built-in timer intents allowed; wrong/unknown custom intents rejected
    valid_timer = (
        'language: "pl"\n'
        "intents:\n"
        "  HassStartTimer:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "odliczaj {minutes} minut"\n'
    )
    validate_custom_sentences_yaml(valid_timer)

    invalid_yamls: list[str] = [
        "",
        "not: [valid: yaml",
        'language: "en"\nintents:\n  HassTurnOn:\n    data:\n      - sentences: ["test ok"]\n',
        'language: "pl"\nextra_key: 123\nintents: {}\n',
        'language: "pl"\nresponses:\n  intents:\n    HassTurnOn:\n      default: "ok"\nintents: {}\n',
        # Unknown custom intent (requires intent_script)
        'language: "pl"\nintents:\n  MyCustomMovieIntent:\n    data:\n      - sentences: ["robimy kino"]\n',
        # Deprecated / disallowed intents
        'language: "pl"\nintents:\n  HassOpenCover:\n    data:\n      - sentences: ["otwórz rolety"]\n',
        'language: "pl"\nintents:\n  HassLockDoor:\n    data:\n      - sentences: ["zamknij zamek"]\n',
        # Old typo timer intent
        'language: "pl"\nintents:\n  HassTimerStart:\n    data:\n      - sentences: ["ustaw minutnik"]\n',
        # Duplicate YAML keys
        'language: "pl"\nintents:\n  HassTurnOn:\n    data:\n      - sentences: ["a ok"]\n  HassTurnOn:\n    data:\n      - sentences: ["b ok"]\n',
        # Jinja template injection
        'language: "pl"\nintents:\n  HassTurnOn:\n    data:\n      - sentences: ["odpal {{ states.light }}"]\n',
        # NUL byte
        'language: "pl"\nintents: {}\x00\n',
        # Oversized (> 64 KiB)
        'language: "pl"\nintents:\n  HassTurnOn:\n    data:\n      - sentences:\n'
        + "".join(f'          - "zdanie numer {i:04d} {"a" * 80}"\n' for i in range(900)),
    ]
    for bad in invalid_yamls:
        with pytest.raises(CustomSentencesValidationError):
            validate_custom_sentences_yaml(bad)

    # Sensitive intents (lock / alarm / cover opening) require allow_sensitive=True
    sensitive_cases = [
        'language: "pl"\nintents:\n  HassTurnOff:\n    data:\n      - sentences: ["otwórz zamek wejściowy"]\n        slots:\n          domain: "lock"\n',
        'language: "pl"\nintents:\n  HassTurnOn:\n    data:\n      - sentences: ["podnieś roletę w salonie"]\n        slots:\n          domain: "cover"\n',
        'language: "pl"\nintents:\n  HassSetPosition:\n    data:\n      - sentences: ["ustaw roletę na {position}"]\n        requires_context:\n          domain: "cover"\n',
        'language: "pl"\nintents:\n  HassTurnOn:\n    data:\n      - sentences: ["otwórz bramę garażową"]\n',
    ]
    for sens_yaml in sensitive_cases:
        with pytest.raises(CustomSentencesValidationError) as exc_s:
            validate_custom_sentences_yaml(sens_yaml, allow_sensitive=False)
        assert exc_s.value.code == "sensitive_confirmation_required"
        # Allowed when explicitly confirmed
        validate_custom_sentences_yaml(sens_yaml, allow_sensitive=True)

    # 2. Fixed path, untouched secrets.yaml & user files, backup before write, atomic write, conflict check
    ha_cfg = tmp_path / "homeassistant"
    ha_cfg.mkdir()
    secrets_file = ha_cfg / "secrets.yaml"
    secrets_file.write_text("api_key: SUPER_SECRET_DO_NOT_TOUCH\n", encoding="utf-8")
    user_cs_dir = ha_cfg / "custom_sentences" / "pl"
    user_cs_dir.mkdir(parents=True)
    user_cs_file = user_cs_dir / "moje_zdania.yaml"
    user_cs_file.write_text('language: "pl"\nintents: {}\n', encoding="utf-8")

    # Initial read: ha_panel.yaml does not exist
    r0 = read_custom_sentences_file(ha_cfg)
    assert r0["exists"] is False
    assert r0["content"] == ""
    assert r0["sha256"] is None
    assert r0["file_path"] == "custom_sentences/pl/ha_panel.yaml"

    # First write creates file atomically (using os.replace, no leftover .tmp files), no .bak yet
    replace_calls: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def _spy_replace(src: Any, dst: Any) -> None:
        replace_calls.append((Path(src), Path(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _spy_replace)
    w1 = write_custom_sentences_file(ha_cfg, content=valid_basic, expected_sha256="")
    assert w1["written"] is True
    assert w1["backup_created"] is False
    assert w1["exists"] is True
    assert len(replace_calls) == 1
    assert replace_calls[0][1] == user_cs_dir / "ha_panel.yaml"
    assert not list(user_cs_dir.glob("*.tmp.*"))
    assert not (user_cs_dir / "ha_panel.yaml.bak").exists()

    # Second write creates .bak containing v1 content and atomically replaces ha_panel.yaml
    valid_v2 = (
        'language: "pl"\n'
        "intents:\n"
        "  HassTurnOn:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "odpal {name}"\n'
        "        slots:\n"
        '          name: "żyrandol"\n'
        "  HassTurnOff:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "zgaś {name}"\n'
    )
    w2 = write_custom_sentences_file(ha_cfg, content=valid_v2, expected_sha256=w1["sha256"])
    assert w2["backup_created"] is True
    assert (user_cs_dir / "ha_panel.yaml.bak").read_text(encoding="utf-8") == valid_basic
    assert (user_cs_dir / "ha_panel.yaml").read_text(encoding="utf-8") == valid_v2

    # Conflict check on stale expected_sha256 refuses write without touching file
    with pytest.raises(CustomSentencesConflictError):
        write_custom_sentences_file(ha_cfg, content=valid_basic, expected_sha256=w1["sha256"])
    assert (user_cs_dir / "ha_panel.yaml").read_text(encoding="utf-8") == valid_v2

    # secrets.yaml and user's custom file completely untouched!
    assert secrets_file.read_text(encoding="utf-8") == "api_key: SUPER_SECRET_DO_NOT_TOUCH\n"
    assert user_cs_file.read_text(encoding="utf-8") == 'language: "pl"\nintents: {}\n'

    # Oversized existing file refused on read
    monkeypatch.setattr(os, "replace", real_replace)
    oversized_path = user_cs_dir / "ha_panel.yaml"
    oversized_path.write_bytes(b"a" * (MAX_CUSTOM_SENTENCES_BYTES + 10))
    with pytest.raises(CustomSentencesValidationError):
        read_custom_sentences_file(ha_cfg)
    oversized_path.write_text(valid_v2, encoding="utf-8")

    # 3. Symlink refusal on EVERY path component (custom_sentences, pl, ha_panel.yaml, ha_panel.yaml.bak)
    for bad_target in (
        ha_cfg / "custom_sentences",
        ha_cfg / "custom_sentences" / "pl",
        ha_cfg / "custom_sentences" / "pl" / "ha_panel.yaml",
        ha_cfg / "custom_sentences" / "pl" / "ha_panel.yaml.bak",
    ):
        monkeypatch.setattr(os.path, "islink", lambda p, bt=bad_target: Path(p) == bt)
        with pytest.raises(CustomSentencesSecurityError, match="symlink"):
            read_custom_sentences_file(ha_cfg)
        with pytest.raises(CustomSentencesSecurityError, match="symlink"):
            write_custom_sentences_file(ha_cfg, content=valid_basic)
    monkeypatch.undo()

    # Also test real OS symlink if the environment allows creating symlinks
    sym_root = tmp_path / "sym_ha_cfg"
    sym_root.mkdir()
    outside_target = tmp_path / "outside_secret.yaml"
    outside_target.write_text("secret: 1\n", encoding="utf-8")
    (sym_root / "custom_sentences" / "pl").mkdir(parents=True)
    try:
        os.symlink(outside_target, sym_root / "custom_sentences" / "pl" / "ha_panel.yaml")
    except (OSError, NotImplementedError):
        pass
    else:
        with pytest.raises(CustomSentencesSecurityError, match="symlink"):
            read_custom_sentences_file(sym_root)
        with pytest.raises(CustomSentencesSecurityError, match="symlink"):
            write_custom_sentences_file(sym_root, content=valid_basic)
        assert outside_target.read_text(encoding="utf-8") == "secret: 1\n"

    # 4. Tunnel agent RPC integration: read_custom_sentences, write_custom_sentences + conversation.reload, remove_file
    class _FakeBridge:
        def __init__(self) -> None:
            self.service_calls: list[tuple[str, str, dict[str, Any]]] = []

        async def call_service(
            self,
            _session: Any,
            domain: str,
            service: str,
            service_data: dict[str, Any] | None = None,
        ) -> list[dict[str, Any]]:
            self.service_calls.append((domain, service, dict(service_data or {})))
            return []

    bridge = _FakeBridge()
    agent = HAPanelAddonAgent(
        {"read_only_mode": False, "allow_custom_sentences": True},
        store=CredentialsStore(tmp_path / "creds_cs.json"),
        bridge=bridge,  # type: ignore[arg-type]
        ha_config_dir=ha_cfg,
    )

    read_rpc = asyncio.run(
        agent.handle_rpc(SimpleNamespace(), "read_custom_sentences", {}, None)  # type: ignore[arg-type]
    )
    assert read_rpc["exists"] is True
    assert read_rpc["writable"] is True
    assert read_rpc["allow_custom_sentences"] is True
    assert read_rpc["read_only_mode"] is False

    write_rpc = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "write_custom_sentences",
            {"content": valid_basic, "allow_sensitive": False, "expected_sha256": read_rpc["sha256"]},
            ["manage_automations"],
        )
    )
    assert write_rpc["written"] is True
    assert write_rpc["backup_created"] is True
    assert write_rpc["reloaded"] is True
    assert bridge.service_calls == [("conversation", "reload", {"language": "pl"})]

    # Undo removal via remove_file=True
    rm_rpc = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "write_custom_sentences",
            {"content": "", "remove_file": True, "expected_sha256": write_rpc["sha256"]},
            ["manage_automations"],
        )
    )
    assert rm_rpc["removed"] is True
    assert rm_rpc["exists"] is False
    assert rm_rpc["backup_created"] is True
    assert rm_rpc["reloaded"] is True
    assert not (user_cs_dir / "ha_panel.yaml").exists()
    assert user_cs_file.exists()
    assert len(bridge.service_calls) == 2








def test_supervisor_custom_repository_policy() -> None:
    pol = LocalPolicyEvaluator({"read_only_mode": False, "allow_service_calls": True, "allow_remote_updates": True})
    ok = {"method": "POST", "subpath": "store/repositories", "json_body": {"repository": "https://github.com/user/repo"}}
    pol.assert_allowed("supervisor_action", ok)
    for bad in ({"repository": "http://github.com/user/repo"}, {"repository": "file:///etc"}, {}, None):
        with pytest.raises(LocalPolicyError):
            pol.assert_allowed("supervisor_action", {**ok, "json_body": bad})
    no_upd = LocalPolicyEvaluator({"read_only_mode": False, "allow_service_calls": True, "allow_remote_updates": False})
    with pytest.raises(LocalPolicyError):
        no_upd.assert_allowed("supervisor_action", ok)
