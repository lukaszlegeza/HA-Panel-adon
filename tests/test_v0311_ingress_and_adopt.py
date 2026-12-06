"""Tests for Add-on v0.3.11: Ingress sidebar panel, short translations, Ollama adopt, and remote option-change lockouts."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_addon import ADDON_DIR, APP_ROOT, _ensure_aiohttp_stub
from ha_panel_addon.const import (
    ACCESS_OPTION_KEYS,
    ADDON_VERSION,
    ERR_PERMISSION_DENIED_LOCAL,
    INGRESS_CSRF_HEADER,
    INGRESS_CSRF_VALUE,
    INGRESS_PROXY_IP,
)
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator
from ha_panel_addon.ingress import (
    INGRESS_ACCESS_SCHEMA,
    IngressHandler,
    IngressPanelServer,
    build_public_access_state,
    validate_access_options_payload,
)
from ha_panel_addon.state_store import CredentialsStore, PairedCredentials

_ALL_PANEL_ACTIONS = [
    "control_entities",
    "manage_automations",
    "install_updates",
    "create_backup",
    "view_logs",
]

_SECRET_PAIRING = "PAIR-SUPER-SECRET-9999"
_SECRET_BACKUP_KEY = "BackupPassphrase!VerySecret123"
_SECRET_SERVER_URL = "https://panel.example.test"


def test_v0311_manifest_translations_docs_changelog() -> None:
    assert ADDON_VERSION == "0.3.15"

    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == "0.3.15"
    assert cfg["ingress"] is True
    assert cfg["ingress_port"] == 8099
    assert cfg["panel_title"] == "HA Panel Agent"
    assert isinstance(cfg["panel_icon"], str) and cfg["panel_icon"].startswith("mdi:")
    assert cfg["panel_admin"] is True

    # Schema in Ingress handler must match config.yaml schema 1:1 for every access_* option
    schema = cfg["schema"]
    assert set(INGRESS_ACCESS_SCHEMA.keys()) == set(ACCESS_OPTION_KEYS)
    for key, allowed in INGRESS_ACCESS_SCHEMA.items():
        expected_str = f"list({'|'.join(allowed)})"
        assert schema[key] == expected_str

    # Translations: full legend ONLY at access_level_global, remaining access_* are single short lines
    for lang_file in ("pl.yaml", "en.yaml"):
        tr = yaml.safe_load((ADDON_DIR / "translations" / lang_file).read_text(encoding="utf-8"))
        tr_cfg = tr["configuration"]

        global_desc = tr_cfg["access_level_global"]["description"]
        for token in ("off", "read", "read_action", "read_action_edit", "global"):
            assert token in global_desc

        for key in ACCESS_OPTION_KEYS - {"access_level_global"}:
            desc = tr_cfg[key]["description"]
            assert isinstance(desc, str) and desc.strip()
            assert "\n" not in desc
            assert len(desc) <= 130, f"{lang_file} {key} description too long ({len(desc)} chars)"
            assert "read_action_edit =" not in desc
            assert "Wartości:" not in desc
            assert "Values:" not in desc

    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 0.3.11" in changelog
    assert "Ingress" in changelog
    assert "ai_models_adopt" in changelog
    assert "manual_integration_exists" in changelog

    docs = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    assert "Ingress" in docs
    assert "172.30.32.2" in docs
    assert "ai_models_adopt" in docs
    assert "manual_integration_exists" in docs


def test_v0311_ingress_html_single_file_no_external_resources() -> None:
    html_path = APP_ROOT / "app" / "ingress.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")

    # Self-contained single HTML file with inline CSS & JS, zero external resources
    assert "<style>" in html
    assert "<script>" in html
    assert "http://" not in html
    assert "https://" not in html
    assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", html, re.IGNORECASE)

    # Relative API path (works under HA Ingress prefix), light/dark theme, mobile layout, CSRF header
    assert 'apiUrl("api/options")' in html
    assert 'fetch("/api/' not in html
    assert "prefers-color-scheme: dark" in html
    assert "@media (max-width:" in html
    assert INGRESS_CSRF_HEADER in html
    assert "Zapisz i zrestartuj" in html
    assert "Legenda poziomów" in html


def test_v0311_ingress_security_ip_csrf_validation_secrets_and_save(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    current_supervisor_options: dict[str, Any] = {
        "server_url": _SECRET_SERVER_URL,
        "pairing_code": _SECRET_PAIRING,
        "verify_ssl": True,
        "access_level_global": "read",
        "access_entities": "global",
        "access_custom_sentences": "global",
        "access_updates": "global",
        "access_backups": "global",
        "access_ai_models": "global",
        "access_logs": "global",
        "access_metrics": "global",
        "access_ha_users": "global",
        "backup_encryption_key": _SECRET_BACKUP_KEY,
        "log_level": "info",
    }
    calls: list[tuple[str, Any]] = []

    class _FakeBridge:
        def __init__(self, *, save_ok: bool = True, read_ok: bool = True) -> None:
            self.save_ok = save_ok
            self.read_ok = read_ok

        async def get_self_options(self, _session: Any) -> dict[str, Any] | None:
            calls.append(("get_self_options", None))
            return dict(current_supervisor_options) if self.read_ok else None

        async def update_self_options(self, _session: Any, options: dict[str, Any]) -> bool:
            calls.append(("update_self_options", dict(options)))
            return self.save_ok

        async def restart_self(self, _session: Any) -> bool:
            calls.append(("restart_self", None))
            return True

    options_ref = dict(current_supervisor_options)
    bridge = _FakeBridge()
    handler = IngressHandler(
        options_ref=options_ref,
        bridge=bridge,
        options_path=tmp_path / "missing_options.json",
        restart_delay_seconds=0.0,
    )

    # 1. Wrong source IPs MUST be rejected with 403 on every endpoint
    for bad_remote in (None, "", "127.0.0.1", "::1", "10.0.0.5", "172.30.32.1", "192.168.1.25"):
        assert handler.handle_index(remote=bad_remote).status == 403
        assert handler.handle_get_options(remote=bad_remote).status == 403
        res_post = asyncio.run(
            handler.handle_post_options(
                remote=bad_remote,
                headers={INGRESS_CSRF_HEADER: INGRESS_CSRF_VALUE},
                raw_body=b'{"access_level_global":"read_action"}',
                ha_session=None,
            )
        )
        assert res_post.status == 403
    assert calls == []

    # 2. Allowed Ingress proxy IP (both IPv4 and IPv4-mapped IPv6) works for GET and leaks ZERO secrets
    for ok_remote in (INGRESS_PROXY_IP, f"::ffff:{INGRESS_PROXY_IP}"):
        idx = handler.handle_index(remote=ok_remote)
        assert idx.status == 200
        assert idx.content_type == "text/html"
        assert "<!DOCTYPE html>" in idx.body

        get_res = handler.handle_get_options(remote=ok_remote)
        assert get_res.status == 200
        for secret in (_SECRET_PAIRING, _SECRET_BACKUP_KEY, _SECRET_SERVER_URL, "pairing_code", "backup_encryption_key"):
            assert secret not in get_res.body
            assert secret not in idx.body

    # 3. Missing or wrong CSRF header MUST be rejected with 403
    for bad_headers in (None, {}, {"X-Other": "1"}, {INGRESS_CSRF_HEADER: "0"}, {INGRESS_CSRF_HEADER: ""}):
        res_csrf = asyncio.run(
            handler.handle_post_options(
                remote=INGRESS_PROXY_IP,
                headers=bad_headers,
                raw_body=b'{"access_level_global":"read_action"}',
                ha_session=None,
            )
        )
        assert res_csrf.status == 403
        assert json.loads(res_csrf.body)["error"] == "csrf_header_required"
    assert calls == []

    # 4. Attempt to write ANY option outside access_* MUST be rejected with 400 (no Supervisor call)
    for forbidden_payload in (
        {"server_url": "https://evil.example"},
        {"pairing_code": "NEWCODE"},
        {"backup_encryption_key": "hacked1234"},
        {"verify_ssl": False},
        {"log_level": "debug"},
        {"read_only_mode": False},
        {"access_level_global": "read_action", "pairing_code": "X"},
        {"unknown_option": "value"},
    ):
        res_forb = asyncio.run(
            handler.handle_post_options(
                remote=INGRESS_PROXY_IP,
                headers={INGRESS_CSRF_HEADER: INGRESS_CSRF_VALUE},
                raw_body=json.dumps(forbidden_payload).encode("utf-8"),
                ha_session=None,
            )
        )
        assert res_forb.status == 400
    assert calls == []

    # 5. Schema validation rejects invalid access_* values (no Supervisor call)
    for invalid_payload in (
        {},
        {"access_level_global": "off"},
        {"access_level_global": "global"},
        {"access_logs": "read_action"},
        {"access_metrics": "read_action_edit"},
        {"access_updates": "read_action_edit"},
        {"access_backups": "off"},
        {"access_entities": "off"},
        {"access_ai_models": "read_action"},
        {"access_ha_users": 123},
    ):
        res_inv = asyncio.run(
            handler.handle_post_options(
                remote=INGRESS_PROXY_IP,
                headers={INGRESS_CSRF_HEADER: INGRESS_CSRF_VALUE},
                raw_body=json.dumps(invalid_payload).encode("utf-8"),
                ha_session=None,
            )
        )
        assert res_inv.status == 400
    assert calls == []

    # 6. Valid save reads current options, updates ONLY access_*, preserves secrets, saves, restarts, and never logs options
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        res_ok = asyncio.run(
            handler.handle_post_options(
                remote=INGRESS_PROXY_IP,
                headers={INGRESS_CSRF_HEADER.lower(): INGRESS_CSRF_VALUE},
                raw_body=json.dumps(
                    {
                        "access_level_global": "read_action",
                        "access_ai_models": "read_action_edit",
                        "access_logs": "off",
                    }
                ).encode("utf-8"),
                ha_session=None,
            )
        )
    assert res_ok.status == 200
    body_ok = json.loads(res_ok.body)
    assert body_ok["ok"] is True
    assert body_ok["restarting"] is True
    assert body_ok["global"] == "read_action"

    # Zero secrets in response AND zero secrets/options in logs
    for secret in (_SECRET_PAIRING, _SECRET_BACKUP_KEY, _SECRET_SERVER_URL):
        assert secret not in res_ok.body
        assert secret not in caplog.text
    assert "read_action_edit" not in caplog.text

    # Exact Supervisor call order: read -> POST /addons/self/options -> POST /addons/self/restart
    assert [c[0] for c in calls] == ["get_self_options", "update_self_options", "restart_self"]
    saved_opts = calls[1][1]
    assert saved_opts["access_level_global"] == "read_action"
    assert saved_opts["access_ai_models"] == "read_action_edit"
    assert saved_opts["access_logs"] == "off"
    assert saved_opts["access_entities"] == "global"
    # Non-access options preserved verbatim!
    assert saved_opts["server_url"] == _SECRET_SERVER_URL
    assert saved_opts["pairing_code"] == _SECRET_PAIRING
    assert saved_opts["backup_encryption_key"] == _SECRET_BACKUP_KEY
    assert saved_opts["verify_ssl"] is True
    assert saved_opts["log_level"] == "info"

    # 7. If Supervisor POST /addons/self/options fails -> 502 and NO restart
    calls.clear()
    handler_fail_save = IngressHandler(
        options_ref=dict(current_supervisor_options),
        bridge=_FakeBridge(save_ok=False),
        options_path=tmp_path / "missing_options.json",
        restart_delay_seconds=0.0,
    )
    res_fail = asyncio.run(
        handler_fail_save.handle_post_options(
            remote=INGRESS_PROXY_IP,
            headers={INGRESS_CSRF_HEADER: INGRESS_CSRF_VALUE},
            raw_body=b'{"access_logs":"off"}',
            ha_session=None,
        )
    )
    assert res_fail.status == 502
    assert [c[0] for c in calls] == ["get_self_options", "update_self_options"]

    # 8. If neither Supervisor nor disk options are readable -> 502, never overwrite with empty options
    calls.clear()
    handler_fail_read = IngressHandler(
        options_ref=dict(current_supervisor_options),
        bridge=_FakeBridge(read_ok=False),
        options_path=tmp_path / "still_missing.json",
        restart_delay_seconds=0.0,
    )
    res_no_read = asyncio.run(
        handler_fail_read.handle_post_options(
            remote=INGRESS_PROXY_IP,
            headers={INGRESS_CSRF_HEADER: INGRESS_CSRF_VALUE},
            raw_body=b'{"access_logs":"off"}',
            ha_session=None,
        )
    )
    assert res_no_read.status == 502
    assert [c[0] for c in calls] == ["get_self_options"]


def test_v0311_ingress_server_failure_does_not_stop_tunnel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    import ha_panel_addon.main as addon_main

    opts_file = tmp_path / "options.json"
    opts_file.write_text(
        json.dumps({"access_level_global": "read", "pairing_code": _SECRET_PAIRING}),
        encoding="utf-8",
    )
    creds_file = tmp_path / "credentials.json"

    # 1. Direct IngressPanelServer.start() handles runtime errors gracefully and returns False
    handler = IngressHandler(
        options_ref={"access_level_global": "read"},
        bridge=SimpleNamespace(),
        options_path=opts_file,
    )
    server = IngressPanelServer(handler, host="127.0.0.1", port=8099)
    # In stubbed aiohttp without aiohttp.web, start() fails cleanly without raising
    assert asyncio.run(server.start()) is False

    # 2. Even if IngressPanelServer.start() raises an unexpected OSError, main._amain() still runs the tunnel
    tunnel_ran = False
    ingress_stopped = False

    async def _boom_start(self: Any) -> bool:
        raise OSError("Address already in use")

    async def _fake_stop(self: Any) -> None:
        nonlocal ingress_stopped
        ingress_stopped = True

    async def _fake_run_forever(self: Any) -> None:
        nonlocal tunnel_ran
        tunnel_ran = True

    monkeypatch.setenv("HA_PANEL_OPTIONS_PATH", str(opts_file))
    monkeypatch.setenv("HA_PANEL_CREDENTIALS_PATH", str(creds_file))
    monkeypatch.setattr(addon_main.IngressPanelServer, "start", _boom_start)
    monkeypatch.setattr(addon_main.IngressPanelServer, "stop", _fake_stop)
    monkeypatch.setattr(addon_main.HAPanelAddonAgent, "run_forever", _fake_run_forever)

    asyncio.run(addon_main._amain())
    assert tunnel_ran is True
    assert ingress_stopped is True


def test_v0311_ollama_adopt_status_and_manual_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ai_models import AIModelsManager, normalize_ollama_url
    from ha_panel_addon.ha_bridge import HABridgeError
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    # 1. URL normalization rules (scheme/host case, trailing slash, default ports)
    assert normalize_ollama_url("HTTPS://Panel.Example.COM/ollama/") == "https://panel.example.com/ollama"
    assert normalize_ollama_url("https://panel.example.com:443/ollama") == "https://panel.example.com/ollama"
    assert normalize_ollama_url("HTTP://PANEL.LOCAL:80/ollama/") == "http://panel.local/ollama"
    assert normalize_ollama_url("https://panel.example.com:8443/ollama/") == "https://panel.example.com:8443/ollama"
    assert normalize_ollama_url("http://panel.example.com/ollama") != normalize_ollama_url(
        "https://panel.example.com/ollama"
    )
    assert normalize_ollama_url("Moja ręczna Ollama") is None
    assert normalize_ollama_url("https://panel.example.com/OLLAMA") != "https://panel.example.com/ollama"

    # 2. Fake HA bridge tracking EVERY HTTP method/path to prove adopt & conflict do ZERO writes in HA
    class _FakeOllamaBridge:
        def __init__(self, entries: list[dict[str, Any]]) -> None:
            self.entries = entries
            self.calls: list[tuple[str, str]] = []

        async def _rest_json(self, _session: Any, method: str, path: str, *, json_body: Any = None, timeout: Any = None) -> Any:
            self.calls.append((method, path))
            if method == "GET" and path == "config/config_entries/entry":
                return list(self.entries)
            raise AssertionError(f"Unexpected write/API call to HA: {method} {path}")

    entries = [
        {"entry_id": "other_dom", "domain": "mqtt", "title": "https://panel.example.test/ollama", "state": "loaded"},
        {"entry_id": "wrong_url", "domain": "ollama", "title": "http://localhost:11434", "state": "loaded"},
        {
            "entry_id": "manual_kam",
            "domain": "ollama",
            "title": "HTTPS://PANEL.EXAMPLE.TEST/ollama/",
            "state": "loaded",
        },
    ]
    bridge = _FakeOllamaBridge(entries)
    state_path = tmp_path / "ai_models.json"
    manager = AIModelsManager(bridge, state_path)

    # 3. ai_models_status detects manual_candidate when nothing is remembered
    st_before = asyncio.run(manager.status(None, server_url="https://panel.example.test/"))
    assert st_before == {
        "llm": {
            "attached": False,
            "adopted": False,
            "manual_candidate": {
                "entry_id": "manual_kam",
                "title": "HTTPS://PANEL.EXAMPLE.TEST/ollama/",
            },
        }
    }

    # 4. ai_models_apply refuses with manual_integration_exists and makes ZERO writes in HA
    bridge.calls.clear()
    with pytest.raises(HABridgeError) as err_conflict:
        asyncio.run(
            manager.apply_llm(
                None,
                server_url="https://panel.example.test",
                model="Qwen/Qwen3",
                api_key="hpo_1234abcd.SecretSecretSecretValue1234",
            )
        )
    assert err_conflict.value.code == "manual_integration_exists"
    assert all(method == "GET" for method, _ in bridge.calls)
    assert not state_path.exists()

    # 5. ai_models_adopt errors: not_found (missing + non-ollama), url_mismatch
    bridge.calls.clear()
    with pytest.raises(HABridgeError) as err_nf1:
        asyncio.run(manager.adopt_llm(None, entry_id="does_not_exist", server_url="https://panel.example.test"))
    assert err_nf1.value.code == "not_found"

    with pytest.raises(HABridgeError) as err_nf2:
        asyncio.run(manager.adopt_llm(None, entry_id="other_dom", server_url="https://panel.example.test"))
    assert err_nf2.value.code == "not_found"

    with pytest.raises(HABridgeError) as err_url:
        asyncio.run(manager.adopt_llm(None, entry_id="wrong_url", server_url="https://panel.example.test"))
    assert err_url.value.code == "url_mismatch"
    assert all(method == "GET" for method, _ in bridge.calls)

    # 6. ai_models_adopt succeeds with ZERO writes in HA, remembers entry_id locally, updates status
    bridge.calls.clear()
    adopted_res = asyncio.run(
        manager.adopt_llm(None, entry_id="manual_kam", server_url="https://panel.example.test/")
    )
    assert adopted_res == {
        "llm": {
            "attached": True,
            "adopted": True,
            "manual_candidate": None,
            "entry_state": "loaded",
            "model": None,
            "url": "https://panel.example.test/ollama",
        }
    }
    # Strictly read-only towards HA!
    assert bridge.calls == [("GET", "config/config_entries/entry")]

    # Status now reports attached=True, adopted=True, manual_candidate=None
    st_after = asyncio.run(manager.status(None, server_url="https://panel.example.test"))
    assert st_after == adopted_res

    # Second adopt fails with already_managed (still zero writes in HA)
    bridge.calls.clear()
    with pytest.raises(HABridgeError) as err_dup:
        asyncio.run(manager.adopt_llm(None, entry_id="manual_kam", server_url="https://panel.example.test"))
    assert err_dup.value.code == "already_managed"
    assert all(method == "GET" for method, _ in bridge.calls)

    # 7. RPC wiring & policy check via HAPanelAddonAgent (separate state directory)
    rpc_dir = tmp_path / "rpc_state"
    rpc_dir.mkdir()
    store = CredentialsStore(rpc_dir / "creds.json")
    store.save(
        PairedCredentials(
            server_url="https://panel.example.test",
            ws_path="/ws/agent",
            instance_id="inst-1",
            instance_name="Demo",
            key_prefix="hpa_test",
            instance_secret="hpa_test.secret",
        )
    )
    agent_ro = HAPanelAddonAgent(
        {"access_ai_models": "read"},
        store=store,
        bridge=_FakeOllamaBridge(entries),  # type: ignore[arg-type]
    )
    # ai_models_status allowed at read, returns manual_candidate + access_level + writable
    rpc_status = asyncio.run(agent_ro.handle_rpc(None, "ai_models_status", {}, []))  # type: ignore[arg-type]
    assert rpc_status["llm"]["manual_candidate"]["entry_id"] == "manual_kam"
    assert rpc_status["access_level"] == "read"
    assert rpc_status["writable"] is False

    # ai_models_adopt denied at read (requires read_action_edit)
    with pytest.raises(LocalPolicyError) as err_pol:
        asyncio.run(agent_ro.handle_rpc(None, "ai_models_adopt", {"entry_id": "manual_kam"}, _ALL_PANEL_ACTIONS))  # type: ignore[arg-type]
    assert err_pol.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert err_pol.value.details == {
        "feature": "ai_models",
        "option": "access_ai_models",
        "effective": "read",
        "required": "read_action_edit",
    }

    # ai_models_adopt allowed at read_action_edit + control_entities, returns same shape as ai_models_status
    agent_rw = HAPanelAddonAgent(
        {"access_ai_models": "read_action_edit"},
        store=store,
        bridge=_FakeOllamaBridge(entries),  # type: ignore[arg-type]
    )
    # Rejects missing/extra params
    with pytest.raises(LocalPolicyError):
        asyncio.run(agent_rw.handle_rpc(None, "ai_models_adopt", {}, _ALL_PANEL_ACTIONS))  # type: ignore[arg-type]
    with pytest.raises(LocalPolicyError):
        asyncio.run(
            agent_rw.handle_rpc(
                None, "ai_models_adopt", {"entry_id": "manual_kam", "url": "https://evil"}, _ALL_PANEL_ACTIONS
            )  # type: ignore[arg-type]
        )

    rpc_adopt = asyncio.run(
        agent_rw.handle_rpc(None, "ai_models_adopt", {"entry_id": "manual_kam"}, ["control_entities"])  # type: ignore[arg-type]
    )
    assert rpc_adopt["llm"]["attached"] is True
    assert rpc_adopt["llm"]["adopted"] is True
    assert rpc_adopt["llm"]["manual_candidate"] is None
    assert rpc_adopt["access_level"] == "read_action_edit"
    assert rpc_adopt["writable"] is True


def test_v0311_remote_panel_cannot_modify_addon_options(monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge

    # Even with MAXIMUM permissions on the add-on and panel, NO RPC path can modify add-on options
    max_policy = LocalPolicyEvaluator({"access_level_global": "read_action_edit"})

    # 1. call_service: hassio.*, supervisor.*, and path-traversal attempts are ALL blocked
    forbidden_service_calls = [
        {"domain": "hassio", "service": "addon_stdin", "service_data": {"addon": "ha_panel_agent", "input": {}}},
        {"domain": "hassio", "service": "app_stdin", "service_data": {"app": "ha_panel_agent", "input": {}}},
        {"domain": "hassio", "service": "addon_restart", "service_data": {"addon": "ha_panel_agent"}},
        {"domain": "hassio", "service": "restore_partial", "service_data": {"slug": "abc"}},
        {"domain": "hassio", "service": "restore_full", "service_data": {"slug": "abc"}},
        {"domain": "HASSIO", "service": "addon_stdin"},
        {"domain": "supervisor", "service": "options"},
        {"domain": "..", "service": "hassio/addons/self/options"},
        {"domain": "light/../../hassio/addons/self", "service": "options"},
        {"domain": "light", "service": "turn_on/../../../hassio/addons/self/options"},
        {"domain": "", "service": "options"},
    ]
    for params in forbidden_service_calls:
        with pytest.raises(LocalPolicyError):
            max_policy.assert_allowed("call_service", params, _ALL_PANEL_ACTIONS)

    # Defense-in-depth in HomeAssistantBridge.call_service as well
    bridge = HomeAssistantBridge(token="sup-token")
    with pytest.raises(HABridgeError):
        asyncio.run(bridge.call_service(None, "hassio", "addon_stdin", {}))  # type: ignore[arg-type]
    with pytest.raises(HABridgeError):
        asyncio.run(bridge.call_service(None, "..", "hassio/addons/self/options", {}))  # type: ignore[arg-type]

    # 2. ha_rest: Supervisor / hassio / ingress / services / config_flow(hassio) are ALL blocked
    forbidden_ha_rest = [
        {"method": "POST", "path": "hassio/addons/self/options", "json_body": {"options": {}}},
        {"method": "POST", "path": "/hassio/addons/ha_panel_agent/options", "json_body": {"options": {}}},
        {"method": "POST", "path": "hassio_ingress/token123/api/options", "json_body": {"access_logs": "read"}},
        {"method": "POST", "path": "api/hassio_ingress/token123/api/options", "json_body": {"access_logs": "read"}},
        {"method": "POST", "path": "supervisor/addons/self/options", "json_body": {"options": {}}},
        {"method": "POST", "path": "services/hassio/addon_stdin", "json_body": {}},
        {"method": "POST", "path": "config/config_entries/flow", "json_body": {"handler": "hassio"}},
        {"method": "POST", "path": "config/automation/config/../../hassio/addons/self/options", "json_body": {}},
    ]
    for params in forbidden_ha_rest:
        with pytest.raises(LocalPolicyError):
            max_policy.assert_allowed("ha_rest", params, _ALL_PANEL_ACTIONS)

    # 3. ws_command: supervisor/api, hassio.*, ingress, call_service are ALL blocked
    forbidden_ws = [
        {"command_type": "supervisor/api", "params": {"endpoint": "/addons/self/options", "method": "post"}},
        {"command_type": "supervisor/event", "params": {}},
        {"command_type": "hassio/api", "params": {"endpoint": "/addons/self/options"}},
        {"command_type": "hassio/ingress/session", "params": {}},
        {"command_type": "hassio/addons/self/options", "params": {}},
        {"command_type": "call_service", "params": {"domain": "hassio", "service": "addon_stdin"}},
    ]
    for params in forbidden_ws:
        with pytest.raises(LocalPolicyError):
            max_policy.assert_allowed("ws_command", params, _ALL_PANEL_ACTIONS)

    # 4. supervisor_action: addons/*/options and ingress are ALL blocked
    forbidden_supervisor = [
        {"method": "POST", "subpath": "addons/self/options", "json_body": {"options": {}}},
        {"method": "POST", "subpath": "addons/ha_panel_agent/options", "json_body": {"options": {}}},
        {"method": "POST", "subpath": "addons/self/options/validate", "json_body": {}},
        {"method": "POST", "subpath": "ingress/session", "json_body": {}},
        {"method": "POST", "subpath": "ingress/validate_session", "json_body": {}},
        {"method": "POST", "subpath": "supervisor/options", "json_body": {}},
    ]
    for params in forbidden_supervisor:
        with pytest.raises(LocalPolicyError):
            max_policy.assert_allowed("supervisor_action", params, _ALL_PANEL_ACTIONS)

    # 5. Invented / unassigned option-changing RPC actions are blocked by default-closed policy
    for invented in ("update_self_options", "set_addon_options", "save_access_policy", "ingress_post_options"):
        with pytest.raises(LocalPolicyError) as exc_inv:
            max_policy.assert_allowed(invented, {"access_level_global": "read_action_edit"}, _ALL_PANEL_ACTIONS)
        assert exc_inv.value.code == ERR_PERMISSION_DENIED_LOCAL


def test_v0311_bridge_self_options_and_restart_never_log_secrets(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HomeAssistantBridge

    seen: list[tuple[str, str, Any]] = []

    class _Resp:
        def __init__(self, status: int, data: Any = None) -> None:
            self.status = status
            self._data = data

        async def __aenter__(self) -> "_Resp":
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        async def json(self) -> Any:
            return self._data

        async def text(self) -> str:
            return json.dumps(self._data or {})

    class _Session:
        def __init__(self, status: int = 200) -> None:
            self._status = status

        def get(self, url: str, **kwargs: Any) -> _Resp:
            seen.append(("GET", url, None))
            return _Resp(
                self._status,
                {"result": "ok", "data": {"options": {"pairing_code": _SECRET_PAIRING, "access_logs": "read"}}},
            )

        def post(self, url: str, **kwargs: Any) -> _Resp:
            seen.append(("POST", url, kwargs.get("json")))
            return _Resp(self._status, {"result": "error", "message": f"bad {_SECRET_PAIRING}"})

    bridge = HomeAssistantBridge(token="sup-token", supervisor_url="http://supervisor")

    opts = asyncio.run(bridge.get_self_options(_Session(200)))  # type: ignore[arg-type]
    assert opts == {"pairing_code": _SECRET_PAIRING, "access_logs": "read"}

    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        assert asyncio.run(bridge.update_self_options(_Session(400), {"pairing_code": _SECRET_PAIRING})) is False  # type: ignore[arg-type]
        assert asyncio.run(bridge.restart_self(_Session(200))) is True  # type: ignore[arg-type]

    assert _SECRET_PAIRING not in caplog.text
    assert [c[:2] for c in seen] == [
        ("GET", "http://supervisor/addons/self/info"),
        ("POST", "http://supervisor/addons/self/options"),
        ("POST", "http://supervisor/addons/self/restart"),
    ]
