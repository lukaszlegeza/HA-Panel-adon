"""Tests for Add-on v0.3.16 (audit K2, W7, S3): security_devices, forbidden services, password change toggle,
pinned integration refs + repo allowlist, WS policy fixes, and Ingress sidebar updates."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_addon import ADDON_DIR, APP_ROOT, _ensure_aiohttp_stub
from ha_panel_addon.const import (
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
    build_public_access_state,
    validate_access_options_payload,
)
from ha_panel_addon.integrations_installer import (
    IntegrationInstallError,
    validate_install_params,
    zip_url,
)
from ha_panel_addon.state_store import CredentialsStore


def test_v0316_manifest_translations_docs_changelog() -> None:
    assert ADDON_VERSION == "0.3.22"

    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == "0.3.22"
    assert cfg["options"]["access_security_devices"] == "off"
    assert cfg["schema"]["access_security_devices"] == "list(off|read_action)"
    assert cfg["options"]["allow_ha_password_change"] is False
    assert cfg["schema"]["allow_ha_password_change"] == "bool"
    assert cfg["options"]["integrations_allowed_repos"] == []
    assert cfg["schema"]["integrations_allowed_repos"] == ["str"]

    for lang_file in ("pl.yaml", "en.yaml"):
        tr = yaml.safe_load((ADDON_DIR / "translations" / lang_file).read_text(encoding="utf-8"))
        tr_cfg = tr["configuration"]
        for key in ("access_security_devices", "allow_ha_password_change", "integrations_allowed_repos"):
            assert key in tr_cfg
            assert tr_cfg[key]["name"].strip()
            desc = tr_cfg[key]["description"]
            assert isinstance(desc, str) and desc.strip() and "\n" not in desc
            assert len(desc) <= 130

    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 0.3.16" in changelog
    assert "access_security_devices" in changelog
    assert "allow_ha_password_change" in changelog
    assert "integrations_allowed_repos" in changelog

    docs = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    for token in (
        "access_security_devices",
        "control_security_devices",
        "allow_ha_password_change",
        "integrations_allowed_repos",
        "install_integrations",
        "manage_integrations",
        "shell_command",
        "homeassistant.stop",
    ):
        assert token in docs


def test_k2_security_devices_policy_and_never_inherits_global() -> None:
    # Even with global/entities at max, security_devices stays off by default (and ignores "global")
    for opts in (
        {"access_entities": "read_action_edit", "access_security_devices": "off"},
        {"access_level_global": "read_action_edit"},
        {"access_level_global": "read_action_edit", "access_security_devices": "global"},
    ):
        pol = LocalPolicyEvaluator(opts)
        assert pol.effective_level("security_devices") == "off"
        for domain, service in (
            ("lock", "unlock"),
            ("alarm_control_panel", "alarm_disarm"),
            ("valve", "open_valve"),
        ):
            with pytest.raises(LocalPolicyError) as exc:
                pol.assert_allowed(
                    "call_service",
                    {"domain": domain, "service": service, "service_data": {"entity_id": f"{domain}.main"}},
                    ["control_entities", "control_security_devices"],
                )
            assert exc.value.code == ERR_PERMISSION_DENIED_LOCAL
            assert exc.value.details == {
                "feature": "security_devices",
                "option": "access_security_devices",
                "effective": "off",
                "required": "read_action",
            }

    # With access_security_devices=read_action, still requires panel action control_security_devices
    pol_on = LocalPolicyEvaluator({"access_security_devices": "read_action"})
    assert pol_on.effective_level("security_devices") == "read_action"
    with pytest.raises(LocalPolicyError) as exc_panel:
        pol_on.assert_allowed(
            "call_service",
            {"domain": "lock", "service": "unlock", "service_data": {"entity_id": "lock.front"}},
            ["control_entities"],
        )
    assert exc_panel.value.code == "permission_denied"

    pol_on.assert_allowed(
        "call_service",
        {"domain": "lock", "service": "unlock", "service_data": {"entity_id": "lock.front"}},
        ["control_security_devices"],
    )
    pol_on.assert_allowed(
        "call_service",
        {"domain": "alarm_control_panel", "service": "alarm_disarm", "service_data": {"entity_id": "alarm_control_panel.home"}},
        ["control_security_devices"],
    )
    pol_on.assert_allowed(
        "call_service",
        {"domain": "valve", "service": "open_valve", "service_data": {"entity_id": "valve.main"}},
        ["control_security_devices"],
    )


def test_k2_cover_device_class_resolution_and_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    states_by_eid: dict[str, Any] = {
        "cover.roleta_salon": {"entity_id": "cover.roleta_salon", "state": "open", "attributes": {"device_class": "shutter"}},
        "cover.zaluzja": {"entity_id": "cover.zaluzja", "state": "closed", "attributes": {"device_class": "blind"}},
        "cover.garaz": {"entity_id": "cover.garaz", "state": "closed", "attributes": {"device_class": "garage"}},
        "cover.brama": {"entity_id": "cover.brama", "state": "closed", "attributes": {"device_class": "gate"}},
        "cover.drzwi": {"entity_id": "cover.drzwi", "state": "closed", "attributes": {"device_class": "door"}},
        "cover.bez_klasy": {"entity_id": "cover.bez_klasy", "state": "closed", "attributes": {}},
    }

    class _FakeBridge:
        def __init__(self) -> None:
            self.called: list[tuple[str, str, dict[str, Any]]] = []

        async def get_state(self, _session: Any, entity_id: str) -> dict[str, Any]:
            if entity_id == "cover.error":
                raise RuntimeError("HA core unavailable")
            return dict(states_by_eid.get(entity_id) or {})

        async def call_service(
            self, _session: Any, domain: str, service: str, service_data: dict[str, Any]
        ) -> list[dict[str, Any]]:
            self.called.append((domain, service, service_data))
            return []

    bridge = _FakeBridge()
    agent_entities_only = HAPanelAddonAgent(
        {"access_entities": "read_action_edit", "access_security_devices": "off"},
        store=CredentialsStore(tmp_path / "c1.json"),
        bridge=bridge,  # type: ignore[arg-type]
    )

    # Non-sensitive cover (shutter, blind) succeeds with access_entities + control_entities
    asyncio.run(
        agent_entities_only.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "call_service",
            {"domain": "cover", "service": "open_cover", "service_data": {"entity_id": "cover.roleta_salon"}},
            ["control_entities"],
        )
    )
    asyncio.run(
        agent_entities_only.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "call_service",
            {"domain": "cover", "service": "open_cover", "service_data": {"entity_id": ["cover.roleta_salon", "cover.zaluzja"]}},
            ["control_entities"],
        )
    )
    assert len(bridge.called) == 2

    # Sensitive covers (garage, gate, door) and ALL uncertain targets fail closed when access_security_devices=off
    sensitive_or_uncertain_payloads = [
        {"entity_id": "cover.garaz"},
        {"entity_id": "cover.brama"},
        {"entity_id": "cover.drzwi"},
        {"entity_id": "cover.bez_klasy"},
        {"entity_id": "cover.missing"},
        {"entity_id": "cover.error"},
        {"entity_id": ["cover.roleta_salon", "cover.brama"]},
        {"entity_id": "all"},
        {"area_id": "garaz"},
        {"entity_id": "cover.roleta_salon", "area_id": "garaz"},
        {},
    ]
    for sd in sensitive_or_uncertain_payloads:
        with pytest.raises(LocalPolicyError) as exc:
            asyncio.run(
                agent_entities_only.handle_rpc(
                    SimpleNamespace(),  # type: ignore[arg-type]
                    "call_service",
                    {"domain": "cover", "service": "open_cover", "service_data": sd},
                    ["control_entities", "control_security_devices"],
                )
            )
        assert exc.value.code == ERR_PERMISSION_DENIED_LOCAL
        assert exc.value.details and exc.value.details["option"] == "access_security_devices"

    # Generic homeassistant.turn_on targeting lock/valve/sensitive cover also requires security_devices
    for sd in (
        {"entity_id": "lock.front"},
        {"entity_id": "valve.main"},
        {"entity_id": "cover.garaz"},
        {"entity_id": "cover.bez_klasy"},
        {"entity_id": "all"},
    ):
        with pytest.raises(LocalPolicyError) as exc:
            asyncio.run(
                agent_entities_only.handle_rpc(
                    SimpleNamespace(),  # type: ignore[arg-type]
                    "call_service",
                    {"domain": "homeassistant", "service": "turn_on", "service_data": sd},
                    ["control_entities", "control_security_devices"],
                )
            )
        assert exc.value.details and exc.value.details["option"] == "access_security_devices"

    # Generic homeassistant.turn_on targeting light or non-sensitive cover works normally
    asyncio.run(
        agent_entities_only.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "call_service",
            {"domain": "homeassistant", "service": "turn_on", "service_data": {"entity_id": "light.salon"}},
            ["control_entities"],
        )
    )
    asyncio.run(
        agent_entities_only.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "call_service",
            {"domain": "homeassistant", "service": "turn_on", "service_data": {"entity_id": "cover.roleta_salon"}},
            ["control_entities"],
        )
    )

    # With access_security_devices=read_action + control_security_devices, garage cover succeeds
    agent_sec_on = HAPanelAddonAgent(
        {"access_entities": "read", "access_security_devices": "read_action"},
        store=CredentialsStore(tmp_path / "c2.json"),
        bridge=bridge,  # type: ignore[arg-type]
    )
    asyncio.run(
        agent_sec_on.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "call_service",
            {"domain": "cover", "service": "open_cover", "service_data": {"entity_id": "cover.garaz"}},
            ["control_security_devices"],
        )
    )
    assert bridge.called[-1] == ("cover", "open_cover", {"entity_id": "cover.garaz"})


def test_k2_permanent_service_blocks_and_restart_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError, HomeAssistantBridge

    max_pol = LocalPolicyEvaluator(
        {
            "access_level_global": "read_action_edit",
            "access_security_devices": "read_action",
            "access_emergency": "read_action",
        }
    )
    all_actions = ["control_entities", "control_security_devices", "emergency", "install_updates"]

    for domain, service in (
        ("shell_command", "x"),
        ("python_script", "run"),
        ("pyscript", "exec"),
        ("homeassistant", "stop"),
        ("hassio", "addon_restart"),
        ("supervisor", "options"),
    ):
        with pytest.raises(LocalPolicyError):
            max_pol.assert_allowed("call_service", {"domain": domain, "service": service}, all_actions)

        bridge = HomeAssistantBridge(token="sup-token")
        with pytest.raises(HABridgeError):
            asyncio.run(bridge.call_service(None, domain, service, {}))  # type: ignore[arg-type]

    # homeassistant.restart is NOT blocked in 0.3.16 per task instructions (pending panel verification)
    max_pol.assert_allowed("call_service", {"domain": "homeassistant", "service": "restart"}, ["control_entities"])


def test_k2_admin_change_password_requires_explicit_bool_option() -> None:
    cmd = {
        "command_type": "config/auth_provider/homeassistant/admin_change_password",
        "params": {"user_id": "u1", "password": "newpassword123"},
    }

    # Blocked by default even with access_ha_users=read_action_edit
    pol_default = LocalPolicyEvaluator({"access_ha_users": "read_action_edit"})
    with pytest.raises(LocalPolicyError) as exc:
        pol_default.assert_allowed("ws_command", cmd, ["control_entities"])
    assert exc.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert exc.value.details == {
        "feature": "ha_users",
        "option": "allow_ha_password_change",
        "effective": False,
        "required": True,
    }

    # Non-boolean truthy value must NOT enable password changes
    pol_str = LocalPolicyEvaluator({"access_ha_users": "read_action_edit", "allow_ha_password_change": "true"})
    with pytest.raises(LocalPolicyError):
        pol_str.assert_allowed("ws_command", cmd, ["control_entities"])

    # Enabled bool WITHOUT read_action_edit is still blocked by access_ha_users
    pol_ro = LocalPolicyEvaluator({"access_ha_users": "read", "allow_ha_password_change": True})
    with pytest.raises(LocalPolicyError) as exc_ro:
        pol_ro.assert_allowed("ws_command", cmd, ["control_entities"])
    assert exc_ro.value.details and exc_ro.value.details["option"] == "access_ha_users"

    # Both enabled + panel control_entities -> allowed
    pol_ok = LocalPolicyEvaluator({"access_ha_users": "read_action_edit", "allow_ha_password_change": True})
    pol_ok.assert_allowed("ws_command", cmd, ["control_entities"])


def test_s3_backup_config_update_and_config_entries_disable() -> None:
    # backup/config/update belongs to backups (read_action) + create_backup
    pol_ent_only = LocalPolicyEvaluator({"access_entities": "read_action_edit", "access_backups": "read"})
    with pytest.raises(LocalPolicyError) as exc_bak:
        pol_ent_only.assert_allowed(
            "ws_command", {"command_type": "backup/config/update", "params": {}}, ["control_entities", "create_backup"]
        )
    assert exc_bak.value.details == {
        "feature": "backups",
        "option": "access_backups",
        "effective": "read",
        "required": "read_action",
    }

    pol_bak_only = LocalPolicyEvaluator({"access_entities": "read", "access_backups": "read_action"})
    with pytest.raises(LocalPolicyError) as exc_bak_panel:
        pol_bak_only.assert_allowed(
            "ws_command", {"command_type": "backup/config/update", "params": {}}, ["control_entities"]
        )
    assert exc_bak_panel.value.code == "permission_denied"
    pol_bak_only.assert_allowed(
        "ws_command", {"command_type": "backup/config/update", "params": {}}, ["create_backup"]
    )

    # config_entries/disable requires entities=read_action_edit + panel action manage_integrations
    pol_edit = LocalPolicyEvaluator({"access_entities": "read_action_edit"})
    with pytest.raises(LocalPolicyError) as exc_dis:
        pol_edit.assert_allowed(
            "ws_command", {"command_type": "config_entries/disable", "params": {"entry_id": "e1"}}, ["control_entities"]
        )
    assert exc_dis.value.code == "permission_denied"
    pol_edit.assert_allowed(
        "ws_command", {"command_type": "config_entries/disable", "params": {"entry_id": "e1"}}, ["manage_integrations"]
    )


def test_w7_integrations_pinned_ref_allowlist_and_panel_action_compat(caplog: pytest.LogCaptureFixture) -> None:
    sha40 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    # 1. ref validation & zip_url format
    for valid_ref, expected_url in (
        ("v1.0", "https://codeload.github.com/hacs/integration/zip/refs/tags/v1.0"),
        ("v2.3.4-beta.1", "https://codeload.github.com/hacs/integration/zip/refs/tags/v2.3.4-beta.1"),
        ("2026.1.0", "https://codeload.github.com/hacs/integration/zip/refs/tags/2026.1.0"),
        (sha40, f"https://codeload.github.com/hacs/integration/zip/{sha40}"),
        (sha40.upper(), f"https://codeload.github.com/hacs/integration/zip/{sha40}"),
    ):
        parsed = validate_install_params({"repo": "hacs/integration", "ref": valid_ref})
        assert zip_url(parsed["owner"], parsed["repo"], parsed["ref"]) == expected_url  # type: ignore[arg-type]

    for bad_ref in (None, "", "   ", "HEAD", "main", "master", "develop", "feature/foo", "01234567", "v1..0", "v1.0.", "refs/heads/main"):
        with pytest.raises(IntegrationInstallError):
            validate_install_params({"repo": "hacs/integration", "ref": bad_ref})

    # 2. Empty integrations_allowed_repos -> installation disabled even when access_integrations=read_action_edit
    pol_empty = LocalPolicyEvaluator({"access_integrations": "read_action_edit", "integrations_allowed_repos": []})
    with pytest.raises(LocalPolicyError) as exc_empty:
        pol_empty.assert_allowed(
            "install_custom_integration",
            {"repo": "hacs/integration", "ref": "v1.0.0"},
            ["install_integrations"],
        )
    assert exc_empty.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert exc_empty.value.details and exc_empty.value.details["option"] == "integrations_allowed_repos"
    # Read-only listing still works with empty allowlist
    pol_empty.assert_allowed("list_custom_integrations", {})

    # 3. Non-allowlisted repo is rejected
    pol_list = LocalPolicyEvaluator(
        {"access_integrations": "read_action_edit", "integrations_allowed_repos": ["HACS/Integration"]}
    )
    with pytest.raises(LocalPolicyError) as exc_other:
        pol_list.assert_allowed(
            "install_custom_integration",
            {"repo": "evil/repo", "ref": "v1.0.0"},
            ["install_integrations"],
        )
    assert exc_other.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert exc_other.value.details and exc_other.value.details["option"] == "integrations_allowed_repos"

    # 4. Allowlisted repo (case-insensitive) + install_integrations -> allowed without warning
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        pol_list.assert_allowed(
            "install_custom_integration",
            {"repo": "hacs/integration", "ref": "v1.0.0"},
            ["install_integrations"],
        )
    assert "install_updates" not in caplog.text

    # 5. Compatibility fallback: legacy install_updates accepted in 0.3.16 WITH a warning
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        pol_list.assert_allowed(
            "install_custom_integration",
            {"repo": "hacs/integration", "ref": sha40},
            ["install_updates"],
        )
    assert "install_updates" in caplog.text
    assert "install_integrations" in caplog.text

    # 6. Neither action present -> denied
    with pytest.raises(LocalPolicyError) as exc_perm:
        pol_list.assert_allowed(
            "install_custom_integration",
            {"repo": "hacs/integration", "ref": "v1.0.0"},
            ["control_entities"],
        )
    assert exc_perm.value.code == "permission_denied"


def test_v0316_policy_snapshot_and_ingress_new_controls(tmp_path: Path) -> None:
    pol = LocalPolicyEvaluator(
        {
            "access_security_devices": "read_action",
            "allow_ha_password_change": True,
            "integrations_allowed_repos": ["hacs/integration", "owner/repo-2"],
        }
    )
    snap = pol.get_policy_snapshot()
    assert snap["addon_version"] == "0.3.22"
    assert snap["features"]["security_devices"] == {
        "configured": "read_action",
        "effective": "read_action",
        "allowed_levels": ["off", "read_action"],
    }
    assert snap["allow_ha_password_change"] is True
    assert snap["integrations_allowed_repos"] == ["hacs/integration", "owner/repo-2"]

    # Ingress schema & payload validation
    assert INGRESS_ACCESS_SCHEMA["access_security_devices"] == ("off", "read_action")
    validated = validate_access_options_payload(
        {
            "access_security_devices": "read_action",
            "allow_ha_password_change": True,
            "integrations_allowed_repos": ["hacs/integration", "HACS/integration", "owner/repo"],
        }
    )
    assert validated == {
        "access_security_devices": "read_action",
        "allow_ha_password_change": True,
        "integrations_allowed_repos": ["hacs/integration", "owner/repo"],
    }

    for bad_payload in (
        {"access_security_devices": "global"},
        {"access_security_devices": "read"},
        {"allow_ha_password_change": "true"},
        {"allow_ha_password_change": 1},
        {"integrations_allowed_repos": "hacs/integration"},
        {"integrations_allowed_repos": ["https://github.com/hacs/integration"]},
        {"integrations_allowed_repos": ["../evil"]},
        {"integrations_allowed_repos": ["only-one-part"]},
    ):
        with pytest.raises(ValueError):
            validate_access_options_payload(bad_payload)

    state = build_public_access_state({"pairing_code": "SECRET-123"})
    sec_feat = next(f for f in state["features"] if f["feature"] == "security_devices")
    assert sec_feat["follows_global"] is False
    assert sec_feat["effective"] == "off"
    assert state["allow_ha_password_change"] is False
    assert state["integrations_allowed_repos"] == []
    assert "SECRET-123" not in json.dumps(state)

    # Save via IngressHandler preserves secrets and updates new policy options
    saved_snapshots: list[dict[str, Any]] = []
    initial_opts = {
        "server_url": "https://panel.example.test",
        "pairing_code": "SECRET-PAIR",
        "backup_encryption_key": "SECRET-BAK-KEY",
        "access_level_global": "read",
        "access_security_devices": "off",
        "allow_ha_password_change": False,
        "integrations_allowed_repos": [],
    }

    class _FakeBridge:
        async def get_self_options(self, _s: Any) -> dict[str, Any]:
            return dict(initial_opts)

        async def update_self_options(self, _s: Any, opts: dict[str, Any]) -> bool:
            saved_snapshots.append(dict(opts))
            return True

        async def restart_self(self, _s: Any) -> bool:
            return True

    handler = IngressHandler(
        options_ref=dict(initial_opts),
        bridge=_FakeBridge(),
        options_path=tmp_path / "missing.json",
        restart_delay_seconds=0.0,
    )
    resp = asyncio.run(
        handler.handle_post_options(
            remote=INGRESS_PROXY_IP,
            headers={INGRESS_CSRF_HEADER: INGRESS_CSRF_VALUE},
            raw_body=json.dumps(
                {
                    "access_security_devices": "read_action",
                    "allow_ha_password_change": True,
                    "integrations_allowed_repos": ["hacs/integration"],
                }
            ).encode("utf-8"),
            ha_session=None,
        )
    )
    assert resp.status == 200
    assert saved_snapshots[-1]["access_security_devices"] == "read_action"
    assert saved_snapshots[-1]["allow_ha_password_change"] is True
    assert saved_snapshots[-1]["integrations_allowed_repos"] == ["hacs/integration"]
    assert saved_snapshots[-1]["pairing_code"] == "SECRET-PAIR"
    assert saved_snapshots[-1]["backup_encryption_key"] == "SECRET-BAK-KEY"

    # Ingress HTML contains new controls and zero external URLs
    html = (APP_ROOT / "app" / "ingress.html").read_text(encoding="utf-8")
    assert "pwChangeSwitch" in html
    assert "allowedReposInput" in html
    assert "allow_ha_password_change" in html
    assert "integrations_allowed_repos" in html
    assert "isBinarySwitch" in html
    assert "http://" not in html
    assert "https://" not in html


def test_k2_generic_ha_call_broad_targets_and_many_entities_are_sensitive() -> None:
    pol = LocalPolicyEvaluator({"access_entities": "read_action", "access_security_devices": "off"})
    for data in (
        {"device_id": "abc123"},
        {"area_id": "garaz"},
        {"label_id": "brama", "entity_id": "light.a"},
        {"entity_id": [f"light.l{i}" for i in range(21)]},
    ):
        with pytest.raises(LocalPolicyError):
            pol.assert_allowed(
                "call_service",
                {"domain": "homeassistant", "service": "turn_on", "service_data": data},
                allowed_actions=["control_entities"],
            )
    pol.assert_allowed(
        "call_service",
        {"domain": "homeassistant", "service": "turn_on", "service_data": {"entity_id": "light.a"}},
        allowed_actions=["control_entities"],
    )
