"""Tests for Add-on v0.3.10: list_custom_sentences, access-level policy, migration, and get_access_policy."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_addon import ADDON_DIR, ADDON_REPO_ROOT, _ensure_aiohttp_stub
from ha_panel_addon.const import (
    ADDON_VERSION,
    ERR_PERMISSION_DENIED_LOCAL,
    LEGACY_POLICY_OPTION_KEYS,
)
from ha_panel_addon.crypto import (
    FEATURE_SPECS,
    LocalPolicyError,
    LocalPolicyEvaluator,
    derive_session_secret,
    sign_rpc_command,
)
from ha_panel_addon.custom_sentences import (
    LIST_MAX_FILE_BYTES,
    LIST_MAX_FILES,
    LIST_MAX_TOTAL_BYTES,
    list_custom_sentences_files,
)
from ha_panel_addon.state_store import CredentialsStore, has_legacy_policy_options, migrate_legacy_options

_VALID_CS_YAML = (
    'language: "pl"\n'
    "intents:\n"
    "  HassTurnOn:\n"
    "    data:\n"
    "      - sentences:\n"
    '          - "włącz lampę testową"\n'
)
_TINY_PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16).decode("ascii")
_VALID_UPLOAD = {
    "filename": "avatar.png",
    "content_type": "image/png",
    "content_b64": _TINY_PNG_B64,
}
_VALID_AI_APPLY = {
    "llm": {
        "model": "Qwen/Qwen3-14B",
        "api_key": "hpo_demo1234.AbCdEfGhIjKlMnOpQrStUvWxYz",
    }
}
_ALL_PANEL_ACTIONS = [
    "control_entities",
    "manage_automations",
    "install_updates",
    "create_backup",
    "view_logs",
]


def _snapshot_tree(root: Path) -> dict[str, bytes | str]:
    snap: dict[str, bytes | str] = {}
    if not root.exists():
        return snap
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            snap[rel] = f"SYMLINK:{os.readlink(p)}"
        elif p.is_dir():
            snap[rel] = "DIR"
        else:
            snap[rel] = p.read_bytes()
    return snap


def test_v0310_manifest_schema_translations_docs_and_changelog() -> None:
    assert ADDON_VERSION == "0.3.17"

    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == "0.3.17"

    options = cfg["options"]
    schema = cfg["schema"]

    # Legacy keys completely removed from config.yaml
    for legacy_key in LEGACY_POLICY_OPTION_KEYS:
        assert legacy_key not in options
        assert legacy_key not in schema

    # Preserved security/config options
    assert options["verify_ssl"] is True
    assert schema["verify_ssl"] == "bool"
    assert options["backup_encryption_key"] == ""
    assert schema["backup_encryption_key"] == "password?"

    # New access level defaults & schemas
    assert options["access_level_global"] == "read"
    assert schema["access_level_global"] == "list(read|read_action|read_action_edit)"

    expected_schemas = {
        "access_entities": "list(global|read|read_action|read_action_edit)",
        "access_custom_sentences": "list(global|off|read|read_action_edit)",
        "access_updates": "list(global|read|read_action)",
        "access_backups": "list(global|read|read_action)",
        "access_ai_models": "list(global|read|read_action_edit)",
        "access_logs": "list(global|off|read)",
        "access_metrics": "list(global|off|read)",
        "access_ha_users": "list(global|read|read_action_edit)",
    }
    for key, expected_schema in expected_schemas.items():
        assert options[key] == "global"
        assert schema[key] == expected_schema

    # Translations (pl + en) have every new key and none of the legacy keys
    for lang_file in ("pl.yaml", "en.yaml"):
        tr = yaml.safe_load((ADDON_DIR / "translations" / lang_file).read_text(encoding="utf-8"))
        tr_cfg = tr["configuration"]
        assert "access_level_global" in tr_cfg
        for key in expected_schemas:
            assert key in tr_cfg
            assert tr_cfg[key]["name"]
            assert tr_cfg[key]["description"]
        for legacy_key in LEGACY_POLICY_OPTION_KEYS:
            assert legacy_key not in tr_cfg

    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 0.3.10" in changelog
    assert "list_custom_sentences" in changelog
    assert "get_access_policy" in changelog
    assert "migrac" in changelog.lower()

    docs = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    assert "access_level_global" in docs
    assert "list_custom_sentences" in docs
    assert "get_access_policy" in docs

    readme = (ADDON_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "access_level_global" in readme
    assert "list_custom_sentences" in readme


def test_v0310_list_custom_sentences_missing_dir_and_no_writes(tmp_path: Path) -> None:
    ha_cfg = tmp_path / "ha_config"
    ha_cfg.mkdir()

    # 1. Missing custom_sentences/ directory -> empty ok, nothing created on disk
    res_no_cs = list_custom_sentences_files(ha_cfg, access_level="read")
    assert res_no_cs == {
        "language": "pl",
        "base_dir": "custom_sentences/pl",
        "addon_version": "0.3.17",
        "access_level": "read",
        "files": [],
        "skipped": [],
        "total_files": 0,
        "total_bytes": 0,
        "limits": {
            "max_files": LIST_MAX_FILES,
            "max_file_bytes": LIST_MAX_FILE_BYTES,
            "max_total_bytes": LIST_MAX_TOTAL_BYTES,
        },
    }
    assert not (ha_cfg / "custom_sentences").exists()

    # 2. custom_sentences exists without pl/ -> empty ok, pl/ not created
    (ha_cfg / "custom_sentences").mkdir()
    res_no_pl = list_custom_sentences_files(ha_cfg, access_level="read_action_edit")
    assert res_no_pl["files"] == []
    assert res_no_pl["skipped"] == []
    assert res_no_pl["access_level"] == "read_action_edit"
    assert not (ha_cfg / "custom_sentences" / "pl").exists()


def test_v0310_list_custom_sentences_recursive_raw_sorted_and_security(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    ha_cfg = tmp_path / "ha_config"
    pl_dir = ha_cfg / "custom_sentences" / "pl"
    sub_dir = pl_dir / "pokoj" / "oswietlenie"
    sub_dir.mkdir(parents=True)

    # Secrets file outside custom_sentences/pl must NEVER be returned
    (ha_cfg / "secrets.yaml").write_text("api_key: supersecret\n", encoding="utf-8")
    # Other language folder must NEVER be returned
    en_dir = ha_cfg / "custom_sentences" / "en"
    en_dir.mkdir(parents=True)
    (en_dir / "english.yaml").write_text("language: en\n", encoding="utf-8")

    # Valid + intentionally broken YAML + non-yaml files + directory ending in .yaml + invalid UTF-8
    raw_broken_yaml = "# komentarz\nintents: [niepoprawny: yaml\n"
    raw_panel_yaml = _VALID_CS_YAML
    raw_nested_yaml = 'language: "pl"\n# zagnieżdżony plik\nintents: {}\n'

    (pl_dir / "z_broken.yaml").write_bytes(raw_broken_yaml.encode("utf-8"))
    (pl_dir / "ha_panel.yaml").write_bytes(raw_panel_yaml.encode("utf-8"))
    (pl_dir / "ha_panel.yaml.bak").write_bytes(b"backup\n")
    (pl_dir / "notes.txt").write_bytes(b"ignore me\n")
    (pl_dir / "other.yml").write_bytes(b"ignore yml\n")
    (sub_dir / "a_lampy.yaml").write_bytes(raw_nested_yaml.encode("utf-8"))
    (pl_dir / "bad_utf8.yaml").write_bytes(b"\xff\xfe\x00\x80invalid")
    (pl_dir / "dir_not_file.yaml").mkdir()

    # Try real symlinks if platform permits
    outside_file = tmp_path / "outside.yaml"
    outside_file.write_text("outside: secret\n", encoding="utf-8")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "leak.yaml").write_text("leak: true\n", encoding="utf-8")

    symlinks_created = False
    try:
        os.symlink(outside_file, pl_dir / "sym_file.yaml")
        os.symlink(outside_dir, pl_dir / "sym_sub")
        symlinks_created = True
    except OSError:
        symlinks_created = False

    before_tree = _snapshot_tree(ha_cfg)

    agent = HAPanelAddonAgent(
        {"access_level_global": "read", "access_custom_sentences": "global"},
        store=CredentialsStore(tmp_path / "creds.json"),
        bridge=SimpleNamespace(),  # type: ignore[arg-type]
        ha_config_dir=ha_cfg,
    )

    # Unknown payload fields are ignored per contract; allowed_actions=[] (read doesn't need write perm)
    res = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "list_custom_sentences",
            {"path": "../secrets.yaml", "language": "en", "unknown_field": 42},
            [],
        )
    )

    # Strictly zero writes on disk
    assert _snapshot_tree(ha_cfg) == before_tree

    assert res["language"] == "pl"
    assert res["base_dir"] == "custom_sentences/pl"
    assert res["addon_version"] == "0.3.17"
    assert res["access_level"] == "read"

    file_paths = [f["file_path"] for f in res["files"]]
    assert file_paths == [
        "custom_sentences/pl/ha_panel.yaml",
        "custom_sentences/pl/pokoj/oswietlenie/a_lampy.yaml",
        "custom_sentences/pl/z_broken.yaml",
    ]
    assert file_paths == sorted(file_paths)

    by_path = {f["file_path"]: f for f in res["files"]}
    assert by_path["custom_sentences/pl/ha_panel.yaml"]["managed_by_panel"] is True
    assert by_path["custom_sentences/pl/pokoj/oswietlenie/a_lampy.yaml"]["managed_by_panel"] is False
    assert by_path["custom_sentences/pl/z_broken.yaml"]["managed_by_panel"] is False

    # Raw content untouched (including invalid YAML)
    assert by_path["custom_sentences/pl/z_broken.yaml"]["content"] == raw_broken_yaml
    assert by_path["custom_sentences/pl/ha_panel.yaml"]["content"] == raw_panel_yaml
    assert by_path["custom_sentences/pl/pokoj/oswietlenie/a_lampy.yaml"]["content"] == raw_nested_yaml

    for item in res["files"]:
        assert item["truncated"] is False
        assert len(item["sha256"]) == 64
        assert item["size_bytes"] == len(item["content"].encode("utf-8"))
        assert item["modified_at"].endswith("+00:00")

    assert res["total_files"] == 3
    assert res["total_bytes"] == sum(f["size_bytes"] for f in res["files"])

    skipped_map = {s["file_path"]: s["reason"] for s in res["skipped"]}
    assert skipped_map["custom_sentences/pl/bad_utf8.yaml"] == "unreadable"
    assert skipped_map["custom_sentences/pl/dir_not_file.yaml"] == "not_regular_file"
    if symlinks_created:
        assert skipped_map["custom_sentences/pl/sym_file.yaml"] == "symlink"
        assert skipped_map["custom_sentences/pl/sym_sub"] == "symlink"
        assert all("leak.yaml" not in f["file_path"] for f in res["files"])
        assert all("sym_file.yaml" not in f["file_path"] for f in res["files"])


def test_v0310_list_custom_sentences_symlink_and_escape_mocked_and_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ha_cfg = tmp_path / "ha_config"
    pl_dir = ha_cfg / "custom_sentences" / "pl"
    pl_dir.mkdir(parents=True)

    # 1. Mocked symlink + path escape (runs reliably even when OS blocks unprivileged symlinks)
    (pl_dir / "good.yaml").write_text("language: pl\n", encoding="utf-8")
    (pl_dir / "fake_symlink.yaml").write_text("secret: 1\n", encoding="utf-8")
    (pl_dir / "escaped.yaml").write_text("secret: 2\n", encoding="utf-8")

    orig_islink = os.path.islink
    orig_realpath = os.path.realpath

    def _fake_islink(path: Any) -> bool:
        if Path(path).name == "fake_symlink.yaml":
            return True
        return orig_islink(path)

    def _fake_realpath(path: Any) -> str:
        if Path(path).name == "escaped.yaml":
            return str(tmp_path / "outside_secret.yaml")
        return orig_realpath(path)

    monkeypatch.setattr(os.path, "islink", _fake_islink)
    monkeypatch.setattr(os.path, "realpath", _fake_realpath)

    res_sec = list_custom_sentences_files(ha_cfg)
    assert [f["file_path"] for f in res_sec["files"]] == ["custom_sentences/pl/good.yaml"]
    skipped_sec = {s["file_path"]: s["reason"] for s in res_sec["skipped"]}
    assert skipped_sec == {
        "custom_sentences/pl/escaped.yaml": "outside_dir",
        "custom_sentences/pl/fake_symlink.yaml": "symlink",
    }

    monkeypatch.undo()

    # 2. Limits: max_file_bytes -> too_large, max_total_bytes -> limit_total, max_files -> limit_files
    lim_cfg = tmp_path / "ha_limits"
    lim_pl = lim_cfg / "custom_sentences" / "pl"
    lim_pl.mkdir(parents=True)

    (lim_pl / "01_ok.yaml").write_text("a" * 40, encoding="utf-8")
    (lim_pl / "02_too_big.yaml").write_text("b" * 120, encoding="utf-8")
    (lim_pl / "03_ok.yaml").write_text("c" * 40, encoding="utf-8")
    (lim_pl / "04_over_total.yaml").write_text("d" * 50, encoding="utf-8")

    res_lim = list_custom_sentences_files(
        lim_cfg,
        max_files=10,
        max_file_bytes=100,
        max_total_bytes=90,
    )
    assert [f["file_path"] for f in res_lim["files"]] == [
        "custom_sentences/pl/01_ok.yaml",
        "custom_sentences/pl/03_ok.yaml",
    ]
    assert res_lim["total_files"] == 2
    assert res_lim["total_bytes"] == 80
    skipped_lim = {s["file_path"]: s["reason"] for s in res_lim["skipped"]}
    assert skipped_lim == {
        "custom_sentences/pl/02_too_big.yaml": "too_large",
        "custom_sentences/pl/04_over_total.yaml": "limit_total",
    }

    # max_files limit
    res_max_files = list_custom_sentences_files(
        lim_cfg,
        max_files=1,
        max_file_bytes=200,
        max_total_bytes=10_000,
    )
    assert [f["file_path"] for f in res_max_files["files"]] == ["custom_sentences/pl/01_ok.yaml"]
    skipped_mf = {s["file_path"]: s["reason"] for s in res_max_files["skipped"]}
    assert skipped_mf == {
        "custom_sentences/pl/02_too_big.yaml": "limit_files",
        "custom_sentences/pl/03_ok.yaml": "limit_files",
        "custom_sentences/pl/04_over_total.yaml": "limit_files",
    }


def test_v0310_access_levels_matrix_every_feature_and_action(caplog: pytest.LogCaptureFixture) -> None:
    # 1. Default policy (empty options) -> global=read, all features effective=read
    pol_default = LocalPolicyEvaluator({})
    assert pol_default.global_level == "read"
    for feat in (f for f, sp in FEATURE_SPECS.items() if sp.follows_global):
        assert pol_default.configured_level(feat) == "global"
        assert pol_default.effective_level(feat) == "read"

    # 2. Unassigned / unknown RPC actions are ALWAYS denied (default closed), even at global=read_action_edit
    pol_max = LocalPolicyEvaluator({"access_level_global": "read_action_edit"})
    for unknown_method in ("", "unknown_rpc", "delete_all_data", "exec_shell"):
        with pytest.raises(LocalPolicyError) as exc_unk:
            pol_max.assert_allowed(unknown_method, {}, _ALL_PANEL_ACTIONS)
        assert exc_unk.value.code == ERR_PERMISSION_DENIED_LOCAL

    # 3. Feature: entities (read -> read_action -> read_action_edit)
    entities_read_calls: list[tuple[str, dict[str, Any]]] = [
        ("check_connection", {}),
        ("get_config", {}),
        ("get_states", {}),
        ("get_state", {"entity_id": "light.salon"}),
        ("get_repairs_issues", {}),
        ("get_registries", {"include_entities": True}),
        ("fetch_diagnostics", {}),
        ("get_automation_details", {"automation_id": "auto_1"}),
        ("ws_command", {"command_type": "search/related", "params": {"item_type": "entity", "item_id": "light.salon"}}),
        ("ws_command", {"command_type": "homeassistant/expose_entity/list", "params": {}}),
        ("ha_rest", {"method": "GET", "path": "config/automation/config/auto_1"}),
    ]
    entities_action_calls: list[tuple[str, dict[str, Any]]] = [
        ("call_service", {"domain": "light", "service": "turn_on"}),
        ("call_service", {"domain": "automation", "service": "trigger"}),
        ("ignore_repair_issue", {"domain": "core", "issue_id": "i1"}),
        ("supervisor_action", {"method": "POST", "subpath": "addons/core_mosquitto/restart"}),
    ]
    entities_edit_calls: list[tuple[str, dict[str, Any]]] = [
        ("ws_command", {"command_type": "config/area_registry/create", "params": {"name": "Kuchnia"}}),
        (
            "ws_command",
            {
                "command_type": "homeassistant/expose_entity",
                "params": {"assistants": ["conversation"], "entity_ids": ["light.salon"], "should_expose": True},
            },
        ),
        ("ha_rest", {"method": "POST", "path": "config/automation/config/auto_1", "json_body": {"alias": "Test"}}),
        (
            "ha_rest",
            {"method": "POST", "path": "config/config_entries/flow", "json_body": {"handler": "systemmonitor"}},
        ),
        ("supervisor_action", {"method": "POST", "subpath": "addons/core_mosquitto/uninstall"}),
    ]

    p_ent_read = LocalPolicyEvaluator({"access_entities": "read"})
    p_ent_act = LocalPolicyEvaluator({"access_entities": "read_action"})
    p_ent_edit = LocalPolicyEvaluator({"access_entities": "read_action_edit"})

    for m, prm in entities_read_calls:
        p_ent_read.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
    for m, prm in entities_action_calls:
        with pytest.raises(LocalPolicyError) as e:
            p_ent_read.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "entities",
            "option": "access_entities",
            "effective": "read",
            "required": "read_action",
        }
        p_ent_act.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
    for m, prm in entities_edit_calls:
        with pytest.raises(LocalPolicyError) as e:
            p_ent_act.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "entities",
            "option": "access_entities",
            "effective": "read_action",
            "required": "read_action_edit",
        }
        p_ent_edit.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)

    # 4. Feature: custom_sentences (off -> read -> read_action_edit)
    p_cs_off = LocalPolicyEvaluator({"access_custom_sentences": "off"})
    p_cs_read = LocalPolicyEvaluator({"access_custom_sentences": "read"})
    p_cs_edit = LocalPolicyEvaluator({"access_custom_sentences": "read_action_edit"})

    for m in ("read_custom_sentences", "list_custom_sentences"):
        with pytest.raises(LocalPolicyError) as e:
            p_cs_off.assert_allowed(m, {}, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "custom_sentences",
            "option": "access_custom_sentences",
            "effective": "off",
            "required": "read",
        }
        p_cs_read.assert_allowed(m, {}, [])
    with pytest.raises(LocalPolicyError) as e:
        p_cs_read.assert_allowed("write_custom_sentences", {"content": _VALID_CS_YAML}, _ALL_PANEL_ACTIONS)
    assert e.value.details == {
        "feature": "custom_sentences",
        "option": "access_custom_sentences",
        "effective": "read",
        "required": "read_action_edit",
    }
    p_cs_edit.assert_allowed("write_custom_sentences", {"content": _VALID_CS_YAML}, _ALL_PANEL_ACTIONS)

    # 5. Feature: updates (read -> read_action)
    p_upd_read = LocalPolicyEvaluator({"access_updates": "read"})
    p_upd_act = LocalPolicyEvaluator({"access_updates": "read_action"})
    p_upd_read.assert_allowed("get_supervisor_endpoint", {"subpath": "addons"})
    p_upd_read.assert_allowed("supervisor_action", {"method": "GET", "subpath": "store"})
    for m, prm in (
        ("call_service", {"domain": "update", "service": "install"}),
        ("supervisor_action", {"method": "POST", "subpath": "addons/core_mosquitto/update"}),
        ("supervisor_action", {"method": "POST", "subpath": "store/addons/core_mosquitto/install"}),
    ):
        with pytest.raises(LocalPolicyError) as e:
            p_upd_read.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "updates",
            "option": "access_updates",
            "effective": "read",
            "required": "read_action",
        }
        p_upd_act.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)

    # 6. Feature: backups (read -> read_action)
    p_bak_read = LocalPolicyEvaluator({"access_backups": "read"})
    p_bak_act = LocalPolicyEvaluator({"access_backups": "read_action"})
    p_bak_read.assert_allowed("ws_command", {"command_type": "backup/config/info"})
    p_bak_read.assert_allowed("ws_command", {"command_type": "backup/agents/info"})
    for m, prm in (
        ("create_encrypted_backup", {}),
        ("ws_command", {"command_type": "backup/config/update", "params": {}}),
    ):
        with pytest.raises(LocalPolicyError) as e:
            p_bak_read.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "backups",
            "option": "access_backups",
            "effective": "read",
            "required": "read_action",
        }
        p_bak_act.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)

    # 7. Feature: ai_models (read -> read_action_edit)
    p_ai_read = LocalPolicyEvaluator({"access_ai_models": "read"})
    p_ai_edit = LocalPolicyEvaluator({"access_ai_models": "read_action_edit"})
    p_ai_read.assert_allowed("ai_models_status", {})
    for m, prm in (("ai_models_apply", _VALID_AI_APPLY), ("ai_models_remove", {})):
        with pytest.raises(LocalPolicyError) as e:
            p_ai_read.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "ai_models",
            "option": "access_ai_models",
            "effective": "read",
            "required": "read_action_edit",
        }
        p_ai_edit.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)

    # 8. Feature: logs (off -> read)
    p_logs_off = LocalPolicyEvaluator({"access_logs": "off"})
    p_logs_read = LocalPolicyEvaluator({"access_logs": "read"})
    with pytest.raises(LocalPolicyError) as e:
        p_logs_off.assert_allowed("get_error_log", {}, _ALL_PANEL_ACTIONS)
    assert e.value.details == {
        "feature": "logs",
        "option": "access_logs",
        "effective": "off",
        "required": "read",
    }
    p_logs_read.assert_allowed("get_error_log", {}, _ALL_PANEL_ACTIONS)

    # 9. Feature: metrics (off -> read)
    p_met_off = LocalPolicyEvaluator({"access_metrics": "off"})
    p_met_read = LocalPolicyEvaluator({"access_metrics": "read"})
    with pytest.raises(LocalPolicyError) as e:
        p_met_off.assert_allowed("get_host_metrics", {}, _ALL_PANEL_ACTIONS)
    assert e.value.details == {
        "feature": "metrics",
        "option": "access_metrics",
        "effective": "off",
        "required": "read",
    }
    p_met_read.assert_allowed("get_host_metrics", {}, _ALL_PANEL_ACTIONS)

    # 10. Feature: ha_users (read -> read_action_edit)
    p_usr_read = LocalPolicyEvaluator({"access_ha_users": "read"})
    p_usr_edit = LocalPolicyEvaluator({"access_ha_users": "read_action_edit"})
    p_usr_read.assert_allowed("ws_command", {"command_type": "config/auth/list"})
    p_usr_read.assert_allowed("ws_command", {"command_type": "person/list"})
    p_usr_read.assert_allowed("fetch_ha_image", {"path": "/api/image/serve/abc/512x512"})
    for m, prm in (
        ("ws_command", {"command_type": "config/auth/create", "params": {"name": "Jan"}}),
        ("ws_command", {"command_type": "person/update", "params": {"person_id": "p1"}}),
        ("upload_ha_image", _VALID_UPLOAD),
    ):
        with pytest.raises(LocalPolicyError) as e:
            p_usr_read.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)
        assert e.value.details == {
            "feature": "ha_users",
            "option": "access_ha_users",
            "effective": "read",
            "required": "read_action_edit",
        }
        p_usr_edit.assert_allowed(m, prm, _ALL_PANEL_ACTIONS)

    # 11. Global inheritance clamping vs explicit per-feature override
    p_glob_action = LocalPolicyEvaluator({"access_level_global": "read_action"})
    assert p_glob_action.effective_level("entities") == "read_action"
    assert p_glob_action.effective_level("updates") == "read_action"
    assert p_glob_action.effective_level("backups") == "read_action"
    # Features lacking read_action MUST clamp DOWN to read (never escalate to read_action_edit!)
    assert p_glob_action.effective_level("custom_sentences") == "read"
    assert p_glob_action.effective_level("ai_models") == "read"
    assert p_glob_action.effective_level("ha_users") == "read"
    assert p_glob_action.effective_level("logs") == "read"
    assert p_glob_action.effective_level("metrics") == "read"

    # Explicit override wins both ABOVE and BELOW global!
    p_override_up = LocalPolicyEvaluator(
        {
            "access_level_global": "read",
            "access_custom_sentences": "read_action_edit",
            "access_updates": "read_action",
        }
    )
    assert p_override_up.effective_level("custom_sentences") == "read_action_edit"
    assert p_override_up.effective_level("updates") == "read_action"
    assert p_override_up.effective_level("entities") == "read"
    p_override_up.assert_allowed("write_custom_sentences", {"content": _VALID_CS_YAML}, ["manage_automations"])

    p_override_down = LocalPolicyEvaluator(
        {
            "access_level_global": "read_action_edit",
            "access_custom_sentences": "off",
            "access_entities": "read",
            "access_logs": "off",
        }
    )
    assert p_override_down.effective_level("custom_sentences") == "off"
    assert p_override_down.effective_level("entities") == "read"
    assert p_override_down.effective_level("logs") == "off"
    assert p_override_down.effective_level("updates") == "read_action"  # clamped from global edit
    assert p_override_down.effective_level("ai_models") == "read_action_edit"

    # 12. Out-of-range explicit level clamps to max allowed AND logs a warning
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        p_clamped = LocalPolicyEvaluator(
            {
                "access_updates": "read_action_edit",
                "access_logs": "read_action",
                "access_custom_sentences": "read_action",
            }
        )
    assert p_clamped.effective_level("updates") == "read_action"
    assert p_clamped.effective_level("logs") == "read"
    assert p_clamped.effective_level("custom_sentences") == "read"
    assert "access_updates" in caplog.text
    assert "access_logs" in caplog.text
    assert "access_custom_sentences" in caplog.text

    # 13. Dual gate: local policy allows, but panel allowed_actions denies -> permission_denied
    with pytest.raises(LocalPolicyError) as e_panel:
        p_ent_act.assert_allowed("call_service", {"domain": "light", "service": "turn_on"}, ["view_overview"])
    assert e_panel.value.code == "permission_denied"


def test_v0310_legacy_migration_every_option_and_supervisor_persistence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HomeAssistantBridge
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    # 1. read_only_mode=True with ALL allow_* True -> MUST NOT escalate!
    m1, flag1 = migrate_legacy_options(
        {
            "server_url": "https://panel.example.com",
            "read_only_mode": True,
            "allow_service_calls": True,
            "allow_remote_updates": True,
            "allow_cloud_backups": True,
            "allow_custom_sentences": True,
            "allow_view_logs": True,
            "collect_host_metrics": True,
            "verify_ssl": True,
            "backup_encryption_key": "secret-pass",
        }
    )
    assert flag1 is True
    assert not has_legacy_policy_options(m1)
    assert m1["server_url"] == "https://panel.example.com"
    assert m1["verify_ssl"] is True
    assert m1["backup_encryption_key"] == "secret-pass"
    assert m1["access_level_global"] == "read"
    pol1 = LocalPolicyEvaluator(m1)
    for feat in (f for f, sp in FEATURE_SPECS.items() if sp.follows_global):
        assert pol1.effective_level(feat) == "read"

    # 2. read_only_mode=True with allow_view_logs=False and collect_host_metrics=False -> off preserved
    m2, _ = migrate_legacy_options(
        {
            "read_only_mode": True,
            "allow_view_logs": False,
            "collect_host_metrics": False,
        }
    )
    assert m2["access_logs"] == "off"
    assert m2["access_metrics"] == "off"
    assert LocalPolicyEvaluator(m2).effective_level("logs") == "off"
    assert LocalPolicyEvaluator(m2).effective_level("metrics") == "off"

    # 3. read_only_mode=False: test each individual legacy switch
    m3, _ = migrate_legacy_options(
        {
            "read_only_mode": False,
            "allow_service_calls": True,
            "allow_remote_updates": False,
            "allow_cloud_backups": True,
            "allow_custom_sentences": False,
            "allow_view_logs": False,
            "collect_host_metrics": True,
        }
    )
    assert m3["access_level_global"] == "read"
    assert m3["access_entities"] == "read_action_edit"
    assert m3["access_ai_models"] == "read_action_edit"
    assert m3["access_ha_users"] == "read_action_edit"
    assert m3["access_updates"] == "read"
    assert m3["access_backups"] == "read_action"
    assert m3["access_custom_sentences"] == "read"
    assert m3["access_logs"] == "off"
    assert m3["access_metrics"] == "read"

    m4, _ = migrate_legacy_options(
        {
            "read_only_mode": False,
            "allow_service_calls": False,
            "allow_remote_updates": True,
            "allow_cloud_backups": False,
            "allow_custom_sentences": True,
            "allow_view_logs": True,
            "collect_host_metrics": False,
        }
    )
    assert m4["access_entities"] == "read"
    assert m4["access_ai_models"] == "read"
    assert m4["access_ha_users"] == "read"
    assert m4["access_updates"] == "read_action"
    assert m4["access_backups"] == "read"
    assert m4["access_custom_sentences"] == "read_action_edit"
    assert m4["access_logs"] == "read"
    assert m4["access_metrics"] == "off"

    # 4. Supervisor upgrade merge: new schema defaults (`read`/`global`) already present alongside legacy keys
    m5, flag5 = migrate_legacy_options(
        {
            "access_level_global": "read",
            "access_custom_sentences": "global",
            "access_updates": "global",
            "access_logs": "global",
            "read_only_mode": False,
            "allow_custom_sentences": True,
            "allow_remote_updates": True,
            "allow_view_logs": False,
        }
    )
    assert flag5 is True
    assert not has_legacy_policy_options(m5)
    assert m5["access_custom_sentences"] == "read_action_edit"
    assert m5["access_updates"] == "read_action"
    assert m5["access_logs"] == "off"

    # 5. Clean v0.3.10 options are NOT migrated
    clean = {"access_level_global": "read", "access_entities": "global"}
    m6, flag6 = migrate_legacy_options(clean)
    assert flag6 is False
    assert m6 == clean

    # 6. Supervisor API persistence: POST /addons/self/options success and failure fallback
    posted_calls: list[tuple[str, dict[str, Any]]] = []

    class _FakeResp:
        def __init__(self, status: int, body: str = '{"result":"ok"}') -> None:
            self.status = status
            self._body = body

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        async def text(self) -> str:
            return self._body

    class _FakeSession:
        def __init__(self, status: int) -> None:
            self._status = status

        def post(self, url: str, **kwargs: Any) -> _FakeResp:
            posted_calls.append((url, dict(kwargs.get("json") or {})))
            return _FakeResp(self._status)

    bridge = HomeAssistantBridge(token="sup-token", supervisor_url="http://supervisor")
    agent_ok = HAPanelAddonAgent(
        {"read_only_mode": False, "allow_remote_updates": True, "allow_view_logs": False},
        store=CredentialsStore(tmp_path / "c1.json"),
        bridge=bridge,
    )
    assert asyncio.run(agent_ok.migrate_and_persist_options(_FakeSession(200))) is True  # type: ignore[arg-type]
    assert len(posted_calls) == 1
    assert posted_calls[0][0] == "http://supervisor/addons/self/options"
    sent_opts = posted_calls[0][1]["options"]
    assert sent_opts["access_updates"] == "read_action"
    assert sent_opts["access_logs"] == "off"
    assert not has_legacy_policy_options(sent_opts)
    # Second call is a no-op because migration was already persisted
    assert asyncio.run(agent_ok.migrate_and_persist_options(_FakeSession(200))) is False  # type: ignore[arg-type]
    assert len(posted_calls) == 1

    # Failure fallback: logs warning and keeps working in-memory
    caplog.clear()
    agent_fail = HAPanelAddonAgent(
        {"read_only_mode": False, "allow_custom_sentences": True},
        store=CredentialsStore(tmp_path / "c2.json"),
        bridge=bridge,
    )
    with caplog.at_level(logging.WARNING):
        assert asyncio.run(agent_fail.migrate_and_persist_options(_FakeSession(500))) is False  # type: ignore[arg-type]
    assert "Supervisor API" in caplog.text
    assert LocalPolicyEvaluator(agent_fail.options).effective_level("custom_sentences") == "read_action_edit"


def test_v0310_get_access_policy_and_structured_error_wire_format(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    sent_frames: list[dict[str, Any]] = []
    denials: list[tuple[str, str]] = []

    class _FakeWS:
        async def send_json(self, data: dict[str, Any]) -> None:
            sent_frames.append(data)

    class _FakeBridge:
        async def write_logbook_denial(self, _session: Any, method: str, reason: str) -> None:
            denials.append((method, reason))

    agent = HAPanelAddonAgent(
        {
            "access_level_global": "read",
            "access_entities": "read_action",
            "access_metrics": "off",
        },
        store=CredentialsStore(tmp_path / "creds_wire.json"),
        bridge=_FakeBridge(),  # type: ignore[arg-type]
        ha_config_dir=tmp_path,
    )
    session_secret = derive_session_secret("hpa_test1234.secretvalue", "nonce-wire")
    agent._session_secret = session_secret

    def _signed_frame(req_id: str, action: str, payload: dict[str, Any], allowed_actions: list[str] | None = None) -> dict[str, Any]:
        ts = int(time.time())
        sig = sign_rpc_command(session_secret, request_id=req_id, timestamp=ts, action=action, payload=payload)
        return {
            "type": "rpc_request",
            "request_id": req_id,
            "timestamp": ts,
            "action": action,
            "payload": payload,
            "allowed_actions": allowed_actions,
            "signature": sig,
        }

    ws = _FakeWS()
    ha_sess = SimpleNamespace()

    # 1. get_access_policy exact contract response
    asyncio.run(agent.dispatch_rpc_and_reply(ws, ha_sess, _signed_frame("r-pol", "get_access_policy", {})))  # type: ignore[arg-type]
    pol_reply = sent_frames[-1]
    assert pol_reply["ok"] is True
    res = pol_reply["result"]
    assert res["addon_version"] == "0.3.17"
    assert res["global"] == "read"
    assert set(res["features"].keys()) == set(FEATURE_SPECS.keys())
    assert res["features"]["custom_sentences"] == {
        "configured": "global",
        "effective": "read",
        "allowed_levels": ["off", "read", "read_action_edit"],
    }
    assert res["features"]["entities"] == {
        "configured": "read_action",
        "effective": "read_action",
        "allowed_levels": ["read", "read_action", "read_action_edit"],
    }
    assert res["features"]["metrics"] == {
        "configured": "off",
        "effective": "off",
        "allowed_levels": ["off", "read"],
    }

    # 2. Denied write_custom_sentences -> exact code, Polish message, and error.details
    asyncio.run(
        agent.dispatch_rpc_and_reply(
            ws,  # type: ignore[arg-type]
            ha_sess,  # type: ignore[arg-type]
            _signed_frame("r-cs-deny", "write_custom_sentences", {"content": _VALID_CS_YAML}, ["manage_automations"]),
        )
    )
    deny_cs = sent_frames[-1]
    assert deny_cs["ok"] is False
    err_cs = deny_cs["error"]
    assert err_cs["code"] == ERR_PERMISSION_DENIED_LOCAL
    assert "Własne zdania" in err_cs["message"]
    assert "Tylko odczyt" in err_cs["message"]
    assert "access_custom_sentences" in err_cs["message"]
    assert "Odczyt, akcja i edycja" in err_cs["message"]
    assert err_cs["details"] == {
        "feature": "custom_sentences",
        "option": "access_custom_sentences",
        "effective": "read",
        "required": "read_action_edit",
    }

    # 3. Denied get_host_metrics when access_metrics=off -> structured error + logbook denial
    asyncio.run(agent.dispatch_rpc_and_reply(ws, ha_sess, _signed_frame("r-met-deny", "get_host_metrics", {})))  # type: ignore[arg-type]
    deny_met = sent_frames[-1]
    assert deny_met["ok"] is False
    err_met = deny_met["error"]
    assert err_met["code"] == ERR_PERMISSION_DENIED_LOCAL
    assert "Metryki hosta" in err_met["message"]
    assert "Wyłączone" in err_met["message"]
    assert "access_metrics" in err_met["message"]
    assert "Tylko odczyt" in err_met["message"]
    assert err_met["details"] == {
        "feature": "metrics",
        "option": "access_metrics",
        "effective": "off",
        "required": "read",
    }
    assert [m for m, _ in denials] == ["write_custom_sentences", "get_host_metrics"]
