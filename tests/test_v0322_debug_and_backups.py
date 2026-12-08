"""Tests for Add-on v0.3.22: `conversation/agent/homeassistant/debug` and backups outside HA config."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_addon import ADDON_DIR, _ensure_aiohttp_stub
from ha_panel_addon.const import ADDON_VERSION
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator, validate_ws_command_params
from ha_panel_addon.custom_sentences import (
    remove_custom_sentences_from_file,
    restore_custom_sentences_file,
    write_custom_sentences_file,
)
from ha_panel_addon.state_store import CredentialsStore

_DEBUG = "conversation/agent/homeassistant/debug"
_REL = "custom_sentences/pl/moje.yaml"
_USER_YAML = (
    "language: pl\nintents:\n  HassTurnOn:\n    data:\n      - sentences:\n"
    '          - "włącz lampę"\n          - "zapal lampę"\n'
)
_MANAGED = "language: pl\nintents:\n  HassTurnOn:\n    data:\n      - sentences:\n          - \"(włącz|zapal) {name}\"\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _setup(tmp_path: Path) -> tuple[Path, Path]:
    cfg = tmp_path / "ha_config"
    target = cfg / _REL
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_USER_YAML.encode("utf-8"))
    return cfg, target


def test_v0322_version() -> None:
    assert ADDON_VERSION == "0.3.23"
    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == "0.3.23"
    assert "## 0.3.22" in (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")


def test_debug_params_validated() -> None:
    assert validate_ws_command_params(_DEBUG, {"sentences": ["włącz lampę"], "language": "pl"}) == {
        "sentences": ["włącz lampę"],
        "language": "pl",
    }
    assert validate_ws_command_params(_DEBUG, {"sentences": ["a"]})["language"] == "pl"
    for bad in (
        {},
        {"sentences": []},
        {"sentences": "włącz"},
        {"sentences": ["x" * 301]},
        {"sentences": ["ok\x00"]},
        {"sentences": ["a"] * 51},
        {"sentences": ["a"], "language": "../pl"},
        {"sentences": ["a"], "agent_id": "x"},
    ):
        with pytest.raises(ValueError):
            validate_ws_command_params(_DEBUG, bad)


def test_debug_is_read_level() -> None:
    ro = LocalPolicyEvaluator({"read_only_mode": True, "allow_service_calls": False})
    ro.assert_allowed("ws_command", {"command_type": _DEBUG, "params": {"sentences": ["włącz lampę"], "language": "pl"}})
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("ws_command", {"command_type": _DEBUG, "params": {"sentences": []}})


def test_remove_backup_in_data_dir_and_restore(tmp_path: Path) -> None:
    cfg, target = _setup(tmp_path)
    raw = target.read_bytes()
    legacy = target.parent / "moje.yaml.panel.bak"
    legacy.write_bytes(b"stara kopia 0.3.20\n")
    bak_dir = tmp_path / "data" / "custom_sentences_backups"
    remove_custom_sentences_from_file(
        cfg, file_path=_REL, expected_sha256=_sha(raw),
        remove=[{"intent": "HassTurnOn", "sentence": "zapal lampę"}], backup_dir=bak_dir,
    )
    assert (bak_dir / "moje.yaml.panel.bak").read_bytes() == raw
    assert not legacy.exists()  # nic nie zostaje w custom_sentences
    assert sorted(p.name for p in target.parent.iterdir()) == ["moje.yaml"]
    restore_custom_sentences_file(cfg, file_path=_REL, expected_sha256=_sha(target.read_bytes()), backup_dir=bak_dir)
    assert target.read_bytes() == raw
    assert not (bak_dir / "moje.yaml.panel.bak").exists()


def test_restore_falls_back_to_legacy_backup(tmp_path: Path) -> None:
    cfg, target = _setup(tmp_path)
    raw = target.read_bytes()
    remove_custom_sentences_from_file(  # 0.3.20: kopia obok pliku
        cfg, file_path=_REL, expected_sha256=_sha(raw), remove=[{"intent": "HassTurnOn", "sentence": "zapal lampę"}]
    )
    legacy = target.parent / "moje.yaml.panel.bak"
    assert legacy.exists()
    restore_custom_sentences_file(
        cfg, file_path=_REL, expected_sha256=_sha(target.read_bytes()), backup_dir=tmp_path / "data" / "b"
    )
    assert target.read_bytes() == raw and not legacy.exists()


def test_managed_write_backup_in_data_dir(tmp_path: Path) -> None:
    bak_dir = tmp_path / "data" / "custom_sentences_backups"
    res = write_custom_sentences_file(tmp_path, content=_MANAGED, expected_sha256="", backup_dir=bak_dir)
    write_custom_sentences_file(
        tmp_path, content="", remove_file=True, expected_sha256=res["sha256"], backup_dir=bak_dir
    )
    assert (bak_dir / "ha_panel.yaml.bak").read_text(encoding="utf-8") == _MANAGED
    assert list((tmp_path / "custom_sentences" / "pl").iterdir()) == []


class _FakeBridge:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def call_service(self, _session: Any, domain: str, service: str, data: dict[str, Any]) -> None:
        self.calls.append((domain, service, data))


def test_agent_uses_data_dir_next_to_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    cfg, target = _setup(tmp_path)
    raw = target.read_bytes()
    agent = HAPanelAddonAgent(
        {"access_custom_sentences": "read_action_edit"},
        store=CredentialsStore(tmp_path / "data" / "creds.json"),
        bridge=_FakeBridge(),  # type: ignore[arg-type]
        ha_config_dir=cfg,
    )
    asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "remove_custom_sentences",
            {"file_path": _REL, "expected_sha256": _sha(raw),
             "remove": [{"intent": "HassTurnOn", "sentence": "zapal lampę"}]},
            ["manage_automations"],
        )
    )
    assert (tmp_path / "data" / "custom_sentences_backups" / "moje.yaml.panel.bak").read_bytes() == raw
    assert not (target.parent / "moje.yaml.panel.bak").exists()
