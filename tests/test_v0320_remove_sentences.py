"""Tests for Add-on v0.3.20: remove_custom_sentences / restore_custom_sentences on user files."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_addon import ADDON_DIR, _ensure_aiohttp_stub
from ha_panel_addon.const import ADDON_VERSION
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator
from ha_panel_addon.custom_sentences import (
    CustomSentencesError,
    remove_custom_sentences_from_file,
    restore_custom_sentences_file,
)
from ha_panel_addon.state_store import CredentialsStore

_USER_YAML = (
    "language: pl\n"
    "# komentarz użytkownika\n"
    "intents:\n"
    "  HassTurnOn:\n"
    "    data:\n"
    "      - sentences:\n"
    '          - "włącz lampę"\n'
    '          - "zapal lampę"\n'
    "        slots:\n"
    "          name: lampa\n"
    "      - sentences:\n"
    '          - "włącz wentylator"\n'
    "  MojaIntencja:\n"
    "    data:\n"
    "      - sentences:\n"
    '          - "zrób coś"\n'
    "lists:\n"
    "  kolor:\n"
    "    values: [czerwony]\n"
)
_REL = "custom_sentences/pl/moje.yaml"
_ACTIONS = ["manage_automations"]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _setup(tmp_path: Path, rel: str = _REL, content: str = _USER_YAML) -> tuple[Path, Path]:
    cfg = tmp_path / "ha_config"
    target = cfg / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content.encode("utf-8"))
    return cfg, target


def test_v0320_version() -> None:
    assert ADDON_VERSION == "0.3.27"
    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == "0.3.27"
    assert "## 0.3.20" in (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")


def test_v0320_remove_happy_path_and_restore(tmp_path: Path) -> None:
    cfg, target = _setup(tmp_path)
    raw = target.read_bytes()
    res = remove_custom_sentences_from_file(
        cfg,
        file_path=_REL,
        expected_sha256=_sha(raw),
        remove=[
            {"intent": "HassTurnOn", "sentence": "włącz wentylator"},
            {"intent": "HassTurnOn", "sentence": "zapal lampę"},
            {"intent": "MojaIntencja", "sentence": "zrób coś"},
            {"intent": "MojaIntencja", "sentence": "zrób coś"},  # duplicate collapsed
        ],
    )
    new_raw = target.read_bytes()
    assert res == {
        "file_path": _REL,
        "sha256": _sha(new_raw),
        "previous_sha256": _sha(raw),
        "removed": 3,
        "backup": True,
    }
    doc = yaml.safe_load(new_raw.decode("utf-8"))
    assert doc["intents"] == {
        "HassTurnOn": {"data": [{"sentences": ["włącz lampę"], "slots": {"name": "lampa"}}]}
    }
    assert doc["lists"] == {"kolor": {"values": ["czerwony"]}}
    assert "włącz lampę" in new_raw.decode("utf-8")  # allow_unicode
    backup = target.parent / "moje.yaml.panel.bak"
    assert backup.read_bytes() == raw

    restored = restore_custom_sentences_file(cfg, file_path=_REL, expected_sha256=_sha(new_raw))
    assert restored == {"file_path": _REL, "sha256": _sha(raw)}
    assert target.read_bytes() == raw
    assert not backup.exists()

    with pytest.raises(CustomSentencesError) as e:
        restore_custom_sentences_file(cfg, file_path=_REL, expected_sha256=_sha(raw))
    assert e.value.code == "no_backup"


def test_v0320_remove_all_intents_and_subdir(tmp_path: Path) -> None:
    rel = "custom_sentences/pl/pokoj/a.yaml"
    content = 'language: pl\nintents:\n  HassTurnOff:\n    data:\n      - sentences: ["wyłącz"]\n'
    cfg, target = _setup(tmp_path, rel, content)
    remove_custom_sentences_from_file(
        cfg,
        file_path=rel,
        expected_sha256=_sha(target.read_bytes()),
        remove=[{"intent": "HassTurnOff", "sentence": "wyłącz"}],
    )
    assert yaml.safe_load(target.read_text(encoding="utf-8")) == {"language": "pl", "intents": {}}


def test_v0320_conflict_and_not_found_write_nothing(tmp_path: Path) -> None:
    cfg, target = _setup(tmp_path)
    raw = target.read_bytes()
    with pytest.raises(CustomSentencesError) as e:
        remove_custom_sentences_from_file(
            cfg, file_path=_REL, expected_sha256="0" * 64,
            remove=[{"intent": "HassTurnOn", "sentence": "włącz lampę"}],
        )
    assert e.value.code == "custom_sentences_conflict"
    with pytest.raises(CustomSentencesError) as e:
        remove_custom_sentences_from_file(
            cfg, file_path=_REL, expected_sha256=_sha(raw),
            remove=[
                {"intent": "HassTurnOn", "sentence": "włącz lampę"},
                {"intent": "HassTurnOn", "sentence": "nie ma takiego"},
            ],
        )
    assert e.value.code == "not_found"
    with pytest.raises(CustomSentencesError) as e:
        remove_custom_sentences_from_file(
            cfg, file_path="custom_sentences/pl/brak.yaml", expected_sha256=_sha(raw),
            remove=[{"intent": "HassTurnOn", "sentence": "x"}],
        )
    assert e.value.code == "not_found"
    assert target.read_bytes() == raw
    assert sorted(p.name for p in target.parent.iterdir()) == ["moje.yaml"]
    with pytest.raises(CustomSentencesError) as e:
        restore_custom_sentences_file(cfg, file_path=_REL, expected_sha256="1" * 64)
    assert e.value.code == "custom_sentences_conflict"


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("custom_sentences/pl/../../secrets.yaml", "invalid_params"),
        ("custom_sentences/pl/a/../moje.yaml", "invalid_params"),
        ("/config/custom_sentences/pl/moje.yaml", "invalid_params"),
        ("custom_sentences\\pl\\moje.yaml", "invalid_params"),
        ("custom_sentences/pl/moje.yml", "invalid_params"),
        ("custom_sentences/en/moje.yaml", "invalid_params"),
        ("custom_sentences/pl/a/b/moje.yaml", "invalid_params"),
        ("custom_sentences/pl/.ukryty.yaml", "invalid_params"),
        ("custom_sentences/pl/ha_panel.yaml", "managed_file"),
        (None, "invalid_params"),
    ],
)
def test_v0320_path_rejected(tmp_path: Path, path: Any, code: str) -> None:
    cfg, target = _setup(tmp_path)
    with pytest.raises(CustomSentencesError) as e:
        remove_custom_sentences_from_file(
            cfg, file_path=path, expected_sha256=_sha(target.read_bytes()),
            remove=[{"intent": "HassTurnOn", "sentence": "włącz lampę"}],
        )
    assert e.value.code == code


def test_v0320_symlinks_rejected(tmp_path: Path) -> None:
    cfg, target = _setup(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.yaml").write_text(_USER_YAML, encoding="utf-8")
    try:
        os.symlink(outside / "x.yaml", target.parent / "link.yaml")
        os.symlink(outside, target.parent / "subl", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not available")
    sha = _sha((outside / "x.yaml").read_bytes())
    for rel in ("custom_sentences/pl/link.yaml", "custom_sentences/pl/subl/x.yaml"):
        with pytest.raises(CustomSentencesError) as e:
            remove_custom_sentences_from_file(
                cfg, file_path=rel, expected_sha256=sha,
                remove=[{"intent": "HassTurnOn", "sentence": "włącz lampę"}],
            )
        assert e.value.code == "custom_sentences_security_error"
    assert (outside / "x.yaml").read_text(encoding="utf-8") == _USER_YAML


def test_v0320_policy_access_and_params() -> None:
    params = {
        "file_path": _REL,
        "expected_sha256": "0" * 64,
        "remove": [{"intent": "HassTurnOn", "sentence": "włącz lampę"}],
    }
    edit = LocalPolicyEvaluator({"access_custom_sentences": "read_action_edit"})
    edit.assert_allowed("remove_custom_sentences", params, _ACTIONS)
    edit.assert_allowed("restore_custom_sentences", {"file_path": _REL, "expected_sha256": "0" * 64}, _ACTIONS)
    for opts in ({"access_custom_sentences": "read"}, {"access_custom_sentences": "off"}):
        for method in ("remove_custom_sentences", "restore_custom_sentences"):
            with pytest.raises(LocalPolicyError):
                LocalPolicyEvaluator(opts).assert_allowed(method, params if method.startswith("remove") else {"file_path": _REL, "expected_sha256": "0" * 64}, _ACTIONS)
    with pytest.raises(LocalPolicyError) as e:
        edit.assert_allowed("remove_custom_sentences", params, [])
    assert e.value.code == "permission_denied"
    with pytest.raises(LocalPolicyError):
        edit.assert_allowed("remove_custom_sentences", {**params, "content": "x"}, _ACTIONS)
    with pytest.raises(LocalPolicyError) as e:
        edit.assert_allowed("remove_custom_sentences", {**params, "remove": []}, _ACTIONS)
    assert e.value.code == "invalid_params"
    with pytest.raises(LocalPolicyError) as e:
        edit.assert_allowed("remove_custom_sentences", {**params, "remove": [{"intent": "a"}]}, _ACTIONS)
    assert e.value.code == "invalid_params"
    with pytest.raises(LocalPolicyError) as e:
        edit.assert_allowed(
            "restore_custom_sentences",
            {"file_path": "custom_sentences/pl/ha_panel.yaml", "expected_sha256": "0" * 64},
            _ACTIONS,
        )
    assert e.value.code == "managed_file"


class _FakeBridge:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def call_service(self, _session: Any, domain: str, service: str, data: dict[str, Any]) -> None:
        self.calls.append((domain, service, data))


def test_v0320_tunnel_rpc_remove_restore_and_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.ha_bridge import HABridgeError
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    cfg, target = _setup(tmp_path)
    raw = target.read_bytes()
    bridge = _FakeBridge()
    agent = HAPanelAddonAgent(
        {"access_custom_sentences": "read_action_edit"},
        store=CredentialsStore(tmp_path / "creds.json"),
        bridge=bridge,  # type: ignore[arg-type]
        ha_config_dir=cfg,
    )
    res = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "remove_custom_sentences",
            {"file_path": _REL, "expected_sha256": _sha(raw),
             "remove": [{"intent": "HassTurnOn", "sentence": "zapal lampę"}]},
            _ACTIONS,
        )
    )
    assert res["removed"] == 1 and res["reloaded"] is True and res["backup"] is True
    assert bridge.calls == [("conversation", "reload", {"language": "pl"})]

    with pytest.raises(HABridgeError) as e:
        asyncio.run(
            agent.handle_rpc(
                SimpleNamespace(),  # type: ignore[arg-type]
                "restore_custom_sentences",
                {"file_path": _REL, "expected_sha256": _sha(raw)},
                _ACTIONS,
            )
        )
    assert e.value.code == "custom_sentences_conflict"

    res2 = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "restore_custom_sentences",
            {"file_path": _REL, "expected_sha256": res["sha256"]},
            _ACTIONS,
        )
    )
    assert res2["sha256"] == _sha(raw) and res2["reloaded"] is True
    assert target.read_bytes() == raw

    reader = HAPanelAddonAgent(
        {"access_custom_sentences": "read"},
        store=CredentialsStore(tmp_path / "creds2.json"),
        bridge=bridge,  # type: ignore[arg-type]
        ha_config_dir=cfg,
    )
    with pytest.raises(LocalPolicyError):
        asyncio.run(
            reader.handle_rpc(
                SimpleNamespace(),  # type: ignore[arg-type]
                "remove_custom_sentences",
                {"file_path": _REL, "expected_sha256": _sha(raw),
                 "remove": [{"intent": "HassTurnOn", "sentence": "zapal lampę"}]},
                _ACTIONS,
            )
        )
    assert target.read_bytes() == raw


def test_remove_keeps_comments_and_layout(tmp_path: Path) -> None:
    content = (
        "# nagłówek\n"
        "language: pl\n"
        "intents:\n"
        "\n"
        "  # przenoszona\n"
        "  HassTurnOn:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "włącz a"   # zostaje\n'
        '          - "włącz b"\n'
        "      - sentences: ['włącz c', 'włącz d']  # lista w linii\n"
        "      -\n"
        '        sentences: ["włącz e"]\n'
        "\n"
        "  # o temperaturze\n"
        "  HassClimateGetTemperature:\n"
        "    data:\n"
        "      - sentences:\n"
        '          - "ile stopni"   # wyjątek\n'
        "\n"
        "  HassTurnOff:\n"
        "    data:\n"
        '      - sentences: ["wyłącz"]\n'
        "# koniec\n"
    )
    cfg, target = _setup(tmp_path, content=content)
    remove_custom_sentences_from_file(
        cfg,
        file_path=_REL,
        expected_sha256=_sha(target.read_bytes()),
        remove=[{"intent": "HassTurnOn", "sentence": s} for s in ("włącz b", "włącz c", "włącz e")]
        + [{"intent": "HassTurnOff", "sentence": "wyłącz"}],
    )
    expected = content
    for old, new in (
        ('          - "włącz b"\n', ""),
        ("['włącz c', 'włącz d']", "['włącz d']"),
        ('      -\n        sentences: ["włącz e"]\n', ""),
        ('  HassTurnOff:\n    data:\n      - sentences: ["wyłącz"]\n', ""),
    ):
        expected = expected.replace(old, new)
    assert target.read_bytes().decode("utf-8") == expected
