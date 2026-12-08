"""Tests for Add-on v0.3.21: managed custom_sentences files `asystent_<grupa>.yaml`."""

from __future__ import annotations

from pathlib import Path

import pytest

from test_addon import _ensure_aiohttp_stub  # noqa: F401
from ha_panel_addon.custom_sentences import (
    CustomSentencesValidationError,
    read_custom_sentences_file,
    validate_managed_file_name,
    write_custom_sentences_file,
)

_YAML = "language: pl\nintents:\n  HassTurnOn:\n    data:\n      - sentences:\n          - \"(włącz|zapal) {name}\"\n"


def test_managed_file_names() -> None:
    assert validate_managed_file_name(None) == "ha_panel.yaml"
    assert validate_managed_file_name("asystent_sterowanie.yaml") == "asystent_sterowanie.yaml"
    for bad in ("../x.yaml", "asystent_.yaml", "Asystent_a.yaml", "inny.yaml", "asystent_a/b.yaml", "asystent_a.yml", 5):
        with pytest.raises(CustomSentencesValidationError):
            validate_managed_file_name(bad)


def test_write_and_read_group_file(tmp_path: Path) -> None:
    res = write_custom_sentences_file(tmp_path, content=_YAML, expected_sha256="", file_name="asystent_sterowanie.yaml")
    assert res["file_path"] == "custom_sentences/pl/asystent_sterowanie.yaml"
    assert (tmp_path / "custom_sentences" / "pl" / "asystent_sterowanie.yaml").read_text(encoding="utf-8") == _YAML
    assert not (tmp_path / "custom_sentences" / "pl" / "ha_panel.yaml").exists()
    data = read_custom_sentences_file(tmp_path, file_name="asystent_sterowanie.yaml")
    assert data["exists"] and data["sha256"] == res["sha256"]
    assert read_custom_sentences_file(tmp_path)["exists"] is False  # ha_panel.yaml osobno
    write_custom_sentences_file(
        tmp_path, content="", remove_file=True, expected_sha256=res["sha256"], file_name="asystent_sterowanie.yaml"
    )
    assert (tmp_path / "custom_sentences" / "pl" / "asystent_sterowanie.yaml.bak").exists()
