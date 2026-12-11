"""0.3.24: pliki panel_*.yaml, zarządzany pakiet intent_script i packages w configuration.yaml."""

import pytest

from test_addon import ADDON_DIR  # noqa: F401  (rejestruje pakiet ha_panel_addon)
from ha_panel_addon import intent_scripts as its
from ha_panel_addon.custom_sentences import (
    CustomSentencesConflictError,
    CustomSentencesValidationError,
    validate_custom_sentences_yaml,
    validate_managed_file_name,
    write_custom_sentences_file,
)

GOOD = """intent_script:
  HAPanelKino:
    action:
      - action: light.turn_off
        target: {entity_id: [light.salon]}
      - action: media_player.turn_on
        target: {entity_id: media_player.tv}
    speech: {text: Miłego seansu}
"""


def test_panel_group_file_names_allowed():
    assert validate_managed_file_name("panel_oswietlenie.yaml") == "panel_oswietlenie.yaml"
    assert validate_managed_file_name("asystent_rolety.yaml") == "asystent_rolety.yaml"
    with pytest.raises(CustomSentencesValidationError):
        validate_managed_file_name("panel_../x.yaml")


@pytest.mark.parametrize("bad", [
    GOOD.replace("HAPanelKino", "Kino"),
    GOOD.replace("light.turn_off", "lock.unlock").replace("light.salon", "lock.drzwi"),
    GOOD.replace("light.salon", "switch.salon"),
    GOOD.replace("Miłego seansu", "'{{ states(\"x\") }}'"),
    GOOD.replace("target: {entity_id: [light.salon]}", "target: {area_id: salon}"),
    GOOD + "automation: []\n",
    "intent_script:\n  HAPanelX:\n    action: []\n",
])
def test_intent_script_validation_rejects(bad):
    with pytest.raises(CustomSentencesValidationError):
        its.validate_intent_scripts_yaml(bad)


def test_write_read_and_custom_sentences_use_only_defined_intents(tmp_path):
    (tmp_path / "configuration.yaml").write_text("default_config:\n", encoding="utf-8")
    cs = "language: pl\nintents:\n  HAPanelKino:\n    data:\n      - sentences: ['robimy kino']\n"
    with pytest.raises(CustomSentencesValidationError):  # intencja jeszcze nie zdefiniowana
        write_custom_sentences_file(tmp_path, content=cs, file_name="panel_sceny.yaml")
    res = its.write_intent_scripts(tmp_path, content=GOOD, expected_sha256="", backup_dir=tmp_path / "bak")
    assert res["exists"] and its.read_intent_scripts(tmp_path)["sha256"] == res["sha256"]
    write_custom_sentences_file(tmp_path, content=cs, file_name="panel_sceny.yaml")
    validate_custom_sentences_yaml(cs)  # kontrola polityki (bez plików) przyjmuje wzorzec HAPanel*
    with pytest.raises(CustomSentencesConflictError):
        its.write_intent_scripts(tmp_path, content=GOOD, expected_sha256="", backup_dir=tmp_path / "bak")
    its.write_intent_scripts(tmp_path, content="", expected_sha256=res["sha256"], remove_file=True, backup_dir=tmp_path / "bak")
    assert not its.read_intent_scripts(tmp_path)["exists"]
    assert (tmp_path / "bak" / "ha_panel_intents.yaml.bak").exists()


@pytest.mark.parametrize("config,expected_block", [
    ("default_config:\n", "homeassistant:  # HA Panel\n  packages: !include_dir_named packages  # HA Panel\n"),
    ("homeassistant:\n    name: Dom\n    unit_system: metric\nlogger:\n", "homeassistant:\n    packages: !include_dir_named packages  # HA Panel\n    name: Dom\n"),
])
def test_enable_and_disable_packages_roundtrip(tmp_path, config, expected_block):
    cfg = tmp_path / "configuration.yaml"
    cfg.write_bytes(config.encode("utf-8"))
    st = its.packages_status(tmp_path)
    assert not st["packages_enabled"] and st["packages_editable"]
    res = its.enable_packages(tmp_path, expected_sha256=st["config_sha256"], backup_dir=tmp_path / "bak")
    assert res["changed"] and res["packages_enabled"]
    assert expected_block in cfg.read_text(encoding="utf-8")
    its.disable_packages(tmp_path, expected_sha256=res["config_sha256"], backup_dir=tmp_path / "bak")
    assert cfg.read_text(encoding="utf-8").strip() == config.strip()


@pytest.mark.parametrize("config", [
    "homeassistant:\n  packages: !include_dir_merge_named pakiety\n",
    "homeassistant: !include ha.yaml\n",
])
def test_enable_packages_refuses_foreign_config(tmp_path, config):
    (tmp_path / "configuration.yaml").write_bytes(config.encode("utf-8"))
    st = its.packages_status(tmp_path)
    assert not st["packages_editable"]
    if not st["packages_enabled"]:
        with pytest.raises(CustomSentencesConflictError):
            its.enable_packages(tmp_path, expected_sha256=st["config_sha256"])
