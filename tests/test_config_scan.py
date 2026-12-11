from pathlib import Path

import pytest

from ha_panel_addon.config_scan import (
    ConfigScanError,
    find_entity_references,
    validate_scan_params,
)

EID = "switch.sw_piec_lazienka"


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_finds_yaml_template_and_storage_without_snippet(tmp_path):
    _w(tmp_path, "climate.yaml", f"- platform: generic_thermostat\n  heater: {EID}\n")
    _w(tmp_path, "template.yaml", f"state: \"{{{{ is_state('{EID}', 'on') }}}}\"\n")
    _w(tmp_path, "packages/p.yaml", f"entity_id: {EID}_2\n")  # inny ID, nie trafienie
    _w(tmp_path, "secrets.yaml", f"x: {EID}\n")
    _w(tmp_path, ".storage/lovelace.dashboard", f'{{"entity": "{EID}"}}\n')
    _w(tmp_path, ".storage/auth", f"{EID}\n")
    res = find_entity_references(tmp_path, EID)
    files = {f["file"]: f for f in res["files"]}
    assert set(files) == {"climate.yaml", "template.yaml", ".storage/lovelace.dashboard"}
    assert files["climate.yaml"]["hits"][0]["line"] == 2
    assert "heater" in files["climate.yaml"]["hits"][0]["text"]
    assert "text" not in files[".storage/lovelace.dashboard"]["hits"][0]
    assert res["total_hits"] == 3


def test_validate_params():
    assert validate_scan_params({"entity_id": " Switch.X_1 "}) == "switch.x_1"
    with pytest.raises(ConfigScanError):
        validate_scan_params({"entity_id": "../etc"})
    with pytest.raises(ConfigScanError):
        validate_scan_params({"entity_id": "a.b", "path": "/"})


def test_policy_requires_integrations_read():
    from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator

    with pytest.raises(LocalPolicyError):
        LocalPolicyEvaluator({"access_level_global": "read_action_edit"}).assert_allowed(
            "find_entity_references", {"entity_id": EID}
        )
    on = LocalPolicyEvaluator({"access_integrations": "read"})
    on.assert_allowed("find_entity_references", {"entity_id": EID})
    with pytest.raises(LocalPolicyError):
        on.assert_allowed("find_entity_references", {"entity_id": "../x"})
