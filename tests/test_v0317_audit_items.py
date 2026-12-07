"""v0.3.17: audit O3, O5, O7 (O19 is a heartbeat field, covered by the panel's policy sync)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator
from ha_panel_addon.ingress import build_public_access_state
from ha_panel_addon.integrations_installer import install_from_zip, invalid_allowed_repos


def test_o3_config_entries_update_requires_manage_integrations() -> None:
    pol = LocalPolicyEvaluator({"access_entities": "read_action_edit"})
    with pytest.raises(LocalPolicyError):
        pol.assert_allowed(
            "ws_command", {"command_type": "config_entries/update", "params": {"entry_id": "e1"}}, ["control_entities"]
        )
    pol.assert_allowed(
        "ws_command", {"command_type": "config_entries/update", "params": {"entry_id": "e1"}}, ["manage_integrations"]
    )


def test_o5_source_file_records_archive_sha256(tmp_path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("r-main/custom_components/foo/manifest.json", json.dumps({"domain": "foo", "name": "Foo"}))
    blob = buf.getvalue()
    install_from_zip(blob, tmp_path, domain=None, source={"repo": "o/r", "ref": "v1.0.0"})
    src = json.loads((tmp_path / "custom_components/foo/.ha_panel_source.json").read_text(encoding="utf-8"))
    assert src["archive_sha256"] == hashlib.sha256(blob).hexdigest()
    assert src["ref"] == "v1.0.0"


def test_o7_invalid_allowed_repos_reported_in_ingress_state() -> None:
    assert invalid_allowed_repos(["hacs/integration", "zly wpis", "https://x"]) == ["zly wpis", "https://x"]
    assert invalid_allowed_repos("nie-lista") == ["nie-lista"]
    assert invalid_allowed_repos(None) == []
    state = build_public_access_state({"integrations_allowed_repos": ["hacs/integration", "zly wpis"]})
    assert state["integrations_allowed_repos"] == ["hacs/integration"]
    assert state["integrations_invalid_repos"] == ["zly wpis"]
