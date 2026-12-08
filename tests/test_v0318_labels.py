"""v0.3.18: label registry writes follow the same policy as area writes."""

from __future__ import annotations

import pytest

from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator


@pytest.mark.parametrize("cmd", ["create", "update", "delete"])
def test_label_registry_write_needs_edit_level(cmd: str) -> None:
    payload = {"command_type": f"config/label_registry/{cmd}", "params": {"label_id": "x", "name": "X"}}
    LocalPolicyEvaluator({"access_entities": "read_action_edit"}).assert_allowed(
        "ws_command", payload, ["control_entities"]
    )
    with pytest.raises(LocalPolicyError):
        LocalPolicyEvaluator({"access_entities": "read_action"}).assert_allowed(
            "ws_command", payload, ["control_entities"]
        )
