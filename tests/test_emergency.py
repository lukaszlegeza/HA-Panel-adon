"""v0.3.13: emergency access switch and the fixed action list."""

from __future__ import annotations

import pytest

from test_addon import _ensure_aiohttp_stub  # noqa: F401
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator
from ha_panel_addon.emergency import validate_emergency_params
from ha_panel_addon.ingress import INGRESS_ACCESS_SCHEMA, build_public_access_state, validate_access_options_payload


def _check(options: dict, params: dict) -> None:
    LocalPolicyEvaluator(options).assert_allowed("emergency", params, ["emergency"])


def test_off_by_default_and_never_follows_global() -> None:
    for opts in ({}, {"access_level_global": "read_action_edit"}, {"access_emergency": "global"}):
        with pytest.raises(LocalPolicyError):
            _check(opts, {"action": "core_restart"})


def test_on_allows_only_the_fixed_list() -> None:
    on = {"access_emergency": "read_action"}
    _check(on, {"action": "core_restart"})
    _check(on, {"action": "logs", "source": "host"})
    _check(on, {"action": "delete_entry", "entry_id": "01ABCDEFGHJK"})
    for bad in (
        {"action": "shell"},
        {"action": "logs", "source": "../x"},
        {"action": "delete_entry", "entry_id": "../../x"},
        {"action": "core_restart", "path": "addons/x/uninstall"},
    ):
        with pytest.raises(LocalPolicyError):
            _check(on, bad)
    with pytest.raises(LocalPolicyError):  # panel must also grant the action
        LocalPolicyEvaluator(on).assert_allowed("emergency", {"action": "core_check"}, ["view_logs"])


def test_ingress_switch_has_no_global_choice() -> None:
    assert INGRESS_ACCESS_SCHEMA["access_emergency"] == ("off", "read_action")
    assert validate_access_options_payload({"access_emergency": "read_action"}) == {"access_emergency": "read_action"}
    with pytest.raises(ValueError):
        validate_access_options_payload({"access_emergency": "global"})
    feat = next(f for f in build_public_access_state({})["features"] if f["feature"] == "emergency")
    assert feat["follows_global"] is False and feat["effective"] == "off"


def test_validate_params() -> None:
    assert validate_emergency_params({"action": "list_entries"}) == {"action": "list_entries"}
