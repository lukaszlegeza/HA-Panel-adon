"""v0.3.14: install custom integrations from GitHub zips (zip-slip safe) and the access switch."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator
from ha_panel_addon.integrations_installer import (
    IntegrationInstallError,
    install_from_zip,
    list_installed,
    validate_install_params,
)


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


MANIFEST = json.dumps({"domain": "foo", "name": "Foo", "version": "1.2.3"})


def test_install_and_replace(tmp_path) -> None:
    blob = _zip({"repo-main/custom_components/foo/manifest.json": MANIFEST, "repo-main/custom_components/foo/__init__.py": "x=1"})
    res = install_from_zip(blob, tmp_path, domain=None, source={"repo": "o/r"})
    assert res["domain"] == "foo" and res["version"] == "1.2.3" and res["restart_required"] and not res["replaced"]
    assert (tmp_path / "custom_components/foo/__init__.py").read_text() == "x=1"
    assert install_from_zip(blob, tmp_path, domain="foo", source={})["replaced"] is True
    assert list_installed(tmp_path)[0]["domain"] == "foo"
    assert not any(p.name.startswith(".ha_panel") for p in (tmp_path / "custom_components").iterdir())


def test_rejects_bad_archives(tmp_path) -> None:
    with pytest.raises(IntegrationInstallError):
        install_from_zip(_zip({"a.txt": "x"}), tmp_path, domain=None, source={})
    with pytest.raises(IntegrationInstallError):
        install_from_zip(b"nope", tmp_path, domain=None, source={})
    two = _zip({"r/custom_components/a/manifest.json": "{}", "r/custom_components/b/manifest.json": "{}"})
    with pytest.raises(IntegrationInstallError):
        install_from_zip(two, tmp_path, domain=None, source={})
    evil = _zip({"r/custom_components/foo/manifest.json": MANIFEST, "r/custom_components/foo/../../../x.py": "bad"})
    with pytest.raises(IntegrationInstallError):
        install_from_zip(evil, tmp_path, domain="foo", source={})
    assert not (tmp_path / "x.py").exists()


def test_validate_params() -> None:
    ok = validate_install_params({"repo": "https://github.com/user/my-integ", "ref": "v1.0"})
    assert ok["owner"] == "user" and ok["repo"] == "my-integ"
    assert validate_install_params({"repo": "user/repo.name"})["ref"] is None
    for bad in ({"repo": "https://evil.com/u/r"}, {"repo": "u/r", "ref": "../x"}, {"repo": "u/r", "x": 1}, {"repo": 5}, {"repo": "u/r", "domain": "A/b"}):
        with pytest.raises(IntegrationInstallError):
            validate_install_params(bad)


def test_access_switch_default_off() -> None:
    rpc = {"repo": "user/repo"}
    off = LocalPolicyEvaluator({"access_level_global": "read_action_edit"})
    with pytest.raises(LocalPolicyError):
        off.assert_allowed("list_custom_integrations", {})
    on = LocalPolicyEvaluator({"access_integrations": "read_action_edit"})
    on.assert_allowed("list_custom_integrations", {})
    on.assert_allowed("install_custom_integration", rpc, allowed_actions={"install_updates"})
    ro = LocalPolicyEvaluator({"access_integrations": "read"})
    ro.assert_allowed("list_custom_integrations", {})
    with pytest.raises(LocalPolicyError):
        ro.assert_allowed("install_custom_integration", rpc, allowed_actions={"install_updates"})
