"""Tests for Add-on v0.3.15: custom_templates/*_pl.jinja listing, validation, atomic writes, and policy."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_addon import ADDON_DIR, ADDON_REPO_ROOT, _ensure_aiohttp_stub
from ha_panel_addon.const import ADDON_VERSION, ERR_PERMISSION_DENIED_LOCAL
from ha_panel_addon.crypto import LocalPolicyError, LocalPolicyEvaluator
from ha_panel_addon.custom_templates import (
    LIST_MAX_TEMPLATES,
    MAX_CUSTOM_TEMPLATE_BYTES,
    CustomTemplatesConflictError,
    CustomTemplatesSecurityError,
    CustomTemplatesValidationError,
    list_custom_templates_files,
    validate_custom_template_content,
    validate_custom_template_name,
    write_custom_template_file,
)
from ha_panel_addon.ingress import build_public_access_state
from ha_panel_addon.state_store import CredentialsStore

_VALID_MACRO_V1 = (
    "{# Makra liczb po polsku #}\n"
    "{% macro slownie(n) %}\n"
    "  {% set val = n | int %}\n"
    "  {% if val == 1 %}jeden{% else %}{{ val }}{% endif %}\n"
    "{% endmacro %}\n"
)

_VALID_MACRO_V2 = (
    "{# Wersja 2 z odczytem encji wewnątrz makra #}\n"
    "{% macro slownie(n) -%}{{ n }}{%- endmacro %}\n\n"
    "{% macro temperatura_slownie(entity_id) %}\n"
    "  {% set t = states(entity_id) %}\n"
    "  {% set unit = state_attr(entity_id, 'unit_of_measurement') %}\n"
    "  {{ slownie(t) }} {{ unit }}\n"
    "{% endmacro %}\n"
)


def test_v0315_manifest_requirements_docs_ingress_and_changelog() -> None:
    assert ADDON_VERSION == "0.3.20"
    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == "0.3.20"

    reqs = (ADDON_DIR / "requirements.txt").read_text(encoding="utf-8")
    assert "Jinja2" in reqs

    changelog = (ADDON_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 0.3.15" in changelog
    assert "list_custom_templates" in changelog
    assert "write_custom_template" in changelog
    assert "reload_custom_templates" in changelog

    docs = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    assert "list_custom_templates" in docs
    assert "write_custom_template" in docs
    assert "custom_templates/*_pl.jinja" in docs

    readme = (ADDON_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "custom_templates/*_pl.jinja" in readme
    assert "list_custom_templates" in readme
    assert "write_custom_template" in readme

    ingress_state = build_public_access_state({})
    cs_feat = next(f for f in ingress_state["features"] if f["feature"] == "custom_sentences")
    assert "custom_templates" in cs_feat["description"]


def test_v0315_name_and_content_validation() -> None:
    # Valid filenames
    for good_name in (
        "liczby_pl.jinja",
        "a_pl.jinja",
        "mapa_salon_01_pl.jinja",
        f"{'a' * 40}_pl.jinja",
    ):
        assert validate_custom_template_name(good_name) == good_name

    # Invalid filenames (regex, traversal, path separators, length, newline, non-string)
    for bad_name in (
        None,
        123,
        "",
        "_pl.jinja",
        "Liczby_pl.jinja",
        "liczby_en.jinja",
        "liczby.jinja",
        "liczby_pl.yaml",
        "liczby-pl_pl.jinja",
        f"{'a' * 41}_pl.jinja",
        "../liczby_pl.jinja",
        "..\\liczby_pl.jinja",
        "sub/liczby_pl.jinja",
        "liczby_pl.jinja/..",
        "a..b_pl.jinja",
        "liczby_pl.jinja\n",
        "liczby_pl.jinja\x00",
    ):
        with pytest.raises(CustomTemplatesValidationError):
            validate_custom_template_name(bad_name)

    # Valid macro content (comments, tabs/newlines/CRLF, states/state_attr inside macro)
    assert validate_custom_template_content(_VALID_MACRO_V1) == _VALID_MACRO_V1
    assert validate_custom_template_content(_VALID_MACRO_V2) == _VALID_MACRO_V2
    crlf_macro = "{# ok #}\r\n\t{% macro a() %}ok{% endmacro %}\r\n"
    assert validate_custom_template_content(crlf_macro) == crlf_macro

    # Invalid contents: empty, NUL, control chars, oversized, syntax error, top-level non-macro, forbidden words
    oversized = "{% macro big() %}\n" + ("a" * (MAX_CUSTOM_TEMPLATE_BYTES + 10)) + "\n{% endmacro %}\n"
    invalid_contents: list[Any] = [
        None,
        123,
        "",
        "   \n\t\r\n  ",
        "{% macro a() %}ok\x00{% endmacro %}",
        "{% macro a() %}ok\x07{% endmacro %}",
        "{% macro a() %}ok\x1b{% endmacro %}",
        "{% macro a() %}ok\x7f{% endmacro %}",
        oversized,
        "{% macro broken( %}oops{% endmacro %}",
        # Content outside macro (plain text, expression, whitespace expression, set, import, if)
        "tekst poza makrem\n{% macro a() %}ok{% endmacro %}",
        "{{ 1 + 1 }}\n{% macro a() %}ok{% endmacro %}",
        "{{ '   ' }}\n{% macro a() %}ok{% endmacro %}",
        "{% set x = 1 %}\n{% macro a() %}{{ x }}{% endmacro %}",
        "{% import 'other_pl.jinja' as o %}\n{% macro a() %}ok{% endmacro %}",
        "{% from 'other_pl.jinja' import x %}\n{% macro a() %}ok{% endmacro %}",
        "{% if true %}{% macro a() %}ok{% endmacro %}{% endif %}",
        # Forbidden words anywhere in file (secrets, __, config.)
        "{% macro a() %}{{ secrets }}{% endmacro %}",
        "{# SECRETS leak #}\n{% macro a() %}ok{% endmacro %}",
        "{% macro a() %}{{ ''.__class__ }}{% endmacro %}",
        "{% macro a() %}{{ foo__bar }}{% endmacro %}",
        "{% macro a() %}{{ config.components }}{% endmacro %}",
        "{# CONFIG.yaml #}\n{% macro a() %}ok{% endmacro %}",
    ]
    for bad_content in invalid_contents:
        with pytest.raises(CustomTemplatesValidationError):
            validate_custom_template_content(bad_content)


def test_v0315_list_custom_templates_non_recursive_filters_symlinks_and_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ha_cfg = tmp_path / "ha_config"
    ha_cfg.mkdir()

    # Missing custom_templates/ returns empty without creating directory
    empty = list_custom_templates_files(ha_cfg)
    assert empty == {"files": [], "truncated": False}
    assert not (ha_cfg / "custom_templates").exists()

    tpl_dir = ha_cfg / "custom_templates"
    tpl_dir.mkdir()
    sub_dir = tpl_dir / "nested"
    sub_dir.mkdir()

    # Files that SHOULD be returned
    (tpl_dir / "b_pl.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    (tpl_dir / "a_pl.jinja").write_text(_VALID_MACRO_V2, encoding="utf-8")

    # Files that MUST be ignored (subdirectory, wrong name, dir with matching name, oversized, bad UTF-8)
    (sub_dir / "nested_pl.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    (tpl_dir / "ignored_en.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    (tpl_dir / "README.md").write_text("hi", encoding="utf-8")
    (tpl_dir / "dir_pl.jinja").mkdir()
    (tpl_dir / "too_big_pl.jinja").write_bytes(b"a" * (MAX_CUSTOM_TEMPLATE_BYTES + 1))
    (tpl_dir / "bad_utf8_pl.jinja").write_bytes(b"\xff\xfe\x00\x80")

    # Outside secret file + symlink (real if OS allows, plus mocked symlink & escape test below)
    outside = tmp_path / "outside_secret.jinja"
    outside.write_text("secret_leak", encoding="utf-8")
    try:
        os.symlink(outside, tpl_dir / "sym_real_pl.jinja")
    except (OSError, NotImplementedError):
        pass

    res = list_custom_templates_files(ha_cfg)
    assert res["truncated"] is False
    assert [f["name"] for f in res["files"]] == ["a_pl.jinja", "b_pl.jinja"]
    for item in res["files"]:
        assert set(item.keys()) == {"name", "size", "sha256", "content"}
        raw = item["content"].encode("utf-8")
        assert item["size"] == len(raw)
        assert item["sha256"] == hashlib.sha256(raw).hexdigest()

    # Mocked symlink & realpath escape are never followed/returned
    (tpl_dir / "mock_sym_pl.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    (tpl_dir / "mock_esc_pl.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    orig_islink = os.path.islink
    orig_realpath = os.path.realpath

    monkeypatch.setattr(
        os.path,
        "islink",
        lambda p: True if Path(p).name == "mock_sym_pl.jinja" else orig_islink(p),
    )
    monkeypatch.setattr(
        os.path,
        "realpath",
        lambda p: str(tmp_path / "escaped.jinja") if Path(p).name == "mock_esc_pl.jinja" else orig_realpath(p),
    )
    res_sec = list_custom_templates_files(ha_cfg)
    assert [f["name"] for f in res_sec["files"]] == ["a_pl.jinja", "b_pl.jinja"]
    monkeypatch.undo()

    # Max 20 files limit -> truncated=True when 21st valid file exists
    lim_cfg = tmp_path / "ha_lim"
    lim_dir = lim_cfg / "custom_templates"
    lim_dir.mkdir(parents=True)
    for idx in range(LIST_MAX_TEMPLATES):
        (lim_dir / f"f_{idx:02d}_pl.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    res_exact = list_custom_templates_files(lim_cfg)
    assert len(res_exact["files"]) == LIST_MAX_TEMPLATES
    assert res_exact["truncated"] is False

    (lim_dir / "f_99_pl.jinja").write_text(_VALID_MACRO_V1, encoding="utf-8")
    res_over = list_custom_templates_files(lim_cfg)
    assert len(res_over["files"]) == LIST_MAX_TEMPLATES
    assert res_over["truncated"] is True


def test_v0315_write_conflict_force_remove_atomic_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ha_cfg = tmp_path / "ha_cfg"
    ha_cfg.mkdir()
    secrets_file = ha_cfg / "secrets.yaml"
    secrets_file.write_text("token: KEEP_ME\n", encoding="utf-8")

    # Conflict when expecting an existing file that does not exist (must NOT create custom_templates/)
    fake_sha = "0" * 64
    with pytest.raises(CustomTemplatesConflictError):
        write_custom_template_file(
            ha_cfg,
            name="liczby_pl.jinja",
            content=_VALID_MACRO_V1,
            expected_sha256=fake_sha,
        )
    assert not (ha_cfg / "custom_templates").exists()

    # First write creates custom_templates/ and writes atomically via os.replace
    replace_calls: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def _spy_replace(src: Any, dst: Any) -> None:
        replace_calls.append((Path(src), Path(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _spy_replace)
    w1 = write_custom_template_file(
        ha_cfg,
        name="liczby_pl.jinja",
        content=_VALID_MACRO_V1,
        expected_sha256=None,
    )
    assert w1["written"] is True
    assert w1["removed"] is False
    assert w1["sha256"] == hashlib.sha256(_VALID_MACRO_V1.encode("utf-8")).hexdigest()
    target = ha_cfg / "custom_templates" / "liczby_pl.jinja"
    assert target.read_text(encoding="utf-8") == _VALID_MACRO_V1
    assert len(replace_calls) == 1
    assert replace_calls[0][1] == target
    assert not list((ha_cfg / "custom_templates").glob("*.tmp.*"))
    monkeypatch.setattr(os, "replace", real_replace)

    # Conflict: file now exists and expected_sha256=None with force=False
    with pytest.raises(CustomTemplatesConflictError):
        write_custom_template_file(
            ha_cfg,
            name="liczby_pl.jinja",
            content=_VALID_MACRO_V2,
            expected_sha256=None,
            force=False,
        )

    # Conflict: stale/wrong expected_sha256
    with pytest.raises(CustomTemplatesConflictError):
        write_custom_template_file(
            ha_cfg,
            name="liczby_pl.jinja",
            content=_VALID_MACRO_V2,
            expected_sha256=fake_sha,
            force=False,
        )
    assert target.read_text(encoding="utf-8") == _VALID_MACRO_V1

    # Valid update with matching expected_sha256
    w2 = write_custom_template_file(
        ha_cfg,
        name="liczby_pl.jinja",
        content=_VALID_MACRO_V2,
        expected_sha256=w1["sha256"],
    )
    assert w2["written"] is True
    assert w2["removed"] is False
    assert w2["sha256"] == hashlib.sha256(_VALID_MACRO_V2.encode("utf-8")).hexdigest()
    assert target.read_text(encoding="utf-8") == _VALID_MACRO_V2

    # Force overwrite with expected_sha256=None succeeds
    w3 = write_custom_template_file(
        ha_cfg,
        name="liczby_pl.jinja",
        content=_VALID_MACRO_V1,
        expected_sha256=None,
        force=True,
    )
    assert w3["written"] is True
    assert w3["sha256"] == w1["sha256"]

    # Remove validation: non-empty content rejected
    with pytest.raises(CustomTemplatesValidationError):
        write_custom_template_file(
            ha_cfg,
            name="liczby_pl.jinja",
            content=_VALID_MACRO_V1,
            remove_file=True,
            force=True,
        )

    # Remove conflict: missing expected_sha256 without force, or wrong sha256
    with pytest.raises(CustomTemplatesConflictError):
        write_custom_template_file(
            ha_cfg,
            name="liczby_pl.jinja",
            content="",
            expected_sha256=None,
            remove_file=True,
            force=False,
        )
    with pytest.raises(CustomTemplatesConflictError):
        write_custom_template_file(
            ha_cfg,
            name="liczby_pl.jinja",
            content="",
            expected_sha256=fake_sha,
            remove_file=True,
            force=False,
        )

    # Remove with matching expected_sha256 succeeds
    rm1 = write_custom_template_file(
        ha_cfg,
        name="liczby_pl.jinja",
        content="",
        expected_sha256=w3["sha256"],
        remove_file=True,
    )
    assert rm1 == {"sha256": None, "written": False, "removed": True}
    assert not target.exists()

    # Removing already absent file returns removed=False
    rm_absent = write_custom_template_file(
        ha_cfg,
        name="liczby_pl.jinja",
        content="",
        expected_sha256=None,
        remove_file=True,
    )
    assert rm_absent == {"sha256": None, "written": False, "removed": False}

    # Symlink refusal on custom_templates dir and target file
    write_custom_template_file(ha_cfg, name="liczby_pl.jinja", content=_VALID_MACRO_V1)
    for bad_path in (ha_cfg / "custom_templates", ha_cfg / "custom_templates" / "liczby_pl.jinja"):
        monkeypatch.setattr(os.path, "islink", lambda p, bp=bad_path: Path(p) == bp)
        with pytest.raises(CustomTemplatesSecurityError, match="symlink"):
            write_custom_template_file(ha_cfg, name="liczby_pl.jinja", content=_VALID_MACRO_V2, force=True)
    monkeypatch.undo()

    # Real OS symlink target refusal (if OS permits creating symlinks)
    outside_target = tmp_path / "outside_write.jinja"
    outside_target.write_text("untouched", encoding="utf-8")
    try:
        os.symlink(outside_target, ha_cfg / "custom_templates" / "sym_target_pl.jinja")
    except (OSError, NotImplementedError):
        pass
    else:
        with pytest.raises(CustomTemplatesSecurityError, match="symlink"):
            write_custom_template_file(
                ha_cfg,
                name="sym_target_pl.jinja",
                content=_VALID_MACRO_V1,
                force=True,
            )
        assert outside_target.read_text(encoding="utf-8") == "untouched"

    assert secrets_file.read_text(encoding="utf-8") == "token: KEEP_ME\n"


def test_v0315_policy_and_tunnel_agent_rpc_reload_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_aiohttp_stub(monkeypatch)
    from ha_panel_addon.tunnel_agent import HAPanelAddonAgent

    # 1. Policy levels: off -> denies read & write; read -> allows list, denies write; read_action_edit -> allows write with manage_automations
    p_off = LocalPolicyEvaluator({"access_custom_sentences": "off"})
    p_read = LocalPolicyEvaluator({"access_custom_sentences": "read"})
    p_edit = LocalPolicyEvaluator({"access_custom_sentences": "read_action_edit"})

    with pytest.raises(LocalPolicyError) as e_off:
        p_off.assert_allowed("list_custom_templates", {}, ["manage_automations"])
    assert e_off.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert e_off.value.details == {
        "feature": "custom_sentences",
        "option": "access_custom_sentences",
        "effective": "off",
        "required": "read",
    }

    p_read.assert_allowed("list_custom_templates", {}, [])
    with pytest.raises(LocalPolicyError):
        p_read.assert_allowed("list_custom_templates", {"path": "../secrets.yaml"}, [])

    write_payload = {"name": "liczby_pl.jinja", "content": _VALID_MACRO_V1}
    with pytest.raises(LocalPolicyError) as e_read:
        p_read.assert_allowed("write_custom_template", write_payload, ["manage_automations"])
    assert e_read.value.code == ERR_PERMISSION_DENIED_LOCAL
    assert e_read.value.details == {
        "feature": "custom_sentences",
        "option": "access_custom_sentences",
        "effective": "read",
        "required": "read_action_edit",
    }

    # Missing panel action manage_automations -> permission_denied
    with pytest.raises(LocalPolicyError) as e_perm:
        p_edit.assert_allowed("write_custom_template", write_payload, ["control_entities"])
    assert e_perm.value.code == "permission_denied"

    # Unknown/extra params rejected
    with pytest.raises(LocalPolicyError):
        p_edit.assert_allowed(
            "write_custom_template",
            {**write_payload, "path": "../secrets.yaml"},
            ["manage_automations"],
        )

    # Invalid name / content rejected at policy gate
    with pytest.raises(LocalPolicyError):
        p_edit.assert_allowed(
            "write_custom_template",
            {"name": "../evil_pl.jinja", "content": _VALID_MACRO_V1},
            ["manage_automations"],
        )
    with pytest.raises(LocalPolicyError):
        p_edit.assert_allowed(
            "write_custom_template",
            {"name": "liczby_pl.jinja", "content": "{{ 1 + 1 }}"},
            ["manage_automations"],
        )

    p_edit.assert_allowed("write_custom_template", write_payload, ["manage_automations"])

    # 2. Tunnel agent RPC integration + reload_custom_templates + reload error does NOT rollback write
    class _FakeBridge:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, dict[str, Any]]] = []
            self.fail_reload = False

        async def call_service(
            self,
            _session: Any,
            domain: str,
            service: str,
            service_data: dict[str, Any] | None = None,
        ) -> list[dict[str, Any]]:
            self.calls.append((domain, service, dict(service_data or {})))
            if self.fail_reload:
                raise RuntimeError("reload unavailable")
            return []

    ha_cfg = tmp_path / "rpc_ha_cfg"
    ha_cfg.mkdir()
    bridge = _FakeBridge()
    agent = HAPanelAddonAgent(
        {"access_custom_sentences": "read_action_edit"},
        store=CredentialsStore(tmp_path / "creds_tpl.json"),
        bridge=bridge,  # type: ignore[arg-type]
        ha_config_dir=ha_cfg,
    )

    listed0 = asyncio.run(agent.handle_rpc(SimpleNamespace(), "list_custom_templates", {}, []))  # type: ignore[arg-type]
    assert listed0 == {"files": [], "truncated": False, "writable": True}

    # Read-only policy on custom_sentences must report writable=False in list_custom_templates
    agent_ro = HAPanelAddonAgent(
        {"access_custom_sentences": "read"},
        store=CredentialsStore(tmp_path / "creds_tpl_ro.json"),
        bridge=bridge,  # type: ignore[arg-type]
        ha_config_dir=ha_cfg,
    )
    listed_ro = asyncio.run(agent_ro.handle_rpc(SimpleNamespace(), "list_custom_templates", {}, []))  # type: ignore[arg-type]
    assert listed_ro == {"files": [], "truncated": False, "writable": False}

    w_res = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "write_custom_template",
            {"name": "liczby_pl.jinja", "content": _VALID_MACRO_V1},
            ["manage_automations"],
        )
    )
    assert w_res["written"] is True
    assert w_res["removed"] is False
    assert w_res["reloaded"] is True
    assert "reload_error" not in w_res
    assert bridge.calls == [("homeassistant", "reload_custom_templates", {})]

    listed1 = asyncio.run(agent.handle_rpc(SimpleNamespace(), "list_custom_templates", {}, []))  # type: ignore[arg-type]
    assert listed1["truncated"] is False
    assert listed1["writable"] is True
    assert len(listed1["files"]) == 1
    assert listed1["files"][0]["name"] == "liczby_pl.jinja"
    assert listed1["files"][0]["sha256"] == w_res["sha256"]
    assert listed1["files"][0]["content"] == _VALID_MACRO_V1

    # Reload failure must NOT rollback saved file and must populate reload_error
    bridge.fail_reload = True
    w_err = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "write_custom_template",
            {
                "name": "liczby_pl.jinja",
                "content": _VALID_MACRO_V2,
                "expected_sha256": w_res["sha256"],
            },
            ["manage_automations"],
        )
    )
    assert w_err["written"] is True
    assert w_err["removed"] is False
    assert w_err["reloaded"] is False
    assert "reload unavailable" in w_err["reload_error"]
    assert (ha_cfg / "custom_templates" / "liczby_pl.jinja").read_text(encoding="utf-8") == _VALID_MACRO_V2

    # Removal via RPC
    bridge.fail_reload = False
    rm_res = asyncio.run(
        agent.handle_rpc(
            SimpleNamespace(),  # type: ignore[arg-type]
            "write_custom_template",
            {
                "name": "liczby_pl.jinja",
                "content": "",
                "remove_file": True,
                "expected_sha256": w_err["sha256"],
            },
            ["manage_automations"],
        )
    )
    assert rm_res == {"sha256": None, "written": False, "removed": True, "reloaded": True}
    assert not (ha_cfg / "custom_templates" / "liczby_pl.jinja").exists()
