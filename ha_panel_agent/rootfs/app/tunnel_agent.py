"""Outbound WSS tunnel agent for Home Assistant OS / Supervised Add-on."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import random
import time
from pathlib import Path
from typing import Any

import aiohttp

from .ai_models import AIModelsManager
from .voice_bridge import VOICE_WS_PATH, VoiceBridge
from .const import (
    ACCESS_READ_ACTION_EDIT,
    ADDON_VERSION,
    AI_MODELS_STATE_FILENAME,
    AGENT_VERSION_HEADER,
    DEFAULT_HA_CONFIG_DIR,
    DEFAULT_WS_PATH,
    HEARTBEAT_INTERVAL_SECONDS,
    INITIAL_BACKOFF_SECONDS,
    MAX_BACKOFF_SECONDS,
    OPT_BACKUP_ENCRYPTION_KEY,
    OPT_PAIRING_CODE,
    OPT_SERVER_URL,
    OPT_VERIFY_SSL,
    SNAPSHOT_PUSH_INTERVAL_SECONDS,
)
from .crypto import (
    validate_adopt_params,
    validate_voice_params,
    validate_apply_params,
    AntiReplayValidator,
    BackupCryptoError,
    LocalPolicyError,
    LocalPolicyEvaluator,
    ReplayProtectionError,
    compute_sha256,
    derive_session_secret,
    encrypt_backup_bytes,
    extract_cover_target_entity_ids,
    MAX_SECURITY_TARGET_ENTITIES,
    extract_entity_ids_from_service_data,
)
from .custom_sentences import (
    CustomSentencesError,
    list_custom_sentences_files,
    read_custom_sentences_file,
    BACKUP_DIR_NAME,
    remove_custom_sentences_from_file,
    restore_custom_sentences_file,
    write_custom_sentences_file,
)
from .custom_templates import (
    CustomTemplatesError,
    list_custom_templates_files,
    write_custom_template_file,
)
from .emergency import run_emergency, validate_emergency_params
from .integrations_installer import (
    IntegrationInstallError,
    install_from_zip,
    list_installed,
    validate_install_params,
    zip_url,
)
from .ha_bridge import HABridgeError, HomeAssistantBridge
from .ha_events import ALL_CHANGE_AREAS, HAEventWatcher
from .host_metrics import collect_host_metrics
from .state_store import CredentialsStore, PairedCredentials, hash_pairing_code, migrate_legacy_options

_LOGGER = logging.getLogger(__name__)


def to_ws_url(server_url: str, ws_path: str = DEFAULT_WS_PATH) -> str:
    clean = server_url.strip().rstrip("/")
    path = ws_path if ws_path.startswith("/") else f"/{ws_path}"
    if clean.startswith("https://"):
        return "wss://" + clean.removeprefix("https://") + path
    if clean.startswith("http://"):
        return "ws://" + clean.removeprefix("http://") + path
    raise ValueError(f"Unsupported server_url scheme: {server_url}")


class HAPanelAddonAgent:
    """Pairs with HA Panel backend, maintains persistent WSS tunnel, and serves HMAC-verified RPCs."""

    def __init__(
        self,
        options: dict[str, Any],
        *,
        store: CredentialsStore | None = None,
        bridge: HomeAssistantBridge | None = None,
        ha_config_dir: str | Path | None = None,
    ) -> None:
        self.options, self._needs_options_persist = migrate_legacy_options(options)
        self.store = store or CredentialsStore()
        self.bridge = bridge or HomeAssistantBridge()
        self.ai_models = AIModelsManager(self.bridge, self.store.path.with_name(AI_MODELS_STATE_FILENAME))
        self._ha_config_dir = Path(
            ha_config_dir
            if ha_config_dir is not None
            else (os.environ.get("HA_CONFIG_DIR") or DEFAULT_HA_CONFIG_DIR)
        )
        # Kopie plików custom_sentences w katalogu danych dodatku (obok credentials.json), nie w konfiguracji HA.
        self._backup_dir = self.store.path.with_name(BACKUP_DIR_NAME)
        self._stop_event = asyncio.Event()
        self._session_secret = ""
        self._anti_replay = AntiReplayValidator()

    async def migrate_and_persist_options(self, ha_session: aiohttp.ClientSession) -> bool:
        """Persist migrated legacy v<=0.3.9 options via Supervisor API on startup (fallback: in-memory)."""
        if not self._needs_options_persist:
            return False
        if hasattr(self.bridge, "update_self_options"):
            saved = await self.bridge.update_self_options(ha_session, self.options)
            if saved:
                self._needs_options_persist = False
                _LOGGER.info(
                    "Zmigrowano dawne opcje uprawnień (v<=0.3.9) na poziomy dostępu i zapisano przez Supervisor API."
                )
                return True
        _LOGGER.warning(
            "Zmigrowano dawne opcje uprawnień (v<=0.3.9) w pamięci — zapis przez Supervisor API nie powiódł się; "
            "dodatek będzie mapować dawne klucze przy starcie do czasu ręcznego zapisania konfiguracji."
        )
        return False

    def stop(self) -> None:
        self._stop_event.set()

    @property
    def verify_ssl(self) -> bool:
        return bool(self.options.get(OPT_VERIFY_SSL, True))

    def _effective_server_url(self) -> str:
        creds = self.store.load()
        if creds is not None and creds.server_url:
            return creds.server_url
        return str(self.options.get(OPT_SERVER_URL) or "").strip().rstrip("/")

    async def pair_with_server(
        self,
        ext_session: aiohttp.ClientSession,
        ha_session: aiohttp.ClientSession,
        *,
        server_url: str,
        pairing_code: str,
    ) -> PairedCredentials:
        clean_url = server_url.strip().rstrip("/")
        clean_code = pairing_code.strip()

        ha_version: str | None = None
        location_name: str | None = None
        try:
            cfg = await self.bridge.get_config(ha_session)
            ha_version = cfg.get("version")
            location_name = cfg.get("location_name")
        except Exception as exc:
            _LOGGER.warning("Nie udało się odczytać metadanych HA przed parowaniem: %s", exc)

        payload = {
            "pairing_code": clean_code,
            "ha_version": ha_version,
            "location_name": location_name,
            "agent_version": AGENT_VERSION_HEADER,
        }
        async with ext_session.post(
            f"{clean_url}/api/v1/agent/pair",
            json=payload,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            if resp.status in (400, 404):
                detail = await resp.text()
                raise RuntimeError(f"Kod parujący został odrzucony przez serwer ({resp.status}): {detail}")
            if resp.status >= 400:
                detail = await resp.text()
                raise RuntimeError(f"Błąd serwera HA Panel podczas parowania ({resp.status}): {detail}")
            data = await resp.json()

        secret_val = str(data.get("instance_secret") or data.get("agent_token") or "").strip()
        if not secret_val:
            raise RuntimeError("Serwer HA Panel nie zwrócił sekretu instancji podczas parowania.")

        creds = PairedCredentials(
            server_url=clean_url,
            ws_path=str(data.get("ws_path") or DEFAULT_WS_PATH),
            instance_id=str(data["instance_id"]),
            instance_name=str(data.get("instance_name") or data["instance_id"]),
            key_prefix=str(data.get("key_prefix") or ""),
            instance_secret=secret_val,
            last_pairing_code_sha256=hash_pairing_code(clean_code),
        )
        self.store.save(creds)
        _LOGGER.info(
            "Pomyślnie sparowano instancję '%s' (%s, key_prefix=%s).",
            creds.instance_name,
            creds.instance_id,
            creds.key_prefix,
        )
        return creds

    async def ensure_credentials(
        self,
        ext_session: aiohttp.ClientSession,
        ha_session: aiohttp.ClientSession,
    ) -> PairedCredentials | None:
        server_url = str(self.options.get(OPT_SERVER_URL) or "").strip().rstrip("/")
        pairing_code = str(self.options.get(OPT_PAIRING_CODE) or "").strip()

        if self.store.should_pair(server_url=server_url, pairing_code=pairing_code):
            if not server_url:
                _LOGGER.error("Brak parametru 'server_url' w konfiguracji dodatku.")
                return None
            return await self.pair_with_server(
                ext_session,
                ha_session,
                server_url=server_url,
                pairing_code=pairing_code,
            )

        creds = self.store.load()
        if creds is None:
            _LOGGER.warning(
                "Dodatek nie jest jeszcze sparowany. Uzupełnij 'server_url' oraz 'pairing_code' w zakładce Konfiguracja i uruchom ponownie dodatek."
            )
            return None

        # If user updated server_url without re-pairing (e.g. domain change), honor configured URL
        if server_url and server_url != creds.server_url:
            creds.server_url = server_url
            self.store.save(creds)

        return creds

    async def _resolve_cover_device_classes(
        self,
        ha_session: aiohttp.ClientSession,
        method: str,
        params: dict[str, Any],
    ) -> dict[str, str | None] | None:
        """Fetch HA `device_class` for targeted `cover.*` entities before local policy evaluation."""
        if method != "call_service" or not isinstance(params, dict):
            return None
        domain = params.get("domain")
        service_data = params.get("service_data")
        target_eids: list[str] = []
        if domain == "cover":
            extracted = extract_cover_target_entity_ids(service_data)
            if not extracted:
                return None
            target_eids = extracted
        elif domain == "homeassistant" and params.get("service") in ("turn_on", "turn_off", "toggle"):
            all_eids, invalid = extract_entity_ids_from_service_data(service_data)
            if invalid or len(all_eids) > MAX_SECURITY_TARGET_ENTITIES:
                return None
            target_eids = [eid for eid in all_eids if eid.startswith("cover.")]
            if not target_eids:
                return None
        else:
            return None

        if not hasattr(self.bridge, "get_state"):
            return None

        result: dict[str, str | None] = {}
        for eid in target_eids:
            try:
                state = await self.bridge.get_state(ha_session, eid)
            except Exception:
                result[eid] = None
                continue
            if not isinstance(state, dict) or not state:
                result[eid] = None
                continue
            attrs = state.get("attributes")
            dc = attrs.get("device_class") if isinstance(attrs, dict) else None
            result[eid] = dc.strip().lower() if isinstance(dc, str) and dc.strip() else None
        return result

    async def _reload_conversation(
        self, ha_session: aiohttp.ClientSession, res: dict[str, Any]
    ) -> dict[str, Any]:
        """Reload HA conversation after a custom_sentences change; adds `reloaded`/`reload_error`."""
        reload_error: str | None = None
        try:
            await self.bridge.call_service(ha_session, "conversation", "reload", {"language": "pl"})
            reloaded = True
        except Exception as first_exc:
            try:
                await self.bridge.call_service(ha_session, "conversation", "reload", {})
                reloaded = True
            except Exception as second_exc:
                reloaded = False
                reload_error = str(second_exc or first_exc)[:250]
        res["reloaded"] = reloaded
        if reload_error:
            res["reload_error"] = reload_error
        return res

    async def handle_rpc(
        self,
        ha_session: aiohttp.ClientSession,
        method: str,
        params: dict[str, Any],
        allowed_actions: list[str] | None,
    ) -> Any:
        allowed_flows = (
            self.bridge.active_config_flow_ids()
            if hasattr(self.bridge, "active_config_flow_ids")
            else None
        )
        cover_device_classes = await self._resolve_cover_device_classes(ha_session, method, params)
        policy = LocalPolicyEvaluator(self.options, allowed_config_flow_ids=allowed_flows)
        policy.assert_allowed(
            method,
            params,
            allowed_actions,
            cover_device_classes=cover_device_classes,
        )

        if method == "get_access_policy":
            return policy.get_policy_snapshot()
        if method == "check_connection":
            return await self.bridge.check_connection(ha_session)
        if method == "get_config":
            return await self.bridge.get_config(ha_session)
        if method == "get_states":
            return await self.bridge.get_states(ha_session)
        if method == "get_state":
            return await self.bridge.get_state(ha_session, str(params["entity_id"]))
        if method == "get_repairs_issues":
            return await self.bridge.get_repairs_issues(ha_session)
        if method == "ignore_repair_issue":
            await self.bridge.ignore_repair_issue(
                ha_session,
                str(params["domain"]),
                str(params["issue_id"]),
                ignore=bool(params.get("ignore", True)),
            )
            return None
        if method == "get_supervisor_endpoint":
            return await self.bridge.get_supervisor_endpoint(ha_session, str(params["subpath"]))
        if method == "get_registries":
            return await self.bridge.get_registries(ha_session, params)
        if method == "get_error_log":
            return await self.bridge.get_error_log(ha_session)
        if method == "fetch_diagnostics":
            return await self.bridge.fetch_diagnostics(ha_session)
        if method == "call_service":
            return await self.bridge.call_service(
                ha_session,
                str(params["domain"]),
                str(params["service"]),
                dict(params.get("service_data") or {}),
            )
        if method == "get_automation_details":
            return await self.bridge.get_automation_details(
                ha_session,
                str(params["automation_id"]),
            )
        if method == "ws_command":
            return await self.bridge.ws_command(
                ha_session,
                str(params["command_type"]),
                dict(params.get("params") or {}),
            )
        if method == "ha_rest":
            return await self.bridge.ha_rest(
                ha_session,
                str(params.get("method") or "GET"),
                str(params["path"]),
                params.get("json_body"),
            )
        if method == "list_custom_integrations":
            return {"integrations": await asyncio.to_thread(list_installed, self._ha_config_dir)}
        if method == "accept_marketplace_warning":
            await self.bridge.accept_marketplace_warning(ha_session)
            return {"accepted": True}
        if method == "find_entity_references":
            from .config_scan import ConfigScanError, find_entity_references, validate_scan_params

            try:
                eid = validate_scan_params(params)
            except ConfigScanError as exc:
                raise HABridgeError("invalid_request", str(exc)) from exc
            return await asyncio.to_thread(find_entity_references, self._ha_config_dir, eid)
        if method == "install_custom_integration":
            try:
                q = validate_install_params(params)
                url = zip_url(q["owner"], q["repo"], q["ref"])
                async with ha_session.get(url, timeout=aiohttp.ClientTimeout(total=120)) as resp:
                    if resp.status == 404:
                        raise IntegrationInstallError("Nie znaleziono repozytorium lub gałęzi na GitHubie (czy jest publiczne?).")
                    if resp.status >= 400:
                        raise IntegrationInstallError(f"GitHub zwrócił HTTP {resp.status}.")
                    blob = await resp.content.read(30 * 1024 * 1024 + 1)
                src = {"repo": f"{q['owner']}/{q['repo']}", "ref": q["ref"]}
                return await asyncio.to_thread(
                    install_from_zip, blob, self._ha_config_dir, domain=q["domain"], source=src
                )
            except IntegrationInstallError as exc:
                raise HABridgeError("api_error", str(exc)) from exc
        if method == "emergency":
            return await run_emergency(self.bridge, ha_session, validate_emergency_params(params))
        if method == "supervisor_action":
            return await self.bridge.supervisor_action(
                ha_session,
                str(params.get("method") or "GET"),
                str(params["subpath"]),
                params.get("json_body"),
            )
        if method == "create_encrypted_backup":
            passphrase = str(self.options.get(OPT_BACKUP_ENCRYPTION_KEY) or "")
            if len(passphrase) < 8:
                raise BackupCryptoError(
                    "Brak lokalnego klucza szyfrowania backupów w konfiguracji dodatku (min. 8 znaków)."
                )
            config = await self.bridge.get_config(ha_session)
            states = await self.bridge.get_states(ha_session)
            ha_ver = str(config.get("version") or "unknown")
            snapshot_payload = json.dumps(
                {
                    "ha_version": ha_ver,
                    "location_name": config.get("location_name"),
                    "states_count": len(states),
                    "source": AGENT_VERSION_HEADER,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            encrypted = await asyncio.to_thread(encrypt_backup_bytes, snapshot_payload, passphrase)
            return {
                "filename": f"ha_backup_{ha_ver}.enc",
                "ciphertext_b64": base64.b64encode(encrypted).decode("ascii"),
                "sha256_checksum": compute_sha256(encrypted),
                "encryption_algorithm": "AES-256-GCM",
            }
        if method == "get_host_metrics":
            return await asyncio.to_thread(collect_host_metrics)
        if method == "fetch_ha_image":
            return await self.bridge.fetch_ha_image(ha_session, params.get("path"))
        if method == "upload_ha_image":
            return await self.bridge.upload_ha_image(
                ha_session,
                filename=params.get("filename"),
                content_b64=params.get("content_b64"),
                content_type=params.get("content_type"),
            )
        if method == "ai_models_status":
            data = await self.ai_models.status(ha_session, server_url=self._effective_server_url() or None)
            data["access_level"] = policy.effective_level("ai_models")
            data["writable"] = policy.has_level("ai_models", ACCESS_READ_ACTION_EDIT)
            return data
        if method == "ai_models_adopt":
            entry_id = validate_adopt_params(params)
            server_url = self._effective_server_url()
            if not server_url:
                raise HABridgeError("api_error", "Dodatek nie jest sparowany.")
            data = await self.ai_models.adopt_llm(
                ha_session, entry_id=entry_id, server_url=server_url
            )
            data["access_level"] = policy.effective_level("ai_models")
            data["writable"] = policy.has_level("ai_models", ACCESS_READ_ACTION_EDIT)
            return data
        if method == "ai_models_apply":
            model, api_key = validate_apply_params(params)
            creds = self.store.load()
            if creds is None:
                raise HABridgeError("api_error", "Dodatek nie jest sparowany.")
            return await self.ai_models.apply_llm(
                ha_session, server_url=creds.server_url, model=model, api_key=api_key
            )
        if method == "ai_models_remove":
            return await self.ai_models.remove(ha_session)
        if method in ("ai_voice_status", "ai_voice_apply", "ai_voice_remove"):
            if method == "ai_voice_apply":
                kind = validate_voice_params(params)
                info = (await self.bridge.get_supervisor_endpoint(ha_session, "addons/self/info")).get("data")
                host = str(info.get("hostname") or "") if isinstance(info, dict) else ""
                if not host:
                    raise HABridgeError("api_error", "Supervisor nie podał nazwy hosta dodatku.")
                voice = await self.ai_models.apply_voice(ha_session, kind=kind, host=host)
            elif method == "ai_voice_remove":
                voice = await self.ai_models.remove_voice(ha_session, kind=validate_voice_params(params))
            else:
                voice = await self.ai_models.voice_status(ha_session)
            return {
                "voice": voice,
                "access_level": policy.effective_level("ai_models"),
                "writable": policy.has_level("ai_models", ACCESS_READ_ACTION_EDIT),
            }
        if method == "read_custom_sentences":
            try:
                data = await asyncio.to_thread(
                    read_custom_sentences_file, self._ha_config_dir, file_name=params.get("file")
                )
            except CustomSentencesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc
            writable = policy.has_level("custom_sentences", ACCESS_READ_ACTION_EDIT)
            data["access_level"] = policy.effective_level("custom_sentences")
            data["writable"] = writable
            data["read_only_mode"] = False
            data["allow_custom_sentences"] = writable
            return data
        if method == "list_custom_sentences":
            try:
                return await asyncio.to_thread(
                    list_custom_sentences_files,
                    self._ha_config_dir,
                    access_level=policy.effective_level("custom_sentences"),
                )
            except CustomSentencesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc
        if method == "write_custom_sentences":
            try:
                res = await asyncio.to_thread(
                    write_custom_sentences_file,
                    self._ha_config_dir,
                    content=str(params.get("content") or ""),
                    allow_sensitive=bool(params.get("allow_sensitive", False)),
                    expected_sha256=params.get("expected_sha256"),
                    remove_file=bool(params.get("remove_file", False)),
                    file_name=params.get("file"),
                    backup_dir=self._backup_dir,
                )
            except CustomSentencesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc
            return await self._reload_conversation(ha_session, res)
        if method in ("read_intent_scripts", "write_intent_scripts", "enable_packages", "disable_packages"):
            from . import intent_scripts as its

            try:
                if method == "read_intent_scripts":
                    return await asyncio.to_thread(its.read_intent_scripts, self._ha_config_dir)
                if method == "write_intent_scripts":
                    res = await asyncio.to_thread(
                        its.write_intent_scripts,
                        self._ha_config_dir,
                        content=str(params.get("content") or ""),
                        expected_sha256=params.get("expected_sha256"),
                        remove_file=bool(params.get("remove_file", False)),
                        backup_dir=self._backup_dir,
                    )
                else:
                    fn = its.enable_packages if method == "enable_packages" else its.disable_packages
                    return await asyncio.to_thread(
                        fn, self._ha_config_dir, expected_sha256=str(params.get("expected_sha256") or ""),
                        backup_dir=self._backup_dir,
                    )
            except CustomSentencesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc
            # Nowe intencje działają po przeładowaniu intent_script (usługa istnieje, gdy pakiet był już wczytany
            # przy starcie HA; przy pierwszym włączeniu packages potrzebny jest restart HA — panel to zgłasza).
            try:
                await self.bridge.call_service(ha_session, "intent_script", "reload", {})
                res["intent_script_reloaded"] = True
            except Exception as exc:
                res["intent_script_reloaded"] = False
                res["intent_script_reload_error"] = str(exc)[:250]
            return await self._reload_conversation(ha_session, res)
        if method in ("remove_custom_sentences", "restore_custom_sentences"):
            try:
                if method == "remove_custom_sentences":
                    res = await asyncio.to_thread(
                        remove_custom_sentences_from_file,
                        self._ha_config_dir,
                        file_path=params.get("file_path"),
                        expected_sha256=params.get("expected_sha256"),
                        remove=params.get("remove"),
                        backup_dir=self._backup_dir,
                    )
                else:
                    res = await asyncio.to_thread(
                        restore_custom_sentences_file,
                        self._ha_config_dir,
                        file_path=params.get("file_path"),
                        expected_sha256=params.get("expected_sha256"),
                        backup_dir=self._backup_dir,
                    )
            except CustomSentencesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc
            return await self._reload_conversation(ha_session, res)
        if method == "list_custom_templates":
            try:
                res = await asyncio.to_thread(
                    list_custom_templates_files,
                    self._ha_config_dir,
                )
            except CustomTemplatesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc
            res["writable"] = policy.has_level("custom_sentences", ACCESS_READ_ACTION_EDIT)
            return res
        if method == "write_custom_template":
            raw_remove = bool(params.get("remove_file", False))
            raw_content = params.get("content")
            if raw_remove and raw_content is None:
                raw_content = ""
            try:
                res = await asyncio.to_thread(
                    write_custom_template_file,
                    self._ha_config_dir,
                    name=params.get("name"),
                    content=raw_content,
                    expected_sha256=params.get("expected_sha256"),
                    remove_file=raw_remove,
                    force=bool(params.get("force", False)),
                )
            except CustomTemplatesError as exc:
                raise HABridgeError(exc.code, exc.message) from exc

            reloaded = False
            reload_error = None
            try:
                await self.bridge.call_service(ha_session, "homeassistant", "reload_custom_templates", {})
                reloaded = True
            except Exception as exc:
                reloaded = False
                reload_error = str(exc)[:250]
            res["reloaded"] = reloaded
            if reload_error:
                res["reload_error"] = reload_error
            return res

        raise ValueError(f"Unsupported RPC method: {method}")

    async def dispatch_rpc_and_reply(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        ha_session: aiohttp.ClientSession,
        msg: dict[str, Any],
    ) -> None:
        request_id = msg.get("request_id")
        method = str(msg.get("action") or msg.get("method") or "")
        params = dict(msg.get("payload") if "payload" in msg else (msg.get("params") or {}))
        allowed_actions = msg.get("allowed_actions")
        try:
            self._anti_replay.validate(
                session_secret=self._session_secret,
                request_id=request_id,
                timestamp=msg.get("timestamp"),
                action=method,
                payload=params,
                signature=msg.get("signature"),
            )
            result = await self.handle_rpc(ha_session, method, params, allowed_actions)
            await ws.send_json(
                {
                    "type": "rpc_response",
                    "request_id": request_id,
                    "ok": True,
                    "result": result,
                }
            )
        except ReplayProtectionError as exc:
            _LOGGER.warning("Odrzucono ramkę RPC '%s': %s (%s)", method, exc.message, exc.code)
            await ws.send_json(
                {
                    "type": "rpc_response",
                    "request_id": request_id,
                    "ok": False,
                    "error": {"code": exc.code, "message": exc.message},
                }
            )
        except LocalPolicyError as exc:
            await self.bridge.write_logbook_denial(ha_session, method, exc.message)
            err_payload: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.details is not None:
                err_payload["details"] = exc.details
            await ws.send_json(
                {
                    "type": "rpc_response",
                    "request_id": request_id,
                    "ok": False,
                    "error": err_payload,
                }
            )
        except HABridgeError as exc:
            await ws.send_json(
                {
                    "type": "rpc_response",
                    "request_id": request_id,
                    "ok": False,
                    "error": {"code": exc.code, "message": exc.message},
                }
            )
        except Exception as exc:
            await ws.send_json(
                {
                    "type": "rpc_response",
                    "request_id": request_id,
                    "ok": False,
                    "error": {"code": "api_error", "message": str(exc)},
                }
            )

    async def _send_snapshot_push(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        ha_session: aiohttp.ClientSession,
    ) -> None:
        if ws.closed:
            return
        try:
            diag = await self.bridge.fetch_diagnostics(ha_session)
            if ws.closed:
                return
            await ws.send_json(
                {
                    "type": "snapshot_push",
                    "ha_version": diag.get("ha_version"),
                    "location_name": diag.get("location_name"),
                    "available_updates": diag.get("available_updates", []),
                    "repairs_issues": diag.get("repairs_issues", []),
                }
            )
        except Exception as exc:
            _LOGGER.warning("Nie udało się wysłać snapshot_push: %s", exc)

    async def _send_changed(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        ha_session: aiohttp.ClientSession,
        areas: list[str],
        snapshot: bool,
    ) -> None:
        if ws.closed or self._stop_event.is_set() or not areas:
            return
        if snapshot:
            await self._send_snapshot_push(ws, ha_session)
            if ws.closed or self._stop_event.is_set():
                return
        try:
            await ws.send_json(
                {
                    "type": "changed",
                    "areas": sorted(set(areas)),
                    "at": time.time(),
                }
            )
        except Exception as exc:
            _LOGGER.warning("Nie udało się wysłać komunikatu changed: %s", exc)

    async def _snapshot_loop(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        ha_session: aiohttp.ClientSession,
    ) -> None:
        while not self._stop_event.is_set() and not ws.closed:
            await asyncio.sleep(SNAPSHOT_PUSH_INTERVAL_SECONDS)
            if ws.closed or self._stop_event.is_set():
                break
            await self._send_snapshot_push(ws, ha_session)

    async def _heartbeat_loop(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        ha_session: aiohttp.ClientSession,
    ) -> None:
        while not self._stop_event.is_set() and not ws.closed:
            await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)
            if ws.closed or self._stop_event.is_set():
                break
            ha_version = None
            location_name = None
            try:
                cfg = await self.bridge.get_config(ha_session)
                ha_version = cfg.get("version")
                location_name = cfg.get("location_name")
            except Exception:
                pass
            await ws.send_json(
                {
                    "type": "heartbeat",
                    "addon_version": ADDON_VERSION,
                    "ha_version": ha_version,
                    "location_name": location_name,
                }
            )

    def _voice_endpoint(self, kind: str) -> tuple[str, str] | None:
        creds = self.store.load()
        if creds is None:
            return None
        return to_ws_url(creds.server_url, VOICE_WS_PATH + kind), creds.instance_secret

    async def run_forever(self) -> None:
        ext_connector = aiohttp.TCPConnector(ssl=self.verify_ssl)
        ha_connector = aiohttp.TCPConnector()

        async with (
            aiohttp.ClientSession(connector=ext_connector) as ext_session,
            aiohttp.ClientSession(connector=ha_connector) as ha_session,
        ):
            await self.migrate_and_persist_options(ha_session)
            creds: PairedCredentials | None = None
            while not self._stop_event.is_set() and creds is None:
                try:
                    creds = await self.ensure_credentials(ext_session, ha_session)
                except Exception as exc:
                    _LOGGER.error("Błąd parowania z serwerem HA Panel: %s", exc)
                if creds is None:
                    # Wait calmly for user to edit configuration and restart add-on
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=30.0)
                    except TimeoutError:
                        continue

            if creds is None or self._stop_event.is_set():
                return

            voice_bridge = VoiceBridge(enabled=self.ai_models.voice_enabled, endpoint=self._voice_endpoint)
            await voice_bridge.start(ext_session)
            ws_url = to_ws_url(creds.server_url, creds.ws_path)
            backoff = INITIAL_BACKOFF_SECONDS

            while not self._stop_event.is_set():
                hb_task: asyncio.Task[None] | None = None
                snapshot_task: asyncio.Task[None] | None = None
                events_task: asyncio.Task[None] | None = None
                event_watcher: HAEventWatcher | None = None
                try:
                    _LOGGER.info("Łączenie z tunelem HA Panel: %s", ws_url)
                    async with ext_session.ws_connect(
                        ws_url,
                        headers={
                            "Authorization": f"Bearer {creds.instance_secret}",
                            "X-Addon-Version": ADDON_VERSION,
                        },
                        heartbeat=HEARTBEAT_INTERVAL_SECONDS,
                    ) as ws:
                        backoff = INITIAL_BACKOFF_SECONDS
                        async for msg in ws:
                            if msg.type == aiohttp.WSMsgType.TEXT:
                                try:
                                    payload = json.loads(msg.data)
                                except json.JSONDecodeError:
                                    continue

                                msg_type = payload.get("type")
                                if msg_type == "auth_ok":
                                    nonce = str(payload.get("session_nonce") or "")
                                    self._session_secret = derive_session_secret(
                                        creds.instance_secret, nonce
                                    )
                                    _LOGGER.info(
                                        "Tunel WSS aktywny dla instancji '%s' (%s). Polityka access_level_global=%s.",
                                        creds.instance_name,
                                        creds.instance_id,
                                        LocalPolicyEvaluator(self.options).global_level,
                                    )
                                    await self._send_snapshot_push(ws, ha_session)
                                    await self._send_changed(
                                        ws, ha_session, sorted(ALL_CHANGE_AREAS), False
                                    )
                                    if hb_task is None:
                                        hb_task = asyncio.create_task(
                                            self._heartbeat_loop(ws, ha_session)
                                        )
                                    if snapshot_task is None:
                                        snapshot_task = asyncio.create_task(
                                            self._snapshot_loop(ws, ha_session)
                                        )
                                    if events_task is None:
                                        event_watcher = HAEventWatcher(
                                            self.bridge,
                                            lambda areas, snap, _ws=ws: self._send_changed(
                                                _ws, ha_session, areas, snap
                                            ),
                                        )
                                        events_task = asyncio.create_task(
                                            event_watcher.run(ha_session)
                                        )
                                elif msg_type == "auth_invalid":
                                    _LOGGER.error(
                                        "Sekret instancji został odrzucony lub zrotowany (%s). "
                                        "Wygeneruj nowy kod parujący w HA Panel i zrestartuj dodatek.",
                                        payload.get("message", "auth_invalid"),
                                    )
                                    backoff = MAX_BACKOFF_SECONDS
                                elif msg_type == "rpc_request":
                                    asyncio.create_task(
                                        self.dispatch_rpc_and_reply(ws, ha_session, payload)
                                    )
                            elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                                break
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    _LOGGER.warning("Rozłączono tunel WSS (%s). Ponowna próba za %ss.", exc, backoff)
                finally:
                    self._session_secret = ""
                    if event_watcher is not None:
                        event_watcher.stop()
                    for bg_task in (hb_task, snapshot_task, events_task):
                        if bg_task is not None:
                            bg_task.cancel()
                    for bg_task in (hb_task, snapshot_task, events_task):
                        if bg_task is not None:
                            try:
                                await bg_task
                            except (asyncio.CancelledError, Exception):
                                pass

                if self._stop_event.is_set():
                    break
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(),
                        timeout=backoff + random.uniform(0, 1.5),
                    )
                except TimeoutError:
                    pass
                backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)

            await voice_bridge.stop()
