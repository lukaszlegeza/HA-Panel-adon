"""Home Assistant Ingress sidebar web server for managing add-on access levels.

Security invariants:
- Accepts requests ONLY from the Home Assistant Ingress proxy peer IP (`172.30.32.2`).
- Write endpoint (`POST api/options`) requires custom anti-CSRF header (`X-HA-Panel-Ingress: 1`).
- Only `access_*` option keys can be modified; every key and value is validated against schema.
- Non-access options (`server_url`, `pairing_code`, `backup_encryption_key`, etc.) are preserved
  verbatim on save, never returned in HTTP responses, and never logged.
- Server startup or runtime errors are isolated and never stop the WSS tunnel agent.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .const import (
    ACCESS_GLOBAL,
    ACCESS_OPTION_KEYS,
    ADDON_VERSION,
    DEFAULT_INGRESS_HOST,
    DEFAULT_INGRESS_PORT,
    DEFAULT_OPTIONS_PATH,
    INGRESS_CSRF_HEADER,
    INGRESS_CSRF_VALUE,
    INGRESS_PROXY_IP,
    OPT_ACCESS_LEVEL_GLOBAL,
    OPT_ALLOW_HA_PASSWORD_CHANGE,
    OPT_INTEGRATIONS_ALLOWED_REPOS,
)
from .crypto import (
    ACCESS_LEVEL_LABELS_PL,
    FEATURE_SPECS,
    GLOBAL_ALLOWED_LEVELS,
    LocalPolicyEvaluator,
)
from .integrations_installer import (
    IntegrationInstallError,
    MAX_ALLOWED_REPOS,
    invalid_allowed_repos,
    normalize_allowed_repo,
)
from .state_store import load_addon_options, migrate_legacy_options

_LOGGER = logging.getLogger(__name__)

_INGRESS_HTML_PATH = Path(__file__).with_name("ingress.html")
_MAX_BODY_BYTES = 16 * 1024

_ALLOWED_INGRESS_REMOTES = frozenset({INGRESS_PROXY_IP, f"::ffff:{INGRESS_PROXY_IP}"})

_FEATURE_DESCRIPTIONS_PL: dict[str, str] = {
    "entities": "Encje, usługi, rejestry, obszary, automatyzacje, testowanie zdań Asystenta (assist_pipeline/run), pulpity, integracje i sterowanie dodatkami.",
    "custom_sentences": "Odczyt custom_sentences/pl/**/*.yaml, zapis custom_sentences/pl/ha_panel.yaml oraz makr custom_templates/*_pl.jinja.",
    "updates": "Podgląd i instalacja aktualizacji Home Assistant Core, OS oraz dodatków Supervisor.",
    "backups": "Podgląd i edycja konfiguracji backupów oraz tworzenie i wysyłka zaszyfrowanych kopii .enc.",
    "ai_models": "Status, przejęcie oraz podpinanie i odpinanie modelu językowego HA Panel (Ollama).",
    "logs": "Podgląd końcówki dziennika błędów Home Assistant (home-assistant.log).",
    "metrics": "Odczyt metryk sprzętowych hosta (CPU, temperatura, sieć) z /sys i /proc.",
    "emergency": "Pozwala właścicielowi panelu HA Panel (Super Admin) w razie awarii czytać logi, restartować Core, Supervisor lub host oraz usuwać wpis integracji. Domyślnie wyłączone.",
    "security_devices": "Sterowanie zamkami (lock), alarmami (alarm_control_panel), zaworami (valve) oraz bramami i drzwiami garażowymi (cover: garage/gate/door). Domyślnie wyłączone.",
    "integrations": "Pobieranie integracji z dozwolonych repozytoriów GitHub (wymaga tagu lub 40-znakowego SHA oraz wpisu na liście). Domyślnie wyłączone.",
    "ha_users": "Podgląd i zarządzanie użytkownikami, osobami oraz zdjęciami profilowymi HA (zmiana hasła wymaga osobnego suwaka).",
}

INGRESS_EXTRA_POLICY_OPTION_KEYS = frozenset(
    {
        OPT_ALLOW_HA_PASSWORD_CHANGE,
        OPT_INTEGRATIONS_ALLOWED_REPOS,
    }
)
INGRESS_ALLOWED_OPTION_KEYS = ACCESS_OPTION_KEYS | INGRESS_EXTRA_POLICY_OPTION_KEYS

INGRESS_ACCESS_SCHEMA: dict[str, tuple[str, ...]] = {
    OPT_ACCESS_LEVEL_GLOBAL: GLOBAL_ALLOWED_LEVELS,
    **{
        spec.option: ((ACCESS_GLOBAL,) if spec.follows_global else ()) + spec.allowed_levels
        for spec in FEATURE_SPECS.values()
    },
}

_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:"
    ),
}


@dataclass(frozen=True)
class IngressResponse:
    status: int
    body: str
    content_type: str = "application/json"
    headers: dict[str, str] = field(default_factory=lambda: dict(_SECURITY_HEADERS))


def is_allowed_ingress_remote(
    remote: str | None,
    allowed_remotes: frozenset[str] = _ALLOWED_INGRESS_REMOTES,
) -> bool:
    """Return True only when the TCP peer IP matches the HA Supervisor Ingress proxy."""
    if not isinstance(remote, str):
        return False
    return remote.strip() in allowed_remotes


def has_valid_csrf_header(headers: Mapping[str, str] | None) -> bool:
    """Verify the custom anti-CSRF header required for Ingress write requests."""
    if not headers:
        return False
    target = INGRESS_CSRF_HEADER.lower()
    for key, val in headers.items():
        if str(key).lower() == target:
            return str(val).strip() == INGRESS_CSRF_VALUE
    return False


def validate_access_options_payload(payload: Any) -> dict[str, Any]:
    """Validate an Ingress save payload: only local policy keys (`access_*`, `allow_ha_password_change`, `integrations_allowed_repos`)."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("Wymagany jest niepusty obiekt JSON z opcjami polityki dostępu.")

    forbidden_keys = sorted(set(payload.keys()) - INGRESS_ALLOWED_OPTION_KEYS)
    if forbidden_keys:
        raise ValueError(
            "Dozwolona jest zmiana wyłącznie opcji polityki dostępu. Odrzucono klucze: "
            + ", ".join(forbidden_keys)
        )

    validated: dict[str, Any] = {}
    for key, val in payload.items():
        if key == OPT_ALLOW_HA_PASSWORD_CHANGE:
            if type(val) is not bool:
                raise ValueError(f"Opcja '{key}' musi być wartością logiczną (bool).")
            validated[key] = val
            continue
        if key == OPT_INTEGRATIONS_ALLOWED_REPOS:
            if not isinstance(val, list):
                raise ValueError(f"Opcja '{key}' musi być listą repozytoriów 'właściciel/repozytorium'.")
            if len(val) > MAX_ALLOWED_REPOS:
                raise ValueError(f"Lista '{key}' może zawierać maksymalnie {MAX_ALLOWED_REPOS} pozycji.")
            cleaned_repos: list[str] = []
            seen: set[str] = set()
            for item in val:
                try:
                    norm = normalize_allowed_repo(item)
                except IntegrationInstallError as exc:
                    raise ValueError(str(exc)) from exc
                low = norm.lower()
                if low not in seen:
                    seen.add(low)
                    cleaned_repos.append(norm)
            validated[key] = cleaned_repos
            continue
        allowed = INGRESS_ACCESS_SCHEMA.get(key)
        if allowed is None:
            raise ValueError(f"Nieznana opcja '{key}'.")
        if not isinstance(val, str) or val not in allowed:
            raise ValueError(
                f"Nieprawidłowa wartość dla opcji '{key}'. Dozwolone: {', '.join(allowed)}."
            )
        validated[key] = val
    return validated


def build_public_access_state(options: dict[str, Any] | None) -> dict[str, Any]:
    """Build sanitized JSON state for the Ingress UI containing ONLY local policy options (zero secrets)."""
    policy = LocalPolicyEvaluator(options)
    return {
        "addon_version": ADDON_VERSION,
        "global": policy.global_level,
        "global_allowed_levels": list(GLOBAL_ALLOWED_LEVELS),
        "level_labels": dict(ACCESS_LEVEL_LABELS_PL),
        "allow_ha_password_change": policy.allow_ha_password_change,
        "integrations_allowed_repos": list(policy.integrations_allowed_repos),
        "integrations_invalid_repos": invalid_allowed_repos(
            (options or {}).get(OPT_INTEGRATIONS_ALLOWED_REPOS)
        ),
        "features": [
            {
                "feature": spec.feature,
                "option": spec.option,
                "label": spec.label_pl,
                "description": _FEATURE_DESCRIPTIONS_PL.get(spec.feature, ""),
                "configured": policy.configured_level(spec.feature),
                "effective": policy.effective_level(spec.feature),
                "allowed_levels": list(spec.allowed_levels),
                "follows_global": spec.follows_global,
            }
            for spec in FEATURE_SPECS.values()
        ],
    }


def _json_response(status: int, data: dict[str, Any]) -> IngressResponse:
    return IngressResponse(
        status=status,
        body=json.dumps(data, ensure_ascii=False),
        content_type="application/json",
    )


class IngressHandler:
    """Protocol-agnostic handler for the Ingress UI and options API."""

    def __init__(
        self,
        *,
        options_ref: dict[str, Any],
        bridge: Any,
        options_path: str | Path = DEFAULT_OPTIONS_PATH,
        allowed_remotes: frozenset[str] = _ALLOWED_INGRESS_REMOTES,
        restart_delay_seconds: float = 0.25,
        on_options_saved: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._options_ref = options_ref
        self._bridge = bridge
        self._options_path = Path(options_path)
        self._allowed_remotes = allowed_remotes
        self._restart_delay = max(0.0, float(restart_delay_seconds))
        self._on_options_saved = on_options_saved
        self._save_lock = asyncio.Lock()
        self._pending_tasks: set[asyncio.Task[Any]] = set()
        self._html_cache: str | None = None

    def _get_html(self) -> str:
        if self._html_cache is None:
            self._html_cache = _INGRESS_HTML_PATH.read_text(encoding="utf-8")
        return self._html_cache

    def _check_source(self, remote: str | None) -> IngressResponse | None:
        if not is_allowed_ingress_remote(remote, self._allowed_remotes):
            return _json_response(
                403,
                {
                    "ok": False,
                    "error": "forbidden_source",
                    "message": "Dostęp dozwolony wyłącznie przez Home Assistant Ingress.",
                },
            )
        return None

    def handle_index(self, *, remote: str | None) -> IngressResponse:
        denied = self._check_source(remote)
        if denied is not None:
            return denied
        return IngressResponse(
            status=200,
            body=self._get_html(),
            content_type="text/html",
        )

    def handle_get_options(self, *, remote: str | None) -> IngressResponse:
        denied = self._check_source(remote)
        if denied is not None:
            return denied
        return _json_response(200, build_public_access_state(self._options_ref))

    async def _read_current_options(self, ha_session: Any) -> dict[str, Any] | None:
        if hasattr(self._bridge, "get_self_options"):
            current = await self._bridge.get_self_options(ha_session)
            if isinstance(current, dict):
                return current
        if self._options_path.is_file():
            try:
                disk_opts = load_addon_options(self._options_path)
                if isinstance(disk_opts, dict):
                    return disk_opts
            except Exception:
                return None
        return None

    async def _trigger_restart(self, ha_session: Any) -> bool:
        if not hasattr(self._bridge, "restart_self"):
            return False
        if self._restart_delay <= 0:
            return bool(await self._bridge.restart_self(ha_session))

        async def _delayed_restart() -> None:
            await asyncio.sleep(self._restart_delay)
            await self._bridge.restart_self(ha_session)

        task: asyncio.Task[Any] = asyncio.create_task(_delayed_restart())
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return True

    async def wait_pending_tasks(self) -> None:
        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)

    async def handle_post_options(
        self,
        *,
        remote: str | None,
        headers: Mapping[str, str] | None,
        raw_body: bytes,
        ha_session: Any,
    ) -> IngressResponse:
        denied = self._check_source(remote)
        if denied is not None:
            return denied

        if not has_valid_csrf_header(headers):
            return _json_response(
                403,
                {
                    "ok": False,
                    "error": "csrf_header_required",
                    "message": f"Wymagany nagłówek zabezpieczający {INGRESS_CSRF_HEADER}.",
                },
            )

        if len(raw_body) > _MAX_BODY_BYTES:
            return _json_response(
                413,
                {
                    "ok": False,
                    "error": "payload_too_large",
                    "message": "Rozmiar żądania przekracza dozwolony limit.",
                },
            )

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _json_response(
                400,
                {
                    "ok": False,
                    "error": "invalid_json",
                    "message": "Nieprawidłowy format JSON.",
                },
            )

        try:
            access_updates = validate_access_options_payload(parsed)
        except ValueError as exc:
            return _json_response(
                400,
                {
                    "ok": False,
                    "error": "invalid_options",
                    "message": str(exc),
                },
            )

        async with self._save_lock:
            current = await self._read_current_options(ha_session)
            if current is None:
                return _json_response(
                    502,
                    {
                        "ok": False,
                        "error": "cannot_read_options",
                        "message": "Nie udało się odczytać bieżącej konfiguracji dodatku.",
                    },
                )

            normalized_current, _ = migrate_legacy_options(current)
            merged = dict(normalized_current)
            for key, val in access_updates.items():
                merged[key] = val

            saved = await self._bridge.update_self_options(ha_session, merged)
            if not saved:
                return _json_response(
                    502,
                    {
                        "ok": False,
                        "error": "save_failed",
                        "message": "Supervisor odrzucił zapis konfiguracji dodatku.",
                    },
                )

            _LOGGER.info(
                "Zapisano poziomy dostępu z panelu bocznego Ingress (%d kluczy access_*).",
                len(access_updates),
            )

            self._options_ref.clear()
            self._options_ref.update(merged)
            if self._on_options_saved is not None:
                self._on_options_saved(merged)

            restarting = await self._trigger_restart(ha_session)

        return _json_response(
            200,
            {
                "ok": True,
                "restarting": restarting,
                **build_public_access_state(self._options_ref),
            },
        )


class IngressPanelServer:
    """Lifecycle wrapper running `IngressHandler` over `aiohttp.web` without risking the tunnel."""

    def __init__(
        self,
        handler: IngressHandler,
        *,
        host: str = DEFAULT_INGRESS_HOST,
        port: int = DEFAULT_INGRESS_PORT,
    ) -> None:
        self.handler = handler
        self._host = host
        self._port = int(port)
        self._runner: Any = None
        self._site: Any = None
        self._session: Any = None

    def _to_web_response(self, web_mod: Any, resp: IngressResponse) -> Any:
        return web_mod.Response(
            status=resp.status,
            text=resp.body,
            content_type=resp.content_type,
            charset="utf-8",
            headers=resp.headers,
        )

    async def start(self) -> bool:
        """Start the Ingress aiohttp server. Never raises — logs error and returns False on failure."""
        try:
            import aiohttp
            from aiohttp import web

            self._session = aiohttp.ClientSession()

            async def _on_index(request: Any) -> Any:
                res = self.handler.handle_index(remote=request.remote)
                return self._to_web_response(web, res)

            async def _on_get_options(request: Any) -> Any:
                res = self.handler.handle_get_options(remote=request.remote)
                return self._to_web_response(web, res)

            async def _on_post_options(request: Any) -> Any:
                raw = await request.read()
                res = await self.handler.handle_post_options(
                    remote=request.remote,
                    headers=request.headers,
                    raw_body=raw,
                    ha_session=self._session,
                )
                return self._to_web_response(web, res)

            app = web.Application(client_max_size=_MAX_BODY_BYTES + 1024)
            app.router.add_get("/", _on_index)
            app.router.add_get("/api/options", _on_get_options)
            app.router.add_post("/api/options", _on_post_options)

            self._runner = web.AppRunner(app, access_log=None)
            await self._runner.setup()
            self._site = web.TCPSite(self._runner, self._host, self._port)
            await self._site.start()
            _LOGGER.info("Panel boczny Ingress uruchomiony na porcie %d.", self._port)
            return True
        except Exception as exc:
            _LOGGER.error(
                "Nie udało się uruchomić serwera panelu bocznego Ingress (%s). Tunel WSS działa dalej.",
                type(exc).__name__,
            )
            await self.stop()
            return False

    async def stop(self) -> None:
        """Cleanly stop the Ingress server and its internal HTTP session."""
        try:
            await self.handler.wait_pending_tasks()
        except Exception:
            pass
        if self._runner is not None:
            try:
                await self._runner.cleanup()
            except Exception:
                pass
            self._runner = None
            self._site = None
        if self._session is not None:
            try:
                await self._session.close()
            except Exception:
                pass
            self._session = None
