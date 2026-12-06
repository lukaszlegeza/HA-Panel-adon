"""Emergency access (v0.3.13): a short, fixed list of recovery actions through the Supervisor.

No shell, no arbitrary Supervisor paths. Gated by the `access_emergency` switch (default off).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # ha_bridge imports crypto, which imports this module
    import aiohttp

    from .ha_bridge import HomeAssistantBridge

LOG_SOURCES = {"core": "core/logs", "supervisor": "supervisor/logs", "host": "host/logs"}
POST_ACTIONS = {
    "core_check": "core/check",
    "core_restart": "core/restart",
    "supervisor_restart": "supervisor/restart",
    "host_reboot": "host/reboot",
}
ACTIONS = frozenset({"logs", "list_entries", "delete_entry", *POST_ACTIONS})
_ENTRY_ID_RE = re.compile(r"[A-Za-z0-9]{10,64}")
_MAX_LOG_CHARS = 65536


def validate_emergency_params(params: dict[str, Any] | None) -> dict[str, Any]:
    p = params or {}
    action = p.get("action")
    if action not in ACTIONS:
        raise ValueError("Nieznana akcja awaryjna.")
    out: dict[str, Any] = {"action": action}
    if action == "logs":
        if p.get("source") not in LOG_SOURCES:
            raise ValueError("Źródło logów: core, supervisor lub host.")
        out["source"] = p["source"]
    elif action == "delete_entry":
        entry_id = p.get("entry_id")
        if not isinstance(entry_id, str) or not _ENTRY_ID_RE.fullmatch(entry_id):
            raise ValueError("Nieprawidłowy identyfikator wpisu integracji.")
        out["entry_id"] = entry_id
    extra = set(p) - set(out)
    if extra:
        raise ValueError("Niedozwolone parametry: " + ", ".join(sorted(extra)))
    return out


async def run_emergency(
    bridge: HomeAssistantBridge, session: aiohttp.ClientSession, params: dict[str, Any]
) -> dict[str, Any]:
    from .ha_bridge import HABridgeError

    action = params["action"]
    if action == "logs":
        text = await bridge.supervisor_text(session, LOG_SOURCES[params["source"]])
        return {"log": text[-_MAX_LOG_CHARS:]}
    if action == "list_entries":
        entries = await bridge._rest_json(session, "GET", "config/config_entries/entry")
        return {
            "entries": [
                {k: e.get(k) for k in ("entry_id", "domain", "title", "state")}
                for e in (entries if isinstance(entries, list) else [])
            ]
        }
    if action == "delete_entry":
        await bridge._rest_json(session, "DELETE", f"config/config_entries/entry/{params['entry_id']}")
        return {"ok": True}
    try:
        res = await bridge.supervisor_action(session, "POST", POST_ACTIONS[action])
    except HABridgeError as exc:
        # restarts cut the connection or time out while the target goes down
        if action in ("core_restart", "supervisor_restart", "host_reboot") and exc.code == "connection_error":
            return {"ok": True, "note": "Polecenie wysłane; usługa się restartuje."}
        raise
    return {"ok": True, "result": res.get("data")}
