"""Entrypoint for the HA Panel Agent Home Assistant Add-on."""

from __future__ import annotations

import asyncio
import logging
import os
import signal

from .const import (
    ADDON_VERSION,
    DEFAULT_CREDENTIALS_PATH,
    DEFAULT_INGRESS_HOST,
    DEFAULT_INGRESS_PORT,
    DEFAULT_OPTIONS_PATH,
    OPT_LOG_LEVEL,
)
from .ingress import IngressHandler, IngressPanelServer
from .state_store import CredentialsStore, load_addon_options
from .tunnel_agent import HAPanelAddonAgent


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, str(level_name or "INFO").upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


async def _amain() -> None:
    options_path = os.environ.get("HA_PANEL_OPTIONS_PATH", DEFAULT_OPTIONS_PATH)
    creds_path = os.environ.get("HA_PANEL_CREDENTIALS_PATH", DEFAULT_CREDENTIALS_PATH)
    ingress_host = os.environ.get("HA_PANEL_INGRESS_HOST", DEFAULT_INGRESS_HOST)
    ingress_port = int(os.environ.get("HA_PANEL_INGRESS_PORT", str(DEFAULT_INGRESS_PORT)))

    options = load_addon_options(options_path)
    _configure_logging(str(options.get(OPT_LOG_LEVEL, "info")))
    logging.getLogger(__name__).info("Uruchamianie HA Panel Agent Add-on v%s", ADDON_VERSION)

    agent = HAPanelAddonAgent(options, store=CredentialsStore(creds_path))
    ingress_handler = IngressHandler(
        options_ref=agent.options,
        bridge=agent.bridge,
        options_path=options_path,
    )
    ingress_server = IngressPanelServer(
        ingress_handler,
        host=ingress_host,
        port=ingress_port,
    )

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, agent.stop)
        except NotImplementedError:
            pass

    # Ingress server failure MUST NOT prevent or stop the WSS tunnel.
    try:
        await ingress_server.start()
    except Exception as exc:
        logging.getLogger(__name__).error(
            "Nieoczekiwany błąd startu serwera Ingress (%s). Tunel WSS działa dalej.",
            type(exc).__name__,
        )

    try:
        await agent.run_forever()
    finally:
        await ingress_server.stop()


def main() -> None:
    asyncio.run(_amain())


if __name__ == "__main__":
    main()
