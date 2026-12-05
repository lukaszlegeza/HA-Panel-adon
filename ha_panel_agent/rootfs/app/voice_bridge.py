"""Local Wyoming TCP ports (Piper TTS, Whisper STT) bridged to the panel over WSS.

Wyoming has no authentication, so the ports are not published on the host and the instance secret
is added on the add-on -> panel leg. One TCP connection is one WebSocket, bytes are passed unchanged.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)

VOICE_PORTS: dict[str, int] = {"tts": 10200, "stt": 10300}
VOICE_WS_PATH = "/ws/voice/"
_CHUNK = 65536


class VoiceBridge:
    def __init__(
        self,
        *,
        enabled: Callable[[str], bool],
        endpoint: Callable[[str], tuple[str, str] | None],
        host: str = "0.0.0.0",
        ports: dict[str, int] | None = None,
    ) -> None:
        """`enabled(kind)` gates new connections; `endpoint(kind)` returns `(ws_url, secret)`."""
        self._enabled = enabled
        self._endpoint = endpoint
        self._host = host
        self._ports = dict(ports or VOICE_PORTS)
        self._servers: list[asyncio.Server] = []
        self._session: aiohttp.ClientSession | None = None

    async def start(self, session: aiohttp.ClientSession) -> None:
        self._session = session
        for kind, port in self._ports.items():
            try:
                server = await asyncio.start_server(
                    lambda r, w, k=kind: self._handle(k, r, w), self._host, port
                )
            except OSError as exc:
                _LOGGER.error("Nie można otworzyć portu Wyoming %s (%s): %s", port, kind, exc)
                continue
            self._servers.append(server)

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
        self._servers.clear()

    async def _handle(self, kind: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            target = self._endpoint(kind) if self._enabled(kind) else None
            if target is None or self._session is None:
                return
            url, secret = target
            async with self._session.ws_connect(
                url, headers={"Authorization": f"Bearer {secret}"}, heartbeat=30
            ) as ws:
                await self._pipe(ws, reader, writer)
        except Exception as exc:
            _LOGGER.warning("Most głosowy (%s) przerwany: %s", kind, type(exc).__name__)
        finally:
            writer.close()

    @staticmethod
    async def _pipe(ws: Any, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async def upstream() -> None:
            while data := await reader.read(_CHUNK):
                await ws.send_bytes(data)

        async def downstream() -> None:
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.BINARY:
                    break
                writer.write(msg.data)
                await writer.drain()

        tasks = [asyncio.create_task(upstream()), asyncio.create_task(downstream())]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
