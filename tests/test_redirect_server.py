from __future__ import annotations

import asyncio

import httpx
import pytest

from phalanx.core.exceptions import RedirectServerError
from phalanx.core.redirect_server import RedirectServer


def test_redirect_server_health_and_stop() -> None:
    async def scenario() -> None:
        server = RedirectServer(port=0)
        base = await server.start()
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(f"{base}/health")
            assert response.status_code == 200
            assert response.text == "OK"
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_redirect_server_rejects_occupied_port() -> None:
    async def scenario() -> None:
        first = RedirectServer(port=0)
        await first.start()
        try:
            second = RedirectServer(port=first._actual_port)
            with pytest.raises(RedirectServerError):
                await second.start()
        finally:
            await first.stop()

    asyncio.run(scenario())
