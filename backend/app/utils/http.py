"""Wspólny klient HTTP z ochroną przed SSRF dla wszystkich modułów."""

import httpx

from ..config import settings
from .url import ensure_public_host


async def guard_request(request: httpx.Request) -> None:
    """Sprawdza KAŻDE żądanie, także po przekierowaniu – blokuje SSRF przez redirect."""
    await ensure_public_host(request.url.host, settings.allow_private_targets)


def make_client(
    verify: bool = True,
    follow_redirects: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Tworzy klienta HTTP. `transport` pozwala w testach podmienić sieć na atrapę."""
    return httpx.AsyncClient(
        follow_redirects=follow_redirects,
        max_redirects=settings.max_redirects,
        timeout=settings.http_timeout,
        verify=verify,
        headers={"User-Agent": settings.user_agent},
        event_hooks={"request": [guard_request]},
        transport=transport,
    )
