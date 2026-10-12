"""Orkiestrator skanu: pobiera stronę raz, uruchamia moduły równolegle, liczy ocenę."""

import asyncio
import logging
import time
from datetime import datetime, timezone

import httpx

from .checks import ALL_CHECKS
from .checks.base import BaseCheck
from .config import settings
from .grading import calculate_score, score_to_grade
from .models import CheckResult, ScanContext, ScanReport
from .utils.http import make_client
from .utils.url import ensure_public_host, get_hostname, normalize_url

logger = logging.getLogger(__name__)


class ScanFetchError(RuntimeError):
    """Nie udało się pobrać strony (brak połączenia, timeout itp.)."""


async def _download(url: str, verify: bool) -> tuple[httpx.Response, bytes, list[str]]:
    async with make_client(verify=verify) as client:
        async with client.stream("GET", url) as response:
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= settings.max_body_bytes:
                    break
            body = b"".join(chunks)[: settings.max_body_bytes]

            # Ciasteczka ustawiane także na stronach pośrednich (przekierowaniach)
            set_cookies: list[str] = []
            for resp in [*response.history, response]:
                set_cookies.extend(resp.headers.get_list("set-cookie"))
            return response, body, set_cookies


async def fetch_context(url: str) -> ScanContext:
    ctx = ScanContext(target_url=url, hostname=get_hostname(url))

    try:
        response, body, set_cookies = await _download(url, verify=True)
    except httpx.ConnectError as exc:
        if "certificate" not in str(exc).lower():
            raise ScanFetchError(f"Nie udało się połączyć ze stroną: {exc}") from exc
        # Certyfikat jest nieprawidłowy – zapamiętujemy to i pobieramy stronę
        # bez weryfikacji, żeby móc sprawdzić pozostałe elementy.
        ctx.tls_verify_error = str(exc)
        try:
            response, body, set_cookies = await _download(url, verify=False)
        except httpx.HTTPError as exc2:
            raise ScanFetchError(f"Nie udało się pobrać strony: {exc2}") from exc2
    except httpx.TooManyRedirects as exc:
        raise ScanFetchError("Strona wykonuje zbyt wiele przekierowań.") from exc
    except httpx.TimeoutException as exc:
        raise ScanFetchError("Strona nie odpowiedziała w wyznaczonym czasie.") from exc
    except httpx.HTTPError as exc:
        raise ScanFetchError(f"Nie udało się pobrać strony: {exc}") from exc

    ctx.final_url = str(response.url)
    ctx.status_code = response.status_code
    ctx.headers = {k.lower(): ", ".join(response.headers.get_list(k)) for k in response.headers.keys()}
    ctx.set_cookies = set_cookies
    ctx.body = body.decode(response.encoding or "utf-8", errors="replace")
    return ctx


async def _run_check(check: BaseCheck, ctx: ScanContext) -> CheckResult:
    start = time.perf_counter()
    try:
        findings = await check.run(ctx)
        error = None
    except Exception as exc:  # jeden zepsuty moduł nie może przerwać całego skanu
        logger.exception("Check %s failed", check.id)
        findings, error = [], f"Moduł zakończył się błędem: {exc}"
    return CheckResult(
        check_id=check.id,
        name=check.name,
        findings=findings,
        error=error,
        duration_ms=int((time.perf_counter() - start) * 1000),
    )


async def run_scan(raw_url: str, checks: list[BaseCheck] | None = None) -> ScanReport:
    started_at = datetime.now(timezone.utc)
    start = time.perf_counter()

    url = normalize_url(raw_url)
    await ensure_public_host(get_hostname(url), settings.allow_private_targets)

    try:
        ctx = await fetch_context(url)
    except ScanFetchError:
        # Użytkownik wpisał sam adres (bez http/https) i HTTPS nie działa –
        # próbujemy jeszcze zwykłego HTTP. Brak HTTPS wykaże moduł TLS.
        if "://" in raw_url or not url.startswith("https://"):
            raise
        url = "http://" + url.removeprefix("https://")
        ctx = await fetch_context(url)

    selected = checks if checks is not None else ALL_CHECKS
    results = list(await asyncio.gather(*(_run_check(c, ctx) for c in selected)))

    score = calculate_score(results)
    return ScanReport(
        target=url,
        final_url=ctx.final_url,
        started_at=started_at,
        duration_ms=int((time.perf_counter() - start) * 1000),
        score=score,
        grade=score_to_grade(score),
        results=results,
    )
