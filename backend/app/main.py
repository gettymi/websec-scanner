"""Punkt wejścia aplikacji (FastAPI): API skanera i strona dla użytkownika.

Uruchomienie lokalne:
    uvicorn app.main:app --reload
Strona: http://localhost:8000
Dokumentacja API: http://localhost:8000/docs
"""

import asyncio
import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .checks import ALL_CHECKS
from .config import settings
from .models import ScanReport, ScanRequest
from .scanner import ScanFetchError, run_scan
from .utils.url import InvalidTargetError, UnsafeTargetError

logging.basicConfig(level=logging.INFO)

STATIC_DIR = Path(__file__).parent / "static"

# Strona skanera sama spełnia to, co sprawdza u innych.
# Swagger UI (/docs) ładuje skrypty z CDN, więc tam CSP nie ustawiamy.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; img-src 'self' data:; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")

app = FastAPI(
    title="WebSec Scanner",
    description="Pasywny skaner podstawowych zabezpieczeń stron internetowych.",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    if not request.url.path.startswith(DOCS_PATHS):
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/checks")
async def list_checks() -> list[dict]:
    """Lista dostępnych modułów."""
    return [{"id": c.id, "name": c.name} for c in ALL_CHECKS]


@app.post("/api/scan", response_model=ScanReport)
async def scan(request: ScanRequest) -> ScanReport:
    try:
        return await asyncio.wait_for(run_scan(request.url), timeout=settings.scan_timeout)
    except (InvalidTargetError, UnsafeTargetError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ScanFetchError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="Skan trwał zbyt długo.") from exc
