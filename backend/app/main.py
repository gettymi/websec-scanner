"""Punkt wejścia API (FastAPI).

Uruchomienie lokalne:
    uvicorn app.main:app --reload
Dokumentacja API: http://localhost:8000/docs
"""

import asyncio
import logging

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .checks import ALL_CHECKS
from .config import settings
from .models import ScanReport, ScanRequest
from .scanner import ScanFetchError, run_scan
from .utils.url import InvalidTargetError, UnsafeTargetError

logging.basicConfig(level=logging.INFO)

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


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/checks")
async def list_checks() -> list[dict]:
    """Lista dostępnych modułów – przydatna dla frontendu."""
    return [{"id": c.id, "name": c.name} for c in ALL_CHECKS]


@app.post("/api/scan", response_model=ScanReport)
async def scan(request: ScanRequest) -> ScanReport:
    try:
        return await asyncio.wait_for(run_scan(request.url), timeout=settings.scan_timeout)
    except (InvalidTargetError, UnsafeTargetError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ScanFetchError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="Skan trwał zbyt długo.") from exc
