"""Static shell for the M2 conversation repair console.

This is the S1 server slice: it serves the copied v1.2.2 UI unchanged and does
not contain any verdict, scoring or pipeline logic. The functional API/SSE
layers arrive in later plan stages.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api import router as api_router
from app.fixture import snapshot

BASE_DIR = Path(__file__).resolve().parent
UI_ROOT = BASE_DIR / "static" / "ui"

app = FastAPI(title="BinaryRepair conversation console")
app.include_router(api_router)
app.mount("/ui", StaticFiles(directory=UI_ROOT, html=True), name="ui")


@app.middleware("http")
async def no_cache_ui_html(request, call_next):
    """The console is a local app; never let a stale HTML shell hide fixes."""
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/ui"):
        content_type = response.headers.get("content-type", "")
        never_cache = (
            content_type.startswith("text/html")
            or content_type.startswith("text/css")
            or content_type.startswith("application/javascript")
            or content_type.startswith("text/javascript")
            or path.endswith((".mjs", ".js", ".css"))
        )
        response.headers["Cache-Control"] = (
            "no-store, max-age=0" if never_cache else "no-cache, max-age=0, must-revalidate"
        )
    return response


@app.get("/healthz")
def healthz() -> dict[str, bool]:
    return {"ok": True}


@app.get("/welcome", include_in_schema=False)
def welcome() -> FileResponse:
    return FileResponse(UI_ROOT / "welcome" / "index.html")


@app.get("/workspaces", include_in_schema=False)
def workspaces_page() -> FileResponse:
    """Unified four-workspace surface; conversation/archive/G4 routes stay separate."""
    return FileResponse(UI_ROOT / "workspaces" / "index.html")


@app.get("/", include_in_schema=False)
def index() -> RedirectResponse:
    return RedirectResponse("/welcome", status_code=303)


@app.get("/api/fixture")
def fixture_snapshot() -> dict:
    """Read-only S2 data: frozen fixture, contract and corpus (no verdict)."""
    return snapshot()


