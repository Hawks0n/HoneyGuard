"""HONEYGUARD backend, FastAPI application.

    uvicorn backend.main:app --host 0.0.0.0 --port 8000

Interactive API docs: /docs    Dashboard: /ui/
"""
from __future__ import annotations

import logging
from typing import Annotated

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.api import SECURITY_HEADERS, validation_details
from backend.config import (
    FRONTEND_DIR, Settings, load_dotenv_if_available, load_settings)
from backend.core.service import ApiError, HoneyguardService
from backend.schemas import (
    EventIn, EventOut, EventPage, EventQuery, HeartbeatIn, LimitQuery,
    PageQuery, TimelineQuery)

log = logging.getLogger("honeyguard")


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is None:
        load_dotenv_if_available()
        settings = load_settings()
    svc = HoneyguardService(settings)

    app = FastAPI(
        title="HONEYGUARD Backend",
        description=(
            "Event ingestion, detection and hash-chained tamper-evident "
            "logging for the HONEYGUARD ESP32 IoT honeypot."),
        version="2.0.0",
    )
    app.state.service = svc

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "X-Device-Token"],
        )

    @app.middleware("http")
    async def limits_and_headers(request: Request, call_next):
        if request.method == "POST":
            length = request.headers.get("content-length")
            if length is None or not length.isdigit():
                return JSONResponse(status_code=411, content={"error": {
                    "code": "length_required",
                    "message": "Content-Length is required"}})
            if int(length) > settings.max_body_bytes:
                return JSONResponse(status_code=413, content={"error": {
                    "code": "payload_too_large",
                    "message": f"body exceeds {settings.max_body_bytes} bytes"}})
        response = await call_next(request)
        docs = request.url.path in ("/docs", "/redoc", "/openapi.json")
        for name, value in SECURITY_HEADERS.items():
            # The Swagger page loads its script from a CDN; do not block it.
            if docs and name == "Content-Security-Policy":
                continue
            response.headers.setdefault(name, value)
        return response

    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status, content=exc.body())

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        errors = exc.errors()
        if any(e.get("type") == "json_invalid" for e in errors):
            return JSONResponse(status_code=400, content={"error": {
                "code": "invalid_json",
                "message": "request body is not valid JSON"}})
        return JSONResponse(status_code=422, content={"error": {
            "code": "validation_error",
            "message": "request validation failed",
            "details": validation_details(errors)}})

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException):
        codes = {404: "not_found", 405: "method_not_allowed"}
        return JSONResponse(status_code=exc.status_code, content={"error": {
            "code": codes.get(exc.status_code, "http_error"),
            "message": str(exc.detail)}})

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error for %s %s",
                      request.method, request.url.path)
        return JSONResponse(status_code=500, content={"error": {
            "code": "internal_error", "message": "internal server error"}})

    def device(x_device_token: Annotated[str | None, Header()] = None):
        svc.require_device(x_device_token)

    def admin(authorization: Annotated[str | None, Header()] = None):
        svc.require_admin(authorization)

    Device = [Depends(device)]
    Admin = [Depends(admin)]

    # ------------------------------------------------------------ system

    @app.get("/", tags=["System"])
    def root():
        return {"message": "HONEYGUARD backend is running",
                "status": "online", "dashboard": "/ui/", "docs": "/docs"}

    @app.get("/health", tags=["System"], summary="Liveness")
    def health():
        return svc.health()

    @app.get("/ready", tags=["System"], summary="Readiness (database usable)")
    def ready():
        return svc.ready()

    # ------------------------------------------------------------ events

    @app.post("/attacks", tags=["Events"], dependencies=Device,
              response_model=EventOut, status_code=201,
              summary="Submit one honeypot event",
              responses={200: {"description":
                               "Duplicate of an event already stored",
                               "model": EventOut}})
    def create_attack(event: EventIn):
        status, body = svc.ingest(event)
        return JSONResponse(status_code=status, content=body)

    @app.get("/attacks", tags=["Events"], dependencies=Admin,
             response_model=EventPage, summary="List events (newest first)")
    def list_attacks(query: Annotated[EventQuery, Query()]):
        return svc.list_events(query)

    @app.get("/attacks/{attack_id}", tags=["Events"], dependencies=Admin,
             summary="One event with its block and integrity check")
    def get_attack(attack_id: int):
        return svc.get_event(attack_id)

    # ------------------------------------------------------------- nodes

    @app.post("/nodes/heartbeat", tags=["Nodes"], dependencies=Device,
              summary="Status report from a honeypot node")
    def heartbeat(beat: HeartbeatIn):
        return svc.heartbeat(beat)

    @app.get("/nodes", tags=["Nodes"], dependencies=Admin)
    def nodes():
        return svc.nodes()

    # ------------------------------------------------------------- chain

    @app.get("/blockchain/verify", tags=["Hash chain"], dependencies=Admin,
             summary="Verify every block, event and checkpoint")
    def verify():
        return svc.verify()

    @app.get("/blockchain/blocks", tags=["Hash chain"], dependencies=Admin)
    def blocks(page: Annotated[PageQuery, Query()]):
        return svc.blocks(page.skip, page.limit)

    @app.get("/blockchain/checkpoints", tags=["Hash chain"], dependencies=Admin)
    def checkpoints():
        return svc.checkpoints()

    @app.post("/blockchain/checkpoint", tags=["Hash chain"],
              dependencies=Admin, status_code=201,
              summary="Record (and sign) the current chain head")
    def create_checkpoint():
        return svc.create_checkpoint()

    # --------------------------------------------------------- dashboard

    @app.get("/dashboard/stats", tags=["Dashboard"], dependencies=Admin)
    def stats():
        return svc.stats()

    @app.get("/dashboard/status", tags=["Dashboard"], dependencies=Admin)
    def status():
        return svc.status()

    @app.get("/dashboard/protocols", tags=["Dashboard"], dependencies=Admin)
    def protocols():
        return svc.protocols()

    @app.get("/dashboard/attack-types", tags=["Dashboard"], dependencies=Admin)
    def attack_types():
        return svc.attack_types()

    @app.get("/dashboard/risk-distribution", tags=["Dashboard"],
             dependencies=Admin)
    def risk_distribution():
        return svc.risk_distribution()

    @app.get("/dashboard/severity-distribution", tags=["Dashboard"],
             dependencies=Admin)
    def severity_distribution():
        return svc.severity_distribution()

    @app.get("/dashboard/recent-attacks", tags=["Dashboard"],
             dependencies=Admin)
    def recent_attacks(query: Annotated[LimitQuery, Query()]):
        return svc.recent(query.limit)

    @app.get("/dashboard/attack-timeline", tags=["Dashboard"],
             dependencies=Admin)
    def attack_timeline(query: Annotated[TimelineQuery, Query()]):
        return svc.timeline(query.bucket)

    @app.get("/dashboard/top-sources", tags=["Dashboard"], dependencies=Admin)
    def top_sources(query: Annotated[LimitQuery, Query()]):
        return svc.top_sources(query.limit)

    @app.get("/detection/rules", tags=["Detection"], dependencies=Admin)
    def rules():
        return svc.rules()

    if FRONTEND_DIR.is_dir():
        app.mount("/ui", StaticFiles(directory=str(FRONTEND_DIR), html=True),
                  name="ui")

    return app


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s")

app = create_app()
