"""Framework-neutral request dispatcher used by the lite server.

The FastAPI app (backend/main.py) declares the same routes explicitly so it
can publish OpenAPI docs; both end in the same HoneyguardService methods and
both are exercised by the same API test suite."""
from __future__ import annotations

import json
import re

from pydantic import ValidationError

from backend.core.service import ApiError, HoneyguardService
from backend.schemas import (
    EventIn, EventQuery, HeartbeatIn, LimitQuery, PageQuery, TimelineQuery)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store",
}


def validation_details(exc: ValidationError | list) -> list[dict]:
    errors = exc.errors() if isinstance(exc, ValidationError) else exc
    details = []
    for err in errors:
        loc = [str(part) for part in err.get("loc", ())]
        if loc and loc[0] in ("body", "query", "path", "header"):
            loc = loc[1:]
        details.append({"field": ".".join(loc), "message": err.get("msg", "")})
    return details


def _model(cls, data: dict):
    try:
        return cls(**data)
    except ValidationError as exc:
        raise ApiError(422, "validation_error", "request validation failed",
                       validation_details(exc)) from exc


def _json_body(raw: bytes) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ApiError(400, "invalid_json",
                       "request body is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ApiError(422, "validation_error", "request validation failed",
                       [{"field": "", "message": "body must be a JSON object"}])
    return data


def dispatch(svc: HoneyguardService, method: str, path: str,
             query: dict[str, str], headers, body: bytes) -> tuple[int, object]:
    """Return (status, JSON-serialisable body). Raises ApiError."""
    device = lambda: svc.require_device(headers.get("x-device-token"))   # noqa: E731
    admin = lambda: svc.require_admin(headers.get("authorization"))      # noqa: E731
    path = path.rstrip("/") or "/"

    if method == "GET":
        if path == "/":
            return 200, {"message": "HONEYGUARD backend is running",
                         "status": "online", "dashboard": "/ui/",
                         "docs": "/docs"}
        if path == "/health":
            return 200, svc.health()
        if path == "/ready":
            return 200, svc.ready()

        admin()
        if path == "/attacks":
            return 200, svc.list_events(_model(EventQuery, query))
        match = re.fullmatch(r"/attacks/(\d{1,18})", path)
        if match:
            return 200, svc.get_event(int(match.group(1)))
        if path == "/nodes":
            return 200, svc.nodes()
        if path == "/blockchain/verify":
            return 200, svc.verify()
        if path == "/blockchain/blocks":
            page = _model(PageQuery, query)
            return 200, svc.blocks(page.skip, page.limit)
        if path == "/blockchain/checkpoints":
            return 200, svc.checkpoints()
        if path == "/dashboard/stats":
            return 200, svc.stats()
        if path == "/dashboard/status":
            return 200, svc.status()
        if path == "/dashboard/protocols":
            return 200, svc.protocols()
        if path == "/dashboard/attack-types":
            return 200, svc.attack_types()
        if path == "/dashboard/risk-distribution":
            return 200, svc.risk_distribution()
        if path == "/dashboard/severity-distribution":
            return 200, svc.severity_distribution()
        if path == "/dashboard/recent-attacks":
            return 200, svc.recent(_model(LimitQuery, query).limit)
        if path == "/dashboard/attack-timeline":
            return 200, svc.timeline(_model(TimelineQuery, query).bucket)
        if path == "/dashboard/top-sources":
            return 200, svc.top_sources(_model(LimitQuery, query).limit)
        if path == "/detection/rules":
            return 200, svc.rules()

    elif method == "POST":
        if path == "/attacks":
            device()
            return svc.ingest(_model(EventIn, _json_body(body)))
        if path == "/nodes/heartbeat":
            device()
            return 200, svc.heartbeat(_model(HeartbeatIn, _json_body(body)))
        if path == "/blockchain/checkpoint":
            admin()
            return 201, svc.create_checkpoint()

    known = {"/attacks", "/nodes/heartbeat", "/blockchain/checkpoint"}
    if path in known or method not in ("GET", "POST"):
        raise ApiError(405, "method_not_allowed", "method not allowed")
    raise ApiError(404, "not_found", "no such endpoint")
