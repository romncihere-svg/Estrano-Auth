from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from app.api.routes import create_auth_router
from app.config import Settings, get_settings
from app.database import SessionLocal, init_db
from app.security import SlidingWindowRateLimiter
from app.services.licensing import LicensingError
from app.services.webhook import WebhookDispatcher


def create_app(settings: Settings | None = None, session_factory=None, webhook_dispatcher: WebhookDispatcher | None = None) -> FastAPI:
    cfg = settings or get_settings()
    factory = session_factory or SessionLocal
    init_db()

    app = FastAPI(title="LicensingSystem Auth API", version="1.0.0", docs_url="/docs", redoc_url=None)
    limiter = SlidingWindowRateLimiter(cfg.RATE_LIMIT_REQUESTS, cfg.RATE_LIMIT_WINDOW_SECONDS)
    dispatcher = webhook_dispatcher or WebhookDispatcher(cfg, factory)
    app.state.webhook_dispatcher = dispatcher

    @app.exception_handler(LicensingError)
    async def _licensing_error_handler(_request: Request, exc: LicensingError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"authorized": False, "code": exc.code, "detail": exc.message},
        )

    @app.exception_handler(ValidationError)
    async def _validation_error_handler(_request: Request, exc: ValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"authorized": False, "code": "VALIDATION_ERROR", "detail": str(exc)},
        )

    app.include_router(create_auth_router(cfg, factory, limiter, dispatcher))
    return app


app = create_app()
