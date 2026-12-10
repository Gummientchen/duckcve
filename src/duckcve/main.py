"""Application factory."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from starlette.exceptions import HTTPException as StarletteHTTPException

from duckcve import __version__, api
from duckcve.auth import UserPrincipal
from duckcve.config import AuthMode, Settings, get_settings
from duckcve.db import make_engine, make_sessionmaker
from duckcve.migrate import upgrade
from duckcve.ui import common as ui_common
from duckcve.ui import routes as ui_routes

log = logging.getLogger("duckcve")


def create_app(settings: Settings | None = None, engine: Engine | None = None) -> FastAPI:
    settings = settings or get_settings()
    engine = engine or make_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if settings.auth_mode is AuthMode.NONE:
            log.warning(
                "DUCKCVE_AUTH_MODE=none: the web UI and the API are open to anyone who can reach "
                "them. Use this for local testing only."
            )
        elif not settings.trusted_proxies:
            log.warning("DUCKCVE_TRUSTED_PROXIES is empty: every web UI request will be rejected.")
        if settings.github_token is None:
            log.warning(
                "DUCKCVE_GITHUB_TOKEN is not set: GitHub allows only 60 requests per hour, and "
                "fetches with many GitHub repositories will fail partly. See the README."
            )
        upgrade(engine)
        scheduler = None
        if settings.scheduler_enabled:
            from duckcve.scheduler import Scheduler

            scheduler = Scheduler(app.state.sessionmaker, settings)
            scheduler.start()
        app.state.scheduler = scheduler
        yield
        if scheduler:
            scheduler.shutdown()
        engine.dispose()

    app = FastAPI(
        title="duckCVE",
        version=__version__,
        summary="Self-hosted CVE and security advisory watcher",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.sessionmaker = make_sessionmaker(engine)
    app.include_router(api.router)
    app.include_router(ui_routes.router)
    app.mount("/static", StaticFiles(directory=ui_common.HERE / "static"), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response: Response = await call_next(request)
        if not request.url.path.startswith("/api/docs"):
            for name, value in ui_common.SECURITY_HEADERS.items():
                response.headers.setdefault(name, value)
        return response

    @app.exception_handler(StarletteHTTPException)
    async def html_errors(request: Request, exc: StarletteHTTPException) -> Response:
        """The UI gets an HTML page; the API and health checks keep JSON."""
        path = request.url.path
        wants_html = "text/html" in request.headers.get("accept", "")
        if path.startswith(("/api", "/healthz", "/whoami", "/static")) or not wants_html:
            return await http_exception_handler(request, exc)
        return ui_common.templates.TemplateResponse(
            request,
            "error.html",
            {"status_code": exc.status_code, "detail": exc.detail, "path": path},
            status_code=exc.status_code,
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/whoami", include_in_schema=False)
    def whoami(principal: UserPrincipal) -> dict[str, str]:
        """Shows who the proxy says you are; useful when setting up forward auth."""
        return {"principal": principal.name}

    return app
