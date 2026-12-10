"""Application factory."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import Engine

from duckcve import __version__, api
from duckcve.auth import UserPrincipal
from duckcve.config import AuthMode, Settings, get_settings
from duckcve.db import make_engine, make_sessionmaker
from duckcve.migrate import upgrade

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

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/whoami", include_in_schema=False)
    def whoami(principal: UserPrincipal) -> dict[str, str]:
        """Shows who the proxy says you are; useful when setting up forward auth."""
        return {"principal": principal.name}

    return app
