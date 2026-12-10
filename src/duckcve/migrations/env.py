"""Alembic environment. The database URL comes from the app settings or the alembic config."""

from typing import Any, Literal

from alembic import context
from alembic.autogenerate.api import AutogenContext
from sqlalchemy import Connection

from duckcve import models  # noqa: F401  # registers the tables on Base.metadata
from duckcve.db import Base, make_engine
from duckcve.models import UTCDateTime

config = context.config


def _database_url() -> str:
    url = config.get_main_option("sqlalchemy.url")
    if url:
        return url
    from duckcve.config import get_settings

    return get_settings().database_url


def _render_item(type_: str, obj: Any, _context: AutogenContext) -> str | Literal[False]:
    # Migrations must not import app types, which may change later.
    if type_ == "type" and isinstance(obj, UTCDateTime):
        return "sa.DateTime(timezone=True)"
    return False


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        render_as_batch=True,  # SQLite needs batch mode for ALTER TABLE
        render_item=_render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


existing = config.attributes.get("connection")
if existing is not None:
    _run(existing)
else:
    with make_engine(_database_url()).connect() as conn:
        _run(conn)
