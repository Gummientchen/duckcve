"""Alembic environment. The database URL comes from the app settings or the alembic config."""

from alembic import context
from sqlalchemy import Connection

from duckcve import models  # noqa: F401  # registers the tables on Base.metadata
from duckcve.db import Base, make_engine

config = context.config


def _database_url() -> str:
    url = config.get_main_option("sqlalchemy.url")
    if url:
        return url
    from duckcve.config import get_settings

    return get_settings().database_url


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        render_as_batch=True,  # SQLite needs batch mode for ALTER TABLE
    )
    with context.begin_transaction():
        context.run_migrations()


existing = config.attributes.get("connection")
if existing is not None:
    _run(existing)
else:
    with make_engine(_database_url()).connect() as conn:
        _run(conn)
