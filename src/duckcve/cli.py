"""Command line: ``duckcve serve`` and API token management."""

import argparse
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from duckcve.auth import hash_token, new_token
from duckcve.config import get_settings
from duckcve.db import make_engine, make_sessionmaker
from duckcve.migrate import upgrade
from duckcve.models import ApiToken, Product, Run


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from duckcve.main import create_app

    uvicorn.run(
        create_app(),
        host=args.host,
        port=args.port,
        # The client address must stay the direct peer: it is checked against
        # DUCKCVE_TRUSTED_PROXIES. Never take it from X-Forwarded-For.
        proxy_headers=False,
        server_header=False,
    )
    return 0


def _fetch(args: argparse.Namespace) -> int:
    from duckcve.runner import RunInProgressError, execute, start_run

    factory = _sessionmaker()
    product_ids = None
    if args.product:
        with factory() as session:
            products = {p.name: p.id for p in session.scalars(select(Product))}
        missing = [name for name in args.product if name not in products]
        if missing:
            print(f"unknown product(s): {', '.join(missing)}", file=sys.stderr)
            return 1
        product_ids = [products[name] for name in args.product]
    try:
        run_id = start_run(factory, "cli")
        status = execute(factory, get_settings(), run_id, product_ids=product_ids)
    except RunInProgressError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    with factory() as session:
        run = session.get_one(Run, run_id)
        for result in run.results:
            mark = "ok  " if result["ok"] else "FAIL"
            detail = result.get("error") or f"{result.get('count', 0)} item(s)"
            print(f"{mark} {result['step']}: {detail}")
    print(f"run {run_id}: {status}")
    return 0 if status == "ok" else 2


def _sessionmaker() -> sessionmaker[Session]:
    engine = make_engine(get_settings().database_url)
    upgrade(engine)
    return make_sessionmaker(engine)


def _token_create(args: argparse.Namespace) -> int:
    with _sessionmaker()() as session:
        if session.scalar(select(ApiToken).where(ApiToken.name == args.name)) is not None:
            print(f"a token named '{args.name}' already exists", file=sys.stderr)
            return 1
        token = new_token()
        session.add(
            ApiToken(
                name=args.name, token_hash=hash_token(token), prefix=token[:9], created_by="cli"
            )
        )
        session.commit()
    print(token)
    print("Store it now; it cannot be shown again.", file=sys.stderr)
    return 0


def _token_list(_args: argparse.Namespace) -> int:
    with _sessionmaker()() as session:
        for t in session.scalars(select(ApiToken).order_by(ApiToken.name)):
            last = t.last_used_at.isoformat(timespec="minutes") if t.last_used_at else "never"
            print(f"{t.name}\t{t.prefix}…\tcreated {t.created_at:%Y-%m-%d}\tlast used {last}")
    return 0


def _token_revoke(args: argparse.Namespace) -> int:
    with _sessionmaker()() as session:
        token = session.scalar(select(ApiToken).where(ApiToken.name == args.name))
        if token is None:
            print(f"no token named '{args.name}'", file=sys.stderr)
            return 1
        session.delete(token)
        session.commit()
    print(f"revoked '{args.name}'")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="duckcve")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the web server (runs migrations first)")
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104  # inside the container
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=_serve)

    fetch = sub.add_parser("fetch", help="fetch advisories now and update findings")
    fetch.add_argument("--product", action="append", help="only this product (repeatable)")
    fetch.set_defaults(func=_fetch)

    token = sub.add_parser("token", help="manage API tokens").add_subparsers(
        dest="token_command", required=True
    )
    create = token.add_parser("create", help="create a token and print it once")
    create.add_argument("name")
    create.set_defaults(func=_token_create)
    token.add_parser("list", help="list tokens").set_defaults(func=_token_list)
    revoke = token.add_parser("revoke", help="delete a token")
    revoke.add_argument("name")
    revoke.set_defaults(func=_token_revoke)

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
