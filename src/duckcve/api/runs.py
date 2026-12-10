"""Runs: fetching advisories from every source."""

import contextlib
import threading

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from duckcve.auth import SessionDep, TokenPrincipal
from duckcve.models import Run
from duckcve.runner import RunInProgressError, execute, start_run
from duckcve.schemas import RunCreate, RunOut

router = APIRouter(prefix="/runs", tags=["runs"])


@router.get("")
def list_runs(session: SessionDep, limit: int = 20) -> list[RunOut]:
    query = select(Run).order_by(Run.id.desc()).limit(min(limit, 200))
    return [RunOut.model_validate(r) for r in session.scalars(query)]


@router.get("/{run_id}")
def get_run(run_id: int, session: SessionDep) -> RunOut:
    run = session.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    return RunOut.model_validate(run)


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def create_run(
    request: Request, principal: TokenPrincipal, session: SessionDep, body: RunCreate | None = None
) -> RunOut:
    """Start a fetch run in the background. Poll ``GET /runs/{id}`` for the result."""
    state = request.app.state
    try:
        run_id = start_run(state.sessionmaker, principal.name)
    except RunInProgressError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    thread = threading.Thread(
        target=_execute_quietly,
        args=(state, run_id, body.product_ids if body else None),
        name=f"duckcve-run-{run_id}",
        daemon=True,
    )
    state.last_run_thread = thread
    thread.start()
    return RunOut.model_validate(session.get_one(Run, run_id))


def _execute_quietly(state: object, run_id: int, product_ids: list[int] | None) -> None:
    with contextlib.suppress(RunInProgressError):
        execute(
            state.sessionmaker,  # type: ignore[attr-defined]
            state.settings,  # type: ignore[attr-defined]
            run_id,
            product_ids=product_ids,
            client_factory=getattr(state, "http_client_factory", None),
        )
