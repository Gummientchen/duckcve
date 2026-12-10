"""Runtime settings (schedule, thresholds), the overview, and sending the digest on demand."""

import logging

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from duckcve import notify, runtime_settings
from duckcve.auth import SessionDep
from duckcve.importance import important_findings
from duckcve.runtime_settings import RuntimeSettings
from duckcve.schemas import OverviewItem, SendResult, SettingsOut, SettingsUpdate

log = logging.getLogger("duckcve.settings")
router = APIRouter(tags=["settings"])


def _out(request: Request, rs: RuntimeSettings) -> SettingsOut:
    scheduler = getattr(request.app.state, "scheduler", None)
    runs = scheduler.next_runs() if scheduler else {}
    return SettingsOut(
        **rs.model_dump(), next_fetch=runs.get("fetch"), next_digest=runs.get("digest")
    )


@router.get("/settings")
def get_settings(request: Request, session: SessionDep) -> SettingsOut:
    return _out(request, runtime_settings.load(session))


@router.patch("/settings")
def update_settings(request: Request, body: SettingsUpdate, session: SessionDep) -> SettingsOut:
    """Change the schedule or thresholds. Cron expressions use five fields (``0 5 * * *``)."""
    current = runtime_settings.load(session)
    try:
        updated = RuntimeSettings.model_validate(
            {**current.model_dump(), **body.model_dump(exclude_none=True)}
        )
    except ValidationError as exc:
        messages = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, messages) from exc
    runtime_settings.save(session, updated)
    session.commit()
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler:
        scheduler.apply(updated)
        log.info("schedule changed: %s", scheduler.describe())
    return _out(request, updated)


@router.get("/overview", tags=["findings"])
def overview(session: SessionDep) -> list[OverviewItem]:
    """Open findings that matter, most urgent first.

    Order: known exploited, critical, public, affected, CVSS, EPSS.
    """
    rs = runtime_settings.load(session)
    return [
        OverviewItem(**a.out.model_dump(), urgent=a.urgent, public=a.public)
        for a in important_findings(session, rs)
    ]


@router.post("/digest", tags=["notifications"])
def send_digest_now(request: Request, session: SessionDep) -> SendResult:
    """Send the digest now instead of waiting for its schedule."""
    rs = runtime_settings.load(session)
    return SendResult(delivered=notify.send_digest(session, request.app.state.settings, rs))
