"""Cron schedule for fetch runs and the daily digest, changeable at runtime."""

import contextlib
import logging
from datetime import datetime
from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy.orm import Session, sessionmaker

from duckcve import notify, runtime_settings
from duckcve.config import Settings
from duckcve.runner import RunInProgressError, execute, start_run
from duckcve.runtime_settings import RuntimeSettings

log = logging.getLogger("duckcve.scheduler")


class Scheduler:
    def __init__(self, factory: sessionmaker[Session], settings: Settings) -> None:
        self.factory = factory
        self.settings = settings
        self._scheduler = BackgroundScheduler(
            job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 3600}
        )

    def start(self) -> None:
        with self.factory() as session:
            self.apply(runtime_settings.load(session))
        self._scheduler.start()
        log.info("scheduler started: %s", self.describe())

    def shutdown(self) -> None:
        with contextlib.suppress(Exception):
            self._scheduler.shutdown(wait=False)

    def apply(self, rs: RuntimeSettings) -> None:
        zone = ZoneInfo(rs.timezone)
        self._scheduler.add_job(
            self.fetch,
            CronTrigger.from_crontab(rs.fetch_cron, timezone=zone),
            id="fetch",
            replace_existing=True,
        )
        self._scheduler.add_job(
            self.digest,
            CronTrigger.from_crontab(rs.digest_cron, timezone=zone),
            id="digest",
            replace_existing=True,
        )

    def describe(self) -> str:
        return ", ".join(
            f"next {job} {when:%Y-%m-%d %H:%M %Z}" if when else f"{job} paused"
            for job, when in self.next_runs().items()
        )

    def next_runs(self) -> dict[str, datetime | None]:
        return {job.id: job.next_run_time for job in self._scheduler.get_jobs()}

    def fetch(self) -> None:
        try:
            run_id = start_run(self.factory, "schedule")
            execute(self.factory, self.settings, run_id)
        except RunInProgressError:
            log.info("scheduled fetch skipped: a run is in progress")
        except Exception:
            log.exception("scheduled fetch failed")

    def digest(self) -> None:
        try:
            with self.factory() as session:
                sent = notify.send_digest(session, self.settings, runtime_settings.load(session))
            log.info("digest sent to %s target(s)", sent)
        except Exception:
            log.exception("digest failed")
