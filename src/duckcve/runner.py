"""A fetch run: read every source for every product, store, re-evaluate findings."""

import logging
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from duckcve import notify, runtime_settings
from duckcve.config import Settings
from duckcve.findings import evaluate_installation
from duckcve.ingest import remove_stale, store
from duckcve.models import (
    Advisory,
    AdvisoryAlias,
    Finding,
    FindingState,
    KevEntry,
    Product,
    Run,
    RunStatus,
    Source,
)
from duckcve.sources import FetchedAdvisory, SourceError, epss, github, kev, make_client, osv
from duckcve.sources.nvd import NvdClient

log = logging.getLogger("duckcve.runner")
_lock = threading.Lock()


class RunInProgressError(RuntimeError):
    pass


def start_run(factory: sessionmaker[Session], trigger: str) -> int:
    """Create the run row. Raises :class:`RunInProgressError` if another run holds the lock."""
    if _lock.locked():
        raise RunInProgressError("a run is already in progress")
    with factory() as session:
        # A run left "running" by a crash or restart can never finish; close it.
        for stale in session.scalars(select(Run).where(Run.status == RunStatus.RUNNING)):
            stale.status = RunStatus.FAILED
            stale.finished_at = datetime.now(UTC)
            stale.results = [*stale.results, {"step": "run", "ok": False, "error": "interrupted"}]
        run = Run(trigger=trigger)
        session.add(run)
        session.commit()
        return run.id


def execute(
    factory: sessionmaker[Session],
    settings: Settings,
    run_id: int,
    *,
    product_ids: Iterable[int] | None = None,
    client_factory: Callable[[], httpx2.Client] | None = None,
) -> RunStatus:
    if not _lock.acquire(blocking=False):
        raise RunInProgressError("a run is already in progress")
    try:
        client = (client_factory or (lambda: make_client(settings.http_timeout)))()
        with client, factory() as session:
            try:
                return _execute(session, settings, run_id, client, product_ids)
            except Exception as exc:
                log.exception("run %s crashed", run_id)
                session.rollback()
                run = session.get_one(Run, run_id)
                run.status = RunStatus.FAILED
                run.finished_at = datetime.now(UTC)
                run.results = [
                    *run.results,
                    {"step": "run", "ok": False, "error": f"{type(exc).__name__}: {exc}"},
                ]
                session.commit()
                return RunStatus.FAILED
    finally:
        _lock.release()


def _execute(
    session: Session,
    settings: Settings,
    run_id: int,
    client: httpx2.Client,
    product_ids: Iterable[int] | None,
) -> RunStatus:
    run = session.get_one(Run, run_id)
    results: list[dict[str, Any]] = []
    nvd = NvdClient(
        client, settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
    )
    token = settings.github_token.get_secret_value() if settings.github_token else None

    query = select(Product).order_by(Product.name)
    if product_ids is not None:
        query = query.where(Product.id.in_(list(product_ids)))
    for product in session.scalars(query).all():
        results.extend(_fetch_product(session, settings, product, client, nvd, token))
        run.results = list(results)
        session.commit()

    results.append(_step("kev", lambda: _refresh_kev(session, client)))
    results.append(_step("epss", lambda: _refresh_epss(session, client)))
    session.commit()
    results.append(
        _step(
            "alerts", lambda: notify.send_alerts(session, settings, runtime_settings.load(session))
        )
    )

    run.results = results
    run.finished_at = datetime.now(UTC)
    failures = sum(1 for r in results if not r["ok"])
    run.status = (
        RunStatus.OK
        if failures == 0
        else RunStatus.FAILED
        if failures == len(results)
        else RunStatus.PARTIAL
    )
    session.commit()
    log.info(
        "run %s finished: %s (%s steps, %s failed)", run_id, run.status, len(results), failures
    )
    return RunStatus(run.status)


def _step(name: str, action: Callable[[], int]) -> dict[str, Any]:
    try:
        return {"step": name, "ok": True, "count": action()}
    except SourceError as exc:
        log.warning("%s failed: %s", name, exc)
        return {"step": name, "ok": False, "error": str(exc)}


def _fetch_product(
    session: Session,
    settings: Settings,
    product: Product,
    client: httpx2.Client,
    nvd: NvdClient,
    token: str | None,
) -> list[dict[str, Any]]:
    baseline = product.last_fetched_at is None
    jobs: list[tuple[Source, str, Callable[[], list[FetchedAdvisory]]]] = []
    if product.github_repo:
        repo = product.github_repo
        jobs.append((Source.GITHUB, repo, lambda: github.fetch(client, repo, token)))
    if product.osv_package:
        package = product.osv_package
        jobs.append((Source.OSV, package, lambda: osv.fetch(client, package)))
    if product.nvd_cpe:
        cpe = product.nvd_cpe
        jobs.append((Source.NVD, cpe, lambda: nvd.by_cpe(cpe)))
    elif product.keywords:
        lookback = timedelta(days=settings.keyword_lookback_days)
        words = list(product.keywords)
        jobs.append(
            (
                Source.NVD,
                "keywords: " + ", ".join(words),
                lambda: [a for w in words for a in nvd.by_keyword(w, lookback)],
            )
        )

    results: list[dict[str, Any]] = []
    succeeded = False
    for source, target, job in jobs:
        step = f"{product.name}: {source.value} ({target})"
        try:
            fetched = job()
        except SourceError as exc:
            log.warning("%s failed: %s", step, exc)
            results.append({"step": step, "ok": False, "error": str(exc)})
            continue
        unique = {f.source_id: f for f in fetched}
        for item in unique.values():
            store(session, product, item)
        removed = remove_stale(session, product, source, set(unique))
        succeeded = True
        results.append({"step": step, "ok": True, "count": len(unique), "removed": removed})

    if succeeded:
        product.last_fetched_at = datetime.now(UTC)
        session.flush()
        for installation in product.installations:
            evaluate_installation(session, installation, baseline=baseline)
    return results


def _refresh_kev(session: Session, client: httpx2.Client) -> int:
    items = kev.fetch(client)
    session.execute(delete(KevEntry))
    session.add_all(
        KevEntry(
            cve_id=i.cve_id,
            name=i.name,
            date_added=i.date_added,
            known_ransomware=i.known_ransomware,
        )
        for i in {i.cve_id: i for i in items}.values()
    )
    session.flush()
    return len(items)


def _refresh_epss(session: Session, client: httpx2.Client) -> int:
    """Scores only for advisories that have findings: those are the ones that matter."""
    advisory_ids = set(
        session.scalars(select(Finding.advisory_id).where(Finding.state != FindingState.RESOLVED))
    )
    if not advisory_ids:
        return 0
    cve_to_advisory: dict[str, int] = dict(
        session.execute(
            select(AdvisoryAlias.alias, AdvisoryAlias.advisory_id).where(
                AdvisoryAlias.advisory_id.in_(advisory_ids), AdvisoryAlias.alias.like("CVE-%")
            )
        ).all()
    )
    scores = epss.fetch(client, cve_to_advisory)
    # An advisory with several CVE ids gets the highest score among them.
    best: dict[int, tuple[float, float]] = {}
    for cve_id, pair in scores.items():
        advisory_id = cve_to_advisory[cve_id]
        if advisory_id not in best or pair[0] > best[advisory_id][0]:
            best[advisory_id] = pair
    for advisory_id, (score, percentile) in best.items():
        advisory = session.get_one(Advisory, advisory_id)
        advisory.epss, advisory.epss_percentile = score, percentile
    return len(scores)
